"""URL policy and outbound connections for the analyzer."""

import asyncio
import ipaddress
import re
import socket
import time
from collections import OrderedDict
from contextlib import AsyncExitStack, asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit, urlunsplit

import httpx
import idna


MAX_URL_LENGTH = 4096
MAX_REDIRECTS = 5
INSPECTION_TIMEOUT = 8.0
USER_AGENT = "LinkGuard/1.0 (+local-security-checker)"
REQUEST_TIMEOUT = httpx.Timeout(3.0)
HTTPS_OPEN_TIMEOUT = 6.0
DNS_WAIT_TIMEOUT = 3.0
MAX_DNS_ADDRESSES = 64
CONNECTION_IP_VERSIONS = ContextVar("connection_ip_versions", default=frozenset({4, 6}))
DNS_SLOTS = asyncio.Semaphore(4)
DNS_CACHE = OrderedDict()
DNS_INFLIGHT = {}
DNS_CACHE_SECONDS = 10.0
DNS_CACHE_ENTRIES = 128
EGRESS_CHECK = ContextVar("egress_check", default=None)
ANALYSIS_DEADLINE = ContextVar("analysis_deadline", default=None)
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
LOCAL_SUFFIXES = (
    ".local", ".localdomain", ".localhost", ".internal", ".lan", ".home.arpa",
    ".ts.net", ".onion", ".test", ".example", ".invalid",
)
IPV4_SPECIAL = (
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),
)
IPV6_GLOBAL = ipaddress.IPv6Network("2000::/3")
IPV6_SPECIAL = tuple(ipaddress.IPv6Network(value) for value in (
    "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
))


class PolicyError(ValueError):
    pass


class NetworkUnavailable(Exception):
    pass


class EgressPolicyUnavailable(NetworkUnavailable):
    pass


class DNSNameUnavailable(NetworkUnavailable):
    pass


@dataclass
class Hop:
    url: str
    status_code: int
    location: str | None
    query_omitted: bool = False


@dataclass(frozen=True)
class Inspection:
    status: str
    terminal: str | None
    hops: tuple[Hop, ...]
    reason: str | None = None
    query_omitted: bool = False


async def require_egress() -> None:
    check = EGRESS_CHECK.get()
    if check is not None and not await check():
        raise EgressPolicyUnavailable("Política de saída indisponível.")


def normalize_url(raw: str) -> str:
    raw = raw.strip(" \t\r\n")
    if not raw or len(raw) > MAX_URL_LENGTH or "\\" in raw or re.search(r"[\x00-\x20\x7f]", raw):
        raise PolicyError("URL inválida.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        if parts.scheme not in {"http", "https"} or not parts.hostname or "@" in parts.netloc:
            raise ValueError
        if parts.netloc.endswith(":") or "%" in parts.hostname:
            raise ValueError
        if parts.netloc.startswith("[") and not re.fullmatch(r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?", parts.netloc):
            raise ValueError
        port = parts.port
        if port == 0:
            raise ValueError
        raw_host = parts.hostname.removesuffix(".")
        try:
            literal = ipaddress.ip_address(raw_host)
        except ValueError:
            host = idna.encode(raw_host, uts46=True, std3_rules=True, transitional=False).decode("ascii").removesuffix(".")
            labels = host.split(".")
            ambiguous = re.fullmatch(r"(?:\d+|0x[0-9a-f]+)", labels[-1])
            if len(host) > 253 or ambiguous or not all(DNS_LABEL.fullmatch(label) for label in labels):
                raise ValueError from None
            if parts.netloc.startswith("["):
                raise ValueError
        else:
            host = f"[{literal.compressed}]" if literal.version == 6 else str(literal)
        authority = host if port is None else f"{host}:{port}"
        normalized = str(httpx.URL(urlunsplit((parts.scheme, authority, parts.path or "/", parts.query, ""))))
        if len(normalized) > MAX_URL_LENGTH:
            raise ValueError
        return normalized
    except (ValueError, UnicodeError, httpx.InvalidURL):
        raise PolicyError("Use uma URL HTTP ou HTTPS válida, sem credenciais embutidas.") from None


def approved_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise PolicyError("Endereço não público ou especial bloqueado.")
    if ip.version == 4:
        if any(ip in network for network in IPV4_SPECIAL):
            raise PolicyError("Endereço IPv4 de uso especial bloqueado.")
    elif ip not in IPV6_GLOBAL or any(ip in network for network in IPV6_SPECIAL):
        raise PolicyError("Endereço IPv6 de uso especial bloqueado.")
    return ip


async def resolve_addresses(host: str, port: int) -> list[str]:
    key = (host, port)
    entry = DNS_CACHE.get(key)
    if entry:
        if entry[0] > time.monotonic():
            DNS_CACHE.move_to_end(key)
            return list(entry[1])
        del DNS_CACHE[key]
    lookup = DNS_INFLIGHT.get(key)
    if lookup is None:
        slots = DNS_SLOTS
        if slots.locked():
            raise NetworkUnavailable("Capacidade de resolução DNS ocupada.")
        await slots.acquire()
        loop = asyncio.get_running_loop()
        try:
            # An absolute DNS name avoids the host resolver's search suffixes.
            lookup = loop.run_in_executor(
                None, socket.getaddrinfo, f"{host}.", port, socket.AF_UNSPEC,
                socket.SOCK_STREAM, socket.IPPROTO_TCP, socket.AI_NUMERICSERV,
            )
        except BaseException:
            slots.release()
            raise
        DNS_INFLIGHT[key] = lookup

        def finished(future):
            slots.release()
            succeeded = not future.cancelled() and future.exception() is None
            if DNS_INFLIGHT.get(key) is not future:
                return
            del DNS_INFLIGHT[key]
            if succeeded:
                addresses = list(dict.fromkeys(record[4][0] for record in future.result()))
                if 0 < len(addresses) <= MAX_DNS_ADDRESSES:
                    DNS_CACHE[key] = (time.monotonic() + DNS_CACHE_SECONDS, addresses)
                    DNS_CACHE.move_to_end(key)
                    while len(DNS_CACHE) > DNS_CACHE_ENTRIES:
                        DNS_CACHE.popitem(last=False)

        # The OS resolver may not be cancellable. Its slot stays held until it exits.
        lookup.add_done_callback(finished)
    try:
        async with asyncio.timeout(DNS_WAIT_TIMEOUT):
            records = await asyncio.shield(lookup)
    except TimeoutError:
        raise NetworkUnavailable("Tempo de espera pela resolução DNS esgotado.") from None
    except socket.gaierror as exc:
        if exc.errno in {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}:
            raise DNSNameUnavailable("O domínio não retornou endereços.") from None
        raise NetworkUnavailable("Não foi possível resolver o domínio.") from None
    except OSError:
        raise NetworkUnavailable("Não foi possível resolver o domínio.") from None
    return list(dict.fromkeys(record[4][0] for record in records))


async def resolve_public(url: httpx.URL) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    await require_egress()
    port = 443 if url.scheme == "https" else 80
    if url.scheme not in {"https", "http"} or url.port not in (None, port):
        raise PolicyError("Use a porta pública padrão do esquema.")
    hostname = url.raw_host.decode("ascii")
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        if "." not in hostname or hostname.endswith(LOCAL_SUFFIXES):
            raise PolicyError("Nome local ou de uso especial bloqueado.") from None
    else:
        return [approved_ip(str(literal))]
    values = await resolve_addresses(hostname, port)
    if not values:
        raise DNSNameUnavailable("O domínio não retornou endereços.")
    if len(values) > MAX_DNS_ADDRESSES:
        raise NetworkUnavailable("A resolução retornou endereços demais.")
    return list(dict.fromkeys(approved_ip(str(value)) for value in values))


@asynccontextmanager
async def public_response(method: str, url: httpx.URL, *, headers=None, **kwargs):
    if url.scheme != "https":
        raise PolicyError("Conexões de saída exigem HTTPS.")
    outgoing = httpx.Headers(headers)
    outgoing["Host"] = url.netloc.decode("ascii")
    outgoing["Accept-Encoding"] = "identity"
    outgoing["User-Agent"] = USER_AGENT
    hostname = url.raw_host.decode("ascii")
    deadline = asyncio.get_running_loop().time() + HTTPS_OPEN_TIMEOUT
    analysis_deadline = ANALYSIS_DEADLINE.get()
    if analysis_deadline is not None:
        deadline = min(deadline, analysis_deadline)
    retryable = method.upper() in {"GET", "HEAD"}

    async with AsyncExitStack() as resources:
        try:
            async with asyncio.timeout_at(deadline):
                resolved = await resolve_public(url)
                addresses = [address for address in resolved if address.version in CONNECTION_IP_VERSIONS.get()]
                if not addresses:
                    raise NetworkUnavailable("A resolução não retornou endereços compatíveis com o perfil IP.")
                client = None
                for index, address in enumerate(addresses):
                    await require_egress()
                    if client is None:
                        client = await resources.enter_async_context(httpx.AsyncClient(
                            timeout=REQUEST_TIMEOUT, trust_env=False, follow_redirects=False,
                        ))
                    pinned = url.copy_with(host=str(address))
                    try:
                        response = await resources.enter_async_context(client.stream(
                            method, pinned, headers=outgoing, extensions={"sni_hostname": hostname}, **kwargs,
                        ))
                    except (httpx.ConnectError, httpx.ConnectTimeout):
                        if not retryable or index + 1 == len(addresses):
                            raise
                    else:
                        break
        except TimeoutError:
            raise httpx.TimeoutException("Orçamento de abertura HTTPS esgotado.") from None
        yield response


def without_query(url: httpx.URL) -> httpx.URL:
    return url.copy_with(query=None, fragment=None)


def url_origin(url: httpx.URL) -> str:
    return str(url.copy_with(path="/", query=None, fragment=None))


def sensitive_request(url: httpx.URL) -> bool:
    path = unquote(urlsplit(str(url)).path).lower()
    names = {key.lower() for key, _ in parse_qsl(url.query.decode("ascii"), keep_blank_values=True, max_num_fields=4096)}
    return bool(
        names & {"token", "access_token", "code", "session", "otp", "signature", "key"}
        or re.search(r"(?:^|/)(?:reset(?:-password)?|recover(?:-password)?|password-reset|magic-link|verify-email|oauth|callback)(?:/|$)", path)
    )


async def inspect_redirects(start_url: str, *, method: str = "HEAD", query_origins: tuple[str, ...] = (),
                            confirm_sensitive: bool = False, observed_hops: list[Hop] | None = None,
                            on_hop=None) -> Inspection:
    hops = [] if observed_hops is None else observed_hops
    visited = set()
    omitted = False

    def stopped(reason: str, blocked: bool = False) -> Inspection:
        return Inspection("partial" if hops else ("blocked" if blocked else "unavailable"),
                          None, tuple(hops), reason, omitted)

    try:
        current = httpx.URL(normalize_url(start_url))
        initial_origin = url_origin(current)
        if method not in {"HEAD", "GET"}:
            return stopped("policy", blocked=True)
        deadline = ANALYSIS_DEADLINE.get()
        timeout = INSPECTION_TIMEOUT
        if deadline is not None:
            timeout = max(0, min(timeout, deadline - asyncio.get_running_loop().time() - 0.05))
        async with asyncio.timeout(timeout):
            for index in range(MAX_REDIRECTS + 1):
                if current.scheme != "https" or current.port not in (None, 443):
                    return stopped("policy", blocked=True)
                origin = url_origin(current)
                outgoing = current if origin in query_origins else without_query(current)
                query_omitted = outgoing.query != current.query
                omitted |= query_omitted
                sensitive_allowed = confirm_sensitive and (origin == initial_origin or origin in query_origins)
                if not sensitive_allowed and sensitive_request(current):
                    return stopped("sensitive_confirmation", blocked=True)
                if str(outgoing) in visited:
                    return stopped("cycle")
                visited.add(str(outgoing))
                # Stream only headers and close. GET never buffers or interprets a body.
                async with public_response(method, outgoing) as response:
                    status = response.status_code
                    locations = response.headers.get_list("location")
                    hop = Hop(str(outgoing), status, None, query_omitted)
                    hops.append(hop)
                    try:
                        if status not in {301, 302, 303, 307, 308}:
                            if status in {405, 501} and method == "HEAD":
                                return stopped("method_not_supported")
                            if not 200 <= status < 300:
                                return stopped("http_status")
                            return Inspection("completed", str(outgoing), tuple(hops), query_omitted=omitted)
                        if len(locations) != 1:
                            return stopped("invalid_redirect", blocked=True)
                        location = locations[0]
                        if not location or len(location) > MAX_URL_LENGTH or "\\" in location or re.search(r"[\x00-\x20\x7f]", location):
                            return stopped("invalid_redirect", blocked=True)
                        try:
                            current = httpx.URL(normalize_url(urljoin(str(outgoing), location)))
                        except (ValueError, httpx.InvalidURL):
                            return stopped("invalid_redirect", blocked=True)
                        destination = current if url_origin(current) in query_origins else without_query(current)
                        hop.location = str(destination)
                        if index == MAX_REDIRECTS:
                            return stopped("redirect_limit")
                    finally:
                        if on_hop is not None:
                            await on_hop(hop)
    except (PolicyError, EgressPolicyUnavailable):
        return stopped("policy", blocked=True)
    except (TimeoutError, httpx.TimeoutException):
        return stopped("timeout")
    except (NetworkUnavailable, httpx.HTTPError):
        return stopped("network_unavailable")


async def resolve_redirects(start_url: str, *, observed_hops: list[Hop] | None = None) -> tuple[str, list[Hop]]:
    result = await inspect_redirects(start_url, observed_hops=observed_hops)
    if result.terminal is not None:
        return result.terminal, list(result.hops)
    error_type = PolicyError if result.reason in {"policy", "invalid_redirect", "sensitive_confirmation", "redirect_limit"} else NetworkUnavailable
    error = error_type("Não foi possível concluir a cadeia de redirecionamentos.")
    error.inspection = result
    raise error
