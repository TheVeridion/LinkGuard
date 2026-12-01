"""URL policy and outbound connections for the analyzer."""

import asyncio
import ipaddress
import re
import socket
from contextlib import asynccontextmanager
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
import idna


MAX_URL_LENGTH = 4096
MAX_REDIRECTS = 5
USER_AGENT = "LinkGuard/1.0 (+local-security-checker)"
REQUEST_TIMEOUT = httpx.Timeout(3.0)
DNS_SLOTS = asyncio.Semaphore(4)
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


@dataclass
class Hop:
    url: str
    status_code: int
    location: str | None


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
    if DNS_SLOTS.locked():
        raise NetworkUnavailable("Capacidade de resolução DNS ocupada.")
    await DNS_SLOTS.acquire()
    loop = asyncio.get_running_loop()
    try:
        # An absolute DNS name avoids the host resolver's search suffixes.
        lookup = loop.run_in_executor(
            None, socket.getaddrinfo, f"{host}.", port, socket.AF_UNSPEC,
            socket.SOCK_STREAM, socket.IPPROTO_TCP, socket.AI_NUMERICSERV,
        )
    except BaseException:
        DNS_SLOTS.release()
        raise

    def finished(future):
        DNS_SLOTS.release()
        if not future.cancelled():
            future.exception()

    # The OS resolver may not be cancellable. Its slot stays held until it exits.
    lookup.add_done_callback(finished)
    try:
        records = await asyncio.shield(lookup)
    except OSError:
        raise NetworkUnavailable("Não foi possível resolver o domínio.") from None
    return [record[4][0] for record in records]


async def resolve_public(url: httpx.URL) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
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
        raise NetworkUnavailable("O domínio não retornou endereços.")
    if len(values) > 64:
        raise NetworkUnavailable("A resolução retornou endereços demais.")
    return list(dict.fromkeys(approved_ip(str(value)) for value in values))


@asynccontextmanager
async def public_response(method: str, url: httpx.URL, *, headers=None, **kwargs):
    if url.scheme != "https":
        raise PolicyError("Conexões de saída exigem HTTPS.")
    addresses = await resolve_public(url)
    # Each connection has a single approved numeric origin, so it cannot
    # re-resolve the hostname or reuse a connection for another authority.
    pinned = url.copy_with(host=str(addresses[0]))
    outgoing = httpx.Headers(headers)
    outgoing["Host"] = url.netloc.decode("ascii")
    outgoing["Accept-Encoding"] = "identity"
    outgoing["User-Agent"] = USER_AGENT
    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT, trust_env=False, follow_redirects=False) as client:
        async with client.stream(
            method, pinned, headers=outgoing, extensions={"sni_hostname": url.raw_host.decode("ascii")}, **kwargs,
        ) as response:
            yield response


def without_query(url: httpx.URL) -> httpx.URL:
    return url.copy_with(query=None, fragment=None)


async def resolve_redirects(start_url: str) -> tuple[str, list[Hop]]:
    current = without_query(httpx.URL(normalize_url(start_url)))
    hops = []
    for _ in range(MAX_REDIRECTS + 1):
        if current.scheme != "https" or current.port not in (None, 443):
            raise PolicyError("A inspeção ativa exige HTTPS na porta 443 em todos os saltos.")
        async with public_response("HEAD", current) as response:
            status = response.status_code
            location = response.headers.get("location")
        if status not in {301, 302, 303, 307, 308}:
            if status in {405, 501}:
                raise NetworkUnavailable("O destino não oferece inspeção por HEAD.")
            hops.append(Hop(str(current), status, None))
            return str(current), hops
        if not location or len(location) > MAX_URL_LENGTH or "\\" in location or re.search(r"[\x00-\x20\x7f]", location):
            raise PolicyError("Redirecionamento inválido ou sem destino.")
        following = without_query(httpx.URL(normalize_url(urljoin(str(current), location))))
        hops.append(Hop(str(current), status, str(following)))
        current = following
    raise PolicyError("Limite de redirecionamentos excedido.")
