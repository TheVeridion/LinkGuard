"""Minimized authoritative RDAP lookups for DNS names."""

import hashlib
import ipaddress
import os
import time
from collections import OrderedDict
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import httpx
import idna

from .network import EgressPolicyUnavailable, LOCAL_SUFFIXES, NetworkUnavailable, PolicyError, public_response, url_origin
from .providers import read_json, retry_delay, state
from .rdap_bootstrap import fresh, parse_bootstrap, read_snapshot

DATA = Path(__file__).with_name("data")
PSL_SHA256 = "dc6d52a97cb663101062f9448d2180900a6c328c20d2c27407626d59e67488a3"
RDAP_SHA256 = "85c09e5c0ddeb09fe657aefc122d48ddb66ca20dc30ea7f6035d4dee849bd49d"
CACHE_ENTRIES = 256
CACHE = OrderedDict()
COOLDOWN = OrderedDict()


def snapshot(name: str, digest: str) -> bytes:
    data = read_snapshot(DATA / name)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Snapshot RDAP inválido.")
    return data


@lru_cache(maxsize=2)
def psl_rules(include_private: bool):
    raw = snapshot("public_suffix_list.dat", PSL_SHA256).decode("utf-8")
    sections = ("ICANN", "PRIVATE") if include_private else ("ICANN",)
    exact, wildcard, exceptions = set(), set(), set()
    for section in sections:
        _, body = raw.split(f"// ===BEGIN {section} DOMAINS===", 1)
        body, _ = body.split(f"// ===END {section} DOMAINS===", 1)
        for line in body.splitlines():
            rule = line.partition("//")[0].strip()
            if rule:
                table = exceptions if rule.startswith("!") else wildcard if rule.startswith("*.") else exact
                table.add(idna.encode(rule.removeprefix("!").removeprefix("*."), uts46=True).decode("ascii"))
    return exact, wildcard, exceptions


def registered_domain(host: str, *, include_private: bool = False) -> str | None:
    try:
        ascii_host = idna.encode(host.removesuffix("."), uts46=True, std3_rules=True).decode("ascii")
    except (UnicodeError, ValueError):
        return None
    try:
        ipaddress.ip_address(ascii_host)
    except ValueError:
        pass
    else:
        return None
    if ascii_host.endswith(LOCAL_SUFFIXES):
        return None
    labels = ascii_host.split(".")
    exact, wildcard, exceptions = psl_rules(include_private)
    count = 0
    for index in range(len(labels)):
        suffix = ".".join(labels[index:])
        if suffix in exceptions:
            count = len(labels) - index - 1
            break
        if suffix in exact:
            count = max(count, len(labels) - index)
        if index > 0 and suffix in wildcard:
            count = max(count, len(labels) - index + 1)
    return ".".join(labels[-(count + 1):]) if 0 < count < len(labels) else None


@lru_cache(maxsize=1)
def catalog():
    approved_digest = os.environ.get("LINKGUARD_RDAP_SNAPSHOT_SHA256", RDAP_SHA256)
    publication, table, _ = parse_bootstrap(snapshot("rdap-dns.json", approved_digest))
    return publication, table


def endpoints(domain: str, now: datetime) -> tuple[httpx.URL, ...]:
    published, services = catalog()
    if not fresh(published, now):
        return ()
    labels = domain.split(".")
    for index in range(len(labels)):
        suffix = ".".join(labels[index:])
        if suffix in services:
            return tuple(httpx.URL(base + "domain/" + domain) for base in services[suffix])
    return ()


def redirect_target(location: str, approved: tuple[httpx.URL, ...], visited: set[httpx.URL]) -> httpx.URL:
    if (not location.startswith("https://") or not location.isascii()
            or any(character in location for character in "@?#\\%")
            or any(character.isspace() or ord(character) < 32 for character in location)):
        raise PolicyError("Destino RDAP fora da autoridade verificada.")
    try:
        target = httpx.URL(location)
    except (ValueError, httpx.InvalidURL):
        raise PolicyError("Destino RDAP inválido.") from None
    if target not in approved or target in visited:
        raise PolicyError("Destino RDAP fora da autoridade verificada.")
    return target


def registration(payload: dict, domain: str, now: datetime | None = None) -> dict | None:
    now = now or datetime.now(timezone.utc)
    name = payload.get("ldhName")
    conformance = payload.get("rdapConformance")
    if (payload.get("objectClassName") != "domain" or not isinstance(name, str)
            or name.removesuffix(".").lower() != domain or not isinstance(conformance, list)
            or "rdap_level_0" not in conformance):
        return None
    events = payload.get("events")
    if not isinstance(events, list) or len(events) > 64:
        return None
    dates = set()
    try:
        for event in events:
            if isinstance(event, dict) and event.get("eventAction") == "registration":
                raw = event.get("eventDate")
                if not isinstance(raw, str) or len(raw) > 40 or "T" not in raw:
                    return None
                instant = datetime.fromisoformat(raw)
                if instant.tzinfo is None or instant > now:
                    return None
                dates.add(instant.astimezone(timezone.utc))
    except (ValueError, OverflowError):
        return None
    if len(dates) != 1:
        return None
    instant = dates.pop()
    return {"registered_at": instant.isoformat(timespec="seconds"), "age_days": (now - instant).days}


def remember(table, key, expires, value, maximum):
    table[key] = (expires, value)
    table.move_to_end(key)
    if len(table) > maximum:
        table.popitem(last=False)


async def lookup_rdap(host: str) -> dict:
    try:
        domain = registered_domain(host)
        private_boundary = registered_domain(host, include_private=True)
        if private_boundary and private_boundary != domain:
            return state("unavailable", "O cadastro da plataforma não descreve o tenant hospedado.",
                         reason="private_suffix", domain=domain, tenant=private_boundary)
        now = datetime.now(timezone.utc)
        approved = endpoints(domain, now) if domain else ()
        if not approved:
            return state("unavailable", "Domínio registrável ou servidor RDAP indisponível.",
                         reason="rdap_coverage")
        target = approved[0]
        cache_time = time.monotonic()
        cached = CACHE.get(domain)
        if cached and cached[0] > cache_time:
            CACHE.move_to_end(domain)
            # Cache the registration timestamp, and derive age for each observation.
            result = cached[1].copy()
            if "registered_at" in result:
                result["age_days"] = (now - datetime.fromisoformat(result["registered_at"])).days
            return result
        if COOLDOWN.get(target.host, (0, None))[0] > cache_time:
            return state("unavailable", "O registro limitou temporariamente as consultas RDAP.",
                         reason="provider_cooldown")
        observed = None
        visited = set()
        for redirects in range(3):
            visited.add(target)
            async with public_response("GET", target, headers={"accept": "application/rdap+json"}) as response:
                if response.status_code == 429:
                    remember(COOLDOWN, target.host, time.monotonic() + retry_delay(response), None, 64)
                    return state("unavailable", "O registro limitou temporariamente as consultas RDAP.",
                                 reason="provider_cooldown")
                if response.status_code in {301, 302, 303, 307, 308}:
                    if redirects == 2:
                        raise PolicyError("Limite de redirecionamentos RDAP.")
                    locations = response.headers.get_list("location")
                    if len(locations) != 1:
                        raise PolicyError("Redirecionamento RDAP ambíguo.")
                    target = redirect_target(locations[0], approved, visited)
                    if COOLDOWN.get(target.host, (0, None))[0] > time.monotonic():
                        return state("unavailable", "O registro limitou temporariamente as consultas RDAP.",
                                     reason="provider_cooldown")
                    continue
                if response.status_code not in {200, 404}:
                    return state("unavailable", "O registro RDAP não respondeu com dados utilizáveis.")
                if response.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/rdap+json":
                    return state("unavailable", "A resposta do registro não é RDAP.")
                payload = await read_json(response)
                if response.status_code == 404 and type(payload.get("errorCode")) is int and payload["errorCode"] == 404:
                    result = state("unavailable", "O registro não forneceu cadastro para o domínio.", domain=domain,
                                   authority_origin=url_origin(target), reason="not_found")
                    remember(CACHE, domain, cache_time + 900, result, CACHE_ENTRIES)
                    return result
                observed = registration(payload, domain, now) if response.status_code == 200 else None
            break
        if not observed:
            return state("unavailable", "O registro não forneceu uma data de cadastro verificável.", domain=domain)
        result = state("completed", domain=domain, authority_origin=url_origin(target),
                       observed_at=now.isoformat(timespec="seconds"), **observed)
        remember(CACHE, domain, cache_time + 86400, result, CACHE_ENTRIES)
        return result
    except (PolicyError, EgressPolicyUnavailable):
        return state("blocked", "A consulta RDAP não atende à política de autoridade e saída.", reason="policy")
    except (NetworkUnavailable, httpx.HTTPError):
        return state("unavailable", "Falha de transporte na consulta RDAP.", reason="transport")
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return state("unavailable", "Não foi possível confirmar os dados RDAP.", reason="rdap_data")
