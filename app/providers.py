"""Opt-in reputation and submission for an approved, minimized origin."""

import base64
import json
import math
import os
import re
import stat
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .network import (DNSNameUnavailable, EgressPolicyUnavailable, NetworkUnavailable, PolicyError,
                      normalize_url, public_response, resolve_public)


MAX_PROVIDER_BYTES = 512 * 1024
VT_URLS = "https://www.virustotal.com/api/v3/urls"
URLSCAN = "https://urlscan.io/api/v1"
PROVIDER_KEY = re.compile(r"[A-Za-z0-9_-]{1,256}")
SCAN_ID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
PROVIDER_COOLDOWN = OrderedDict()
SECRETS_DIRECTORY = Path("/run/linkguard-secrets")


def state(status: str, detail: str | None = None, **values) -> dict:
    return {"status": status, **({"detail": detail} if detail else {}), **values}


def object_field(value, field: str) -> dict:
    child = value.get(field) if isinstance(value, dict) else None
    if not isinstance(child, dict):
        raise ValueError("Objeto ausente ou inválido.")
    return child


def unique_object(pairs) -> dict:
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Campo externo duplicado.")
        result[name] = value
    return result


def reject_constant(_):
    raise ValueError("Número externo inválido.")


async def read_json(response: httpx.Response) -> dict:
    media_type = response.headers.get("content-type", "").partition(";")[0].strip().lower()
    if not re.fullmatch(r"application/(?:json|[a-z0-9!#$&^_.-]+\+json)", media_type):
        raise ValueError("Tipo de conteúdo externo inválido.")
    if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
        raise ValueError("Resposta externa comprimida.")
    length = response.headers.get("content-length")
    if length is not None and (not re.fullmatch(r"[0-9]{1,9}", length) or int(length) > MAX_PROVIDER_BYTES):
        raise ValueError("Resposta externa acima do limite.")
    data = bytearray()
    async for chunk in response.aiter_raw():
        if len(chunk) > MAX_PROVIDER_BYTES - len(data):
            raise ValueError("Resposta externa acima do limite.")
        data.extend(chunk)
    value = json.loads(data, object_pairs_hook=unique_object, parse_constant=reject_constant)
    if not isinstance(value, dict):
        raise ValueError("Resposta externa sem objeto JSON.")
    return value


def analysis_date(value) -> dict:
    try:
        if type(value) is int:
            instant = datetime.fromtimestamp(value, timezone.utc)
        elif isinstance(value, str) and len(value) <= 40:
            instant = datetime.fromisoformat(value)
        else:
            return {"freshness": "unknown"}
        now = datetime.now(timezone.utc)
        if instant.tzinfo is None or instant > now + timedelta(minutes=5):
            return {"freshness": "unknown"}
    except (ValueError, OSError, OverflowError):
        return {"freshness": "unknown"}
    return {
        "analyzed_at": instant.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "freshness": "stale" if instant < now - timedelta(days=30) else "recent",
    }


def provider_key(provider: str) -> str:
    variable = {"virustotal": "VT_API_KEY", "urlscan": "URLSCAN_API_KEY"}[provider]
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(SECRETS_DIRECTORY / provider, flags)
        with os.fdopen(descriptor, encoding="ascii", newline="") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                return ""
            raw = file.read(259)
        value = raw[:-2] if raw.endswith("\r\n") else raw.removesuffix("\n")
    except FileNotFoundError:
        value = os.getenv(variable, "")
    except (OSError, UnicodeError):
        return ""
    return value if PROVIDER_KEY.fullmatch(value) else ""


def provider_available(provider: str) -> bool:
    return bool(provider_key(provider))


def provider_request(response, provider: str, operation: str):
    if response.status_code == 429:
        provider_cooldown(provider, operation, response)
        raise NetworkUnavailable("O provedor limitou temporariamente a operação.")
    response.raise_for_status()


def retry_delay(response: httpx.Response) -> int:
    value = response.headers.get("retry-after", "").strip()
    if re.fullmatch(r"[0-9]{1,6}", value):
        return min(3600, max(15, int(value)))
    if len(value) <= 64:
        try:
            target = parsedate_to_datetime(value)
            if target.tzinfo is not None:
                return min(3600, max(15, int((target - datetime.now(timezone.utc)).total_seconds())))
        except (TypeError, ValueError, OverflowError):
            pass
    return 60


def provider_cooldown(provider: str, operation: str, response: httpx.Response) -> None:
    now = time.monotonic()
    key = (provider, operation)
    PROVIDER_COOLDOWN.pop(key, None)
    PROVIDER_COOLDOWN[key] = now + retry_delay(response)
    while len(PROVIDER_COOLDOWN) > 4:
        PROVIDER_COOLDOWN.popitem(last=False)


def provider_limited(provider: str, operation: str) -> dict | None:
    until = PROVIDER_COOLDOWN.get((provider, operation), 0)
    remaining = until - time.monotonic()
    if remaining > 0:
        return state("unavailable", "O provedor limitou temporariamente a operação; aguarde antes de tentar novamente.",
                     reason="provider_cooldown", retry_after=math.ceil(remaining))
    PROVIDER_COOLDOWN.pop((provider, operation), None)
    return None


def lookup_blocker(provider: str, available: bool) -> dict | None:
    if not available:
        return state("unavailable", "Configuração do provedor indisponível.", reason="provider_configuration")
    return provider_limited(provider, "lookup")


def blocked_submission() -> dict:
    return state("blocked", "Submissões aguardam homologação de privacidade.",
                 reason="submission_policy", result_obtained=False)


async def lookup_virustotal(origin: str, key: str) -> dict:
    url_id = base64.urlsafe_b64encode(origin.encode("ascii")).decode("ascii").rstrip("=")
    async with public_response("GET", httpx.URL(f"{VT_URLS}/{url_id}"), headers={"x-apikey": key}) as response:
        if response.status_code == 404:
            error = object_field(await read_json(response), "error")
            if error.get("code") == "NotFoundError":
                return state("not_found")
            raise ValueError("Resposta de ausência inválida.")
        provider_request(response, "virustotal", "lookup")
        item = object_field(await read_json(response), "data")
    identifier = item.get("id")
    if item.get("type") != "url" or not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{64}", identifier):
        raise ValueError("Identificador de relatório inválido.")
    attributes = object_field(item, "attributes")
    original = attributes.get("url")
    # VirusTotal computes the canonical SHA-256 server-side. Match the
    # documented original URL attribute without assuming its hash algorithm.
    if (
        not isinstance(original, str) or "#" in original or urlsplit(original).scheme not in {"https", "http"}
        or normalize_url(original) != origin
    ):
        raise ValueError("O relatório não corresponde à origem solicitada.")
    stats = object_field(attributes, "last_analysis_stats")
    age = analysis_date(attributes.get("last_analysis_date"))
    counts = {name: stats.get(name) for name in ("malicious", "suspicious", "harmless")}
    if any(type(count) is not int or not 0 <= count <= 10000 for count in counts.values()):
        raise ValueError("Estatísticas de reputação inválidas.")
    if counts["malicious"] or counts["suspicious"]:
        level = "high" if counts["malicious"] >= 2 else "caution"
        return state("indicators", level=level, counts=counts, **age)
    return state("no_indicators" if counts["harmless"] and age["freshness"] == "recent" else "no_data", counts=counts, **age)


async def lookup_urlscan(origin: str, key: str) -> dict:
    headers = {"api-key": key}
    # The canonical origin is ASCII with no path, query, quotes or escapes.
    params = {"q": f'task.url.keyword:"{origin}"', "size": 3}
    async with public_response("GET", httpx.URL(f"{URLSCAN}/search/"), headers=headers, params=params) as response:
        provider_request(response, "urlscan", "lookup")
        search = await read_json(response)
    rows = search.get("results")
    if not isinstance(rows, list) or len(rows) > 3 or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Resultados de busca inválidos.")
    if not rows:
        total = search.get("total", 0)
        if search.get("has_more", False) is not False or type(total) is not int or total != 0:
            raise ValueError("Busca vazia com metadados inconsistentes.")
        return state("not_found")
    matches = []
    for row in rows:
        task = object_field(row, "task")
        scan_id = task.get("uuid")
        if task.get("url") in (origin, origin.removesuffix("/")):
            if not isinstance(scan_id, str) or not SCAN_ID.fullmatch(scan_id):
                raise ValueError("Identificador de scan inválido.")
            published = analysis_date(task.get("time")).get("analyzed_at", "")
            matches.append((published, scan_id.lower(), row))
    if not matches:
        return state("no_data", "A busca não trouxe um relatório para a origem solicitada.")
    # Open at most one result. Timestamp then UUID make the choice independent of response order.
    _, _, row = max(matches, key=lambda entry: entry[:2])
    scan_id = row["task"]["uuid"]
    async with public_response("GET", httpx.URL(f"{URLSCAN}/result/{scan_id}/"), headers=headers) as response:
        provider_request(response, "urlscan", "lookup")
        result = await read_json(response)
    task = object_field(result, "task")
    if not isinstance(task.get("uuid"), str) or task["uuid"].lower() != scan_id.lower():
        raise ValueError("O relatório não corresponde à busca.")
    if task.get("url") not in (origin, origin.removesuffix("/")):
        raise ValueError("O relatório não corresponde à origem.")
    verdicts = result.get("verdicts")
    overall = verdicts.get("overall") if isinstance(verdicts, dict) else None
    if not isinstance(overall, dict) or "malicious" not in overall or "score" not in overall:
        return state("no_data", "O relatório não contém veredicto conclusivo.")
    malicious, score = overall["malicious"], overall["score"]
    if type(malicious) is not bool or type(score) is not int or not -100 <= score <= 100:
        raise ValueError("Veredicto externo inválido.")
    age = analysis_date(task.get("time"))
    visibility = task.get("visibility") or row["task"].get("visibility")
    if visibility in ("public", "unlisted", "private"):
        age["visibility"] = visibility
    if malicious or score > 0:
        return state("indicators", level="high" if malicious else "caution", score=score, **age)
    page = result.get("page")
    same_destination = isinstance(page, dict) and page.get("url") in (origin, origin.removesuffix("/"))
    return state("no_indicators" if score < 0 and same_destination and age["freshness"] == "recent" else "no_data", score=score, **age)


async def analyze_provider(provider: str, url: httpx.URL, result: dict) -> None:
    if result["submission"]["status"] == "pending":
        result["submission"].update(blocked_submission())
    if result["lookup"]["status"] != "pending":
        return

    origin = url.copy_with(path="/", query=None, fragment=None)
    key = provider_key(provider)
    problem = lookup_blocker(provider, bool(key))
    if problem is None:
        try:
            await resolve_public(origin)
        except (PolicyError, EgressPolicyUnavailable):
            problem = state("blocked", "A origem não atende à política de destino público.", reason="policy")
        except DNSNameUnavailable:
            # The historical search endpoint does not scan the target. Require a known public suffix.
            from .rdap import registered_domain

            try:
                historical = provider == "urlscan" and registered_domain(origin.host) is not None
            except (OSError, UnicodeError, ValueError):
                historical = False
            if not historical:
                problem = state("unavailable", "O destino não retornou endereços.", reason="dns_absence")
        except NetworkUnavailable:
            problem = state("unavailable", "Não foi possível confirmar a origem pública.", reason="transport")
    look_up = lookup_virustotal if provider == "virustotal" else lookup_urlscan
    outcome = problem or await provider_operation(look_up, str(origin), key, provider=provider, operation_name="lookup")
    result["lookup"].update(outcome)
    if outcome["status"] in {"no_indicators", "indicators", "no_data", "not_found"}:
        result["lookup"].update(consulted_origin=str(origin),
                                result_obtained=outcome["status"] in {"no_indicators", "indicators"})


async def provider_operation(operation, origin: str, key: str, *, provider: str = "", operation_name: str = "lookup") -> dict:
    limited = provider_limited(provider, operation_name) if provider else None
    if limited:
        return limited
    try:
        return await operation(origin, key)
    except (EgressPolicyUnavailable, PolicyError):
        return state("blocked", "A operação não atende à política de saída.", reason="policy")
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        return state("unavailable", f"O provedor retornou HTTP {status}.", reason="provider_http", http_status=status)
    except (NetworkUnavailable, httpx.HTTPError):
        return provider_limited(provider, operation_name) or state(
            "unavailable", "Falha de comunicação com o provedor.", reason="transport")
    except (ValueError, RecursionError):
        return state("unavailable", "Resposta externa inválida.", reason="provider_response")
