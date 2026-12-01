"""Opt-in reputation and submission for an approved, minimized origin."""

import base64
import json
import os
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import httpx

from .network import NetworkUnavailable, PolicyError, normalize_url, public_response, resolve_public


MAX_PROVIDER_BYTES = 512 * 1024
VT_URLS = "https://www.virustotal.com/api/v3/urls"
URLSCAN = "https://urlscan.io/api/v1"
PROVIDER_KEY = re.compile(r"[A-Za-z0-9_-]{1,256}")
SCAN_ID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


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


def provider_available(provider: str) -> bool:
    variable = {"virustotal": "VT_API_KEY", "urlscan": "URLSCAN_API_KEY"}[provider]
    return bool(PROVIDER_KEY.fullmatch(os.getenv(variable, "")))


async def lookup_virustotal(origin: str, key: str) -> dict:
    url_id = base64.urlsafe_b64encode(origin.encode("ascii")).decode("ascii").rstrip("=")
    async with public_response("GET", httpx.URL(f"{VT_URLS}/{url_id}"), headers={"x-apikey": key}) as response:
        if response.status_code == 404:
            error = object_field(await read_json(response), "error")
            if error.get("code") == "NotFoundError":
                return state("not_found")
            raise ValueError("Resposta de ausência inválida.")
        response.raise_for_status()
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


async def submit_virustotal(origin: str, key: str) -> dict:
    async with public_response("POST", httpx.URL(VT_URLS), headers={"x-apikey": key}, data={"url": origin}) as response:
        response.raise_for_status()
        item = object_field(await read_json(response), "data")
    identifier = item.get("id")
    if item.get("type") != "analysis" or not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", identifier):
        raise ValueError("Confirmação de submissão inválida.")
    return state("submitted", "Aguardando resultado do provedor.")


async def lookup_urlscan(origin: str, key: str) -> dict:
    headers = {"api-key": key}
    # The canonical origin is ASCII with no path, query, quotes or escapes.
    params = {"q": f'task.url.keyword:"{origin}"', "size": 3}
    async with public_response("GET", httpx.URL(f"{URLSCAN}/search/"), headers=headers, params=params) as response:
        response.raise_for_status()
        search = await read_json(response)
    rows = search.get("results")
    if not isinstance(rows, list) or len(rows) > 3 or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Resultados de busca inválidos.")
    if not rows:
        total = search.get("total", 0)
        if search.get("has_more", False) is not False or type(total) is not int or total != 0:
            raise ValueError("Busca vazia com metadados inconsistentes.")
        return state("not_found")
    for row in rows:
        task = object_field(row, "task")
        scan_id = task.get("uuid")
        if task.get("url") in (origin, origin.removesuffix("/")):
            if not isinstance(scan_id, str) or not SCAN_ID.fullmatch(scan_id):
                raise ValueError("Identificador de scan inválido.")
            break
    else:
        return state("no_data", "A busca não trouxe um relatório para a origem solicitada.")
    async with public_response("GET", httpx.URL(f"{URLSCAN}/result/{scan_id}/"), headers=headers) as response:
        response.raise_for_status()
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
    if malicious or score > 0:
        return state("indicators", level="high" if malicious else "caution", score=score, **age)
    page = result.get("page")
    same_destination = isinstance(page, dict) and page.get("url") in (origin, origin.removesuffix("/"))
    return state("no_indicators" if score < 0 and same_destination and age["freshness"] == "recent" else "no_data", score=score, **age)


async def submit_urlscan(origin: str, key: str) -> dict:
    async with public_response(
        "POST", httpx.URL(f"{URLSCAN}/scan/"), headers={"api-key": key},
        json={"url": origin, "visibility": "private"},
    ) as response:
        response.raise_for_status()
        item = await read_json(response)
    identifier = item.get("uuid")
    if item.get("visibility") != "private" or not isinstance(identifier, str) or not SCAN_ID.fullmatch(identifier):
        raise ValueError("O provedor não confirmou uma submissão privada.")
    return state("submitted", "Aguardando resultado do provedor.")


async def analyze_provider(provider: str, url: httpx.URL, result: dict) -> None:
    lookup = result["lookup"]["status"] == "pending"
    submit = result["submission"]["status"] == "pending"
    if not (lookup or submit):
        return

    if provider == "virustotal":
        variable, look_up, send = "VT_API_KEY", lookup_virustotal, submit_virustotal
    else:
        variable, look_up, send = "URLSCAN_API_KEY", lookup_urlscan, submit_urlscan
    origin = url.copy_with(path="/", query=None, fragment=None)
    key = os.getenv(variable, "")
    if not PROVIDER_KEY.fullmatch(key):
        problem = state("unavailable", "Configuração do provedor indisponível.")
    else:
        try:
            await resolve_public(origin)
        except PolicyError:
            problem = state("blocked", "A origem não atende à política de destino público.")
        except NetworkUnavailable:
            problem = state("unavailable", "Não foi possível confirmar a origem pública.")
        else:
            problem = None

    if lookup:
        result["lookup"] = problem or await provider_operation(look_up, str(origin), key)
    if submit:
        if problem:
            result["submission"] = problem
        elif lookup and result["lookup"]["status"] != "not_found":
            result["submission"] = state("skipped", "A consulta não confirmou a ausência de relatório.")
        else:
            result["submission"] = await provider_operation(send, str(origin), key)


async def provider_operation(operation, origin: str, key: str) -> dict:
    try:
        return await operation(origin, key)
    except (NetworkUnavailable, httpx.HTTPError, ValueError, RecursionError):
        return state("unavailable", "Falha de comunicação ou resposta externa inválida.")
