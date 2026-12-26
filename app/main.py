from __future__ import annotations

import asyncio
import json
import re
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

import httpx
from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import ClientDisconnect

from .egress import host_egress_available
from . import gateway
from .network import (ANALYSIS_DEADLINE, CONNECTION_IP_VERSIONS, EGRESS_CHECK, Hop, Inspection, MAX_REDIRECTS, MAX_URL_LENGTH,
                      NetworkUnavailable, PolicyError, inspect_redirects, normalize_url, resolve_redirects, url_origin)
from .rdap import lookup_rdap, registered_domain
from .providers import reject_constant, unique_object
from .providers import analyze_provider, blocked_submission, lookup_blocker, provider_available, state
from .security import Quota, SecurityGate, Settings


routes = APIRouter()
MAX_REQUEST_BYTES = 64 * 1024
ANALYSIS_TIMEOUT = 12.0
ANALYSIS_SLOTS = asyncio.Semaphore(4)
ONLINE_RELEASE_APPROVED = False


SUSPICIOUS_WORDS = {
    "login", "secure", "seguranca", "verificacao", "verify", "update",
    "atualizacao", "conta", "account", "suporte", "support", "premio",
    "pix", "boleto", "pagamento", "payment", "senha", "password",
}
SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "tidd.ly", "t.ly", "is.gd",
    "cutt.ly", "rebrand.ly", "shorturl.at", "goo.gl",
}
BRANDS = {
    "itau": {"itau.com.br"},
    "nubank": {"nubank.com.br", "nu.com.br"},
    "mercadolivre": {"mercadolivre.com.br", "mercadopago.com.br"},
    "kabum": {"kabum.com.br"},
    "correios": {"correios.com.br"},
    "govbr": {"gov.br"},
    "vivo": {"vivo.com.br"},
}


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=4, max_length=MAX_URL_LENGTH)
    inspect_active: StrictBool = False
    lookup_virustotal: StrictBool = False
    submit_virustotal: StrictBool = False
    lookup_urlscan: StrictBool = False
    submit_urlscan: StrictBool = False
    inspect_method: Literal["HEAD", "GET"] = "HEAD"
    query_origins: list[str] = Field(default_factory=list, max_length=6)
    confirm_sensitive: StrictBool = False
    reveal_destination: StrictBool = False
    reputation_target: Literal["initial", "final"] = "initial"
    lookup_rdap: StrictBool = False
    rdap_target: Literal["initial", "final"] = "initial"
    gateway_consent: gateway.Consent | None = None


def parse_analysis(body: bytearray) -> AnalyzeRequest:
    # A consent field must have exactly one interpretation at both HTTP boundaries.
    try:
        return AnalyzeRequest.model_validate(json.loads(
            body.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=reject_constant,
        ))
    except (ValueError, RecursionError):
        raise PolicyError("Invalid request.") from None


def normalize_analysis(payload: AnalyzeRequest) -> None:
    if (payload.inspect_method == "GET" or payload.query_origins) and (
        not payload.inspect_active or not payload.confirm_sensitive
    ):
        raise PolicyError("Invalid inspection options.")
    origins = []
    for raw in payload.query_origins:
        try:
            parsed = urlsplit(raw)
            if (parsed.scheme != "https" or parsed.path not in {"", "/"} or parsed.query
                    or parsed.fragment or "?" in raw or "#" in raw):
                raise ValueError
            origin = httpx.URL(normalize_url(raw))
            if origin.port not in {None, 443}:
                raise ValueError
        except ValueError:
            raise PolicyError("Invalid query origin.") from None
        origins.append(url_origin(origin))
    payload.query_origins = list(dict.fromkeys(origins))
    payload.url = normalize_url(payload.url)


def hostname_matches(host: str, expected: str) -> bool:
    return host == expected or host.endswith("." + expected)


def heuristics(original: str, hops: list[Hop]) -> tuple[dict[str, Any], list[dict]]:
    signals: dict[str, dict] = {}
    weights: dict[str, int] = {}
    found_words: set[str] = set()

    def record(kind: str, message: str, weight: int, origin: str, source: str) -> None:
        signal = signals.setdefault(kind, {"source": source, "message": message, "origins": []})
        if origin not in signal["origins"]:
            signal["origins"].append(origin)
        weights[kind] = weight

    original_origin = url_origin(httpx.URL(original))
    if urlsplit(original).hostname in SHORTENERS:
        record("shortener", "O link original usa encurtador e oculta o destino.", 8, original_origin, "passive")
    if len(hops) > 3:
        record("chain_length", f"Cadeia longa de redirecionamentos: {len(hops) - 1}.", 10, original_origin, "active")

    for index, candidate in enumerate(dict.fromkeys([original, *(hop.url for hop in hops)])):
        parts = urlsplit(candidate)
        host = (parts.hostname or "").lower()
        origin = url_origin(httpx.URL(candidate))
        source = "active" if index else "passive"
        if parts.scheme == "http":
            record("http", "A URL usa HTTP sem TLS.", 25, origin, source)
        if len(host) > 50 or len(host.split(".")) > 5:
            record("host_length", "Domínio excessivamente longo ou com muitos subdomínios.", 12, origin, source)
        if any(label.startswith("xn--") for label in host.split(".")):
            record("punycode", "Domínio internacionalizado/Punycode com possíveis caracteres visualmente enganosos.",
                   18, origin, source)
        text = host + " " + unquote(parts.path + "?" + parts.query, errors="replace")[:MAX_URL_LENGTH]
        terms = SUSPICIOUS_WORDS.intersection(re.findall(r"[^\W_]+", text.lower()))
        if terms:
            found_words.update(terms)
            record("terms", "A URL contém termos associados a ações sensíveis.",
                   min(20, len(found_words) * 4), origin, source)
        host_tokens = set(re.split(r"[.-]", host))
        for brand in sorted(BRANDS.keys() & host_tokens):
            if not any(hostname_matches(host, official) for official in BRANDS[brand]):
                record("brand:" + brand, f"Possível imitação da marca '{brand}' em domínio não oficial.",
                       35, origin, source)
        if re.search(r"\d{5,}", host):
            record("host_number", "O domínio contém uma sequência numérica incomum.", 7, origin, source)

    if hops:
        positives = ["TLS verificado nos saltos HTTPS observados pela inspeção."]
    elif urlsplit(original).scheme == "https":
        positives = ["A URL declara HTTPS. TLS não verificado pela análise passiva."]
    else:
        positives = []
    return {
        "score": min(100, sum(weights.values())),
        "warnings": [signal["message"] for signal in signals.values()],
        "positives": positives,
    }, list(signals.values())


def verdict(heuristic_score: int, coverage: dict, domain: str | None = None, *, complete: bool = True) -> dict:
    active = coverage["active"]
    if active["status"] == "completed" and active.get("terminal_origin"):
        origin, scope = active["terminal_origin"], "observed_terminal_origin"
    elif active["status"] == "not_requested":
        origin, scope = coverage["passive"].get("origin"), "initial_origin"
    else:
        origin, scope = None, "destination_unknown"

    lookups = [coverage[name]["lookup"] for name in ("virustotal", "urlscan")
               if coverage[name]["lookup"]["status"] != "not_requested"]
    if heuristic_score >= 60 or any(lookup.get("level") == "high" for lookup in lookups):
        return {"level": "ALTO RISCO", "scope": "observed_evidence",
                "recommendation": "Não abra e não forneça dados. Confirme o endereço pelo canal oficial."}
    if heuristic_score >= 25 or any(lookup["status"] == "indicators" for lookup in lookups):
        return {"level": "CAUTELA", "scope": "observed_evidence",
                "recommendation": "Foi detectado sinal de risco. Confirme o endereço pelo canal oficial."}

    rdap = coverage["rdap"]
    age = rdap.get("age_days")
    rdap_covered = rdap["status"] == "not_requested" or (
        rdap["status"] == "completed" and domain is not None and rdap.get("domain") == domain
        and type(age) is int and age > 30
    )
    if (complete and origin and not active.get("query_omitted") and heuristic_score == 0 and rdap_covered
            and lookups and all(lookup["status"] == "no_indicators"
                                and lookup.get("consulted_origin") == origin
                                and lookup.get("result_obtained") is True for lookup in lookups)):
        subject = "A origem inicial" if scope == "initial_origin" else "A origem terminal observada"
        limit = " O destino após redirecionamentos é desconhecido." if scope == "initial_origin" else ""
        return {"level": "SEM INDÍCIOS", "scope": scope, "origin": origin,
                "recommendation": f"{subject} não apresentou sinais nos relatórios consultados. "
                                  f"O caminho e a página ficaram fora da consulta de reputação.{limit}"}
    return {"level": "INCONCLUSIVO", "scope": scope, "origin": origin,
            "recommendation": "A cobertura disponível não sustenta uma avaliação de ausência de sinais."}


def requested_coverage(payload: AnalyzeRequest, offline: bool = False, *,
                       egress_blocked: bool = False, release_hold: bool = False) -> dict:
    def operation(requested: bool, **scope) -> dict:
        if not requested:
            return state("not_requested")
        if release_hold:
            return state("unavailable", "A operação online aguarda homologação.", reason="online_release_hold", **scope)
        if egress_blocked:
            return state("unavailable", "A política de saída não autorizou a operação.", reason="egress_policy", **scope)
        if offline:
            return state("unavailable", "Operação de rede indisponível no perfil offline.", reason="offline", **scope)
        return state("pending", **scope)

    def submission(requested: bool) -> dict:
        return {**blocked_submission(), "scope": payload.reputation_target} if requested else state("not_requested")

    return {
        "passive": state("pending"),
        "active": operation(payload.inspect_active),
        "rdap": operation(payload.lookup_rdap, scope=payload.rdap_target),
        "virustotal": {
            "lookup": operation(payload.lookup_virustotal, scope=payload.reputation_target),
            "submission": submission(payload.submit_virustotal),
        },
        "urlscan": {
            "lookup": operation(payload.lookup_urlscan, scope=payload.reputation_target),
            "submission": submission(payload.submit_urlscan),
        },
    }


def observed_chain(hops: list[Hop], terminal: str | None = None) -> list[dict]:
    return [
        {"position": index + 1,
         "role": "initial" if index == 0 else "terminal" if terminal and index == len(hops) - 1 else "intermediate",
         "terminal": bool(terminal) and index == len(hops) - 1,
         "url": display_origin(hop.url), "status_code": hop.status_code, "location": display_origin(hop.location)}
        for index, hop in enumerate(hops)
    ]


def provider_signals(coverage: dict) -> list[dict]:
    signals = []
    for name in ("virustotal", "urlscan"):
        lookup = coverage[name]["lookup"]
        if lookup["status"] == "indicators" and lookup.get("consulted_origin"):
            signals.append({
                "source": name,
                "message": "O provedor retornou sinais de risco para a origem.",
                "level": lookup["level"],
                "origins": [lookup["consulted_origin"]],
            })
    return signals


async def inspect_link(payload: AnalyzeRequest, coverage: dict, hops: list[Hop], *,
                       remote: gateway.Analysis | None = None) -> dict:
    normalized = payload.url
    url = httpx.URL(normalized)
    final_url = None
    inspection = None
    chain = []
    initial_origin = url_origin(url)
    coverage["passive"] = state("completed", origin=initial_origin, object_type="url")
    if coverage["active"]["status"] == "pending":
        try:
            if remote is not None:
                inspection = await remote.expand(hops, method=payload.inspect_method, query_origins=payload.query_origins,
                                                 confirm_sensitive=payload.confirm_sensitive)
            elif payload.inspect_method == "HEAD" and not payload.query_origins and not payload.confirm_sensitive:
                final_url, resolved_hops = await resolve_redirects(normalized, observed_hops=hops)
                inspection = Inspection("completed", final_url, tuple(resolved_hops),
                                        query_omitted=any(hop.query_omitted for hop in resolved_hops))
            else:
                inspection = await inspect_redirects(normalized, method=payload.inspect_method,
                                                      query_origins=tuple(payload.query_origins),
                                                      confirm_sensitive=payload.confirm_sensitive,
                                                      observed_hops=hops)
        except (PolicyError, NetworkUnavailable, httpx.HTTPError) as exc:
            code = "blocked" if isinstance(exc, PolicyError) else "unavailable"
            reason = "policy" if code == "blocked" else "transport"
            inspection = getattr(exc, "inspection", Inspection(code, None, tuple(hops), reason))
        final_url = inspection.terminal
        hops[:] = inspection.hops
        coverage["active"] = state(inspection.status, method=payload.inspect_method, reason=inspection.reason,
                                   query_omitted=inspection.query_omitted,
                                   terminal_observed=final_url is not None,
                                   initial_origin=initial_origin, terminal_origin=display_origin(final_url))
        chain = observed_chain(hops, final_url)
        coverage["active"]["observed_chain"] = chain
        if inspection.status == "completed":
            coverage["active"]["tls_verified"] = True

    heuristic, signals = heuristics(normalized, hops)
    if inspection and hops and inspection.reason in {"policy", "invalid_redirect"}:
        signals.append({"source": "active", "message":
                        "O LinkGuard bloqueou um redirecionamento. Não abra o link sem confirmar sua origem."})
    providers = ("virustotal", "urlscan")
    terminal_url = httpx.URL(final_url) if final_url else None
    reputation_url = url if payload.reputation_target == "initial" else terminal_url
    rdap_url = url if payload.rdap_target == "initial" else terminal_url
    reputation_origin = display_origin(reputation_url)
    rdap_entry = coverage["rdap"]

    async def collect_rdap(host: str) -> None:
        if remote is None:
            outcome = await lookup_rdap(host)
        else:
            outcome = await remote.request("rdap_lookup", url_origin(rdap_url), scope=payload.rdap_target)
        rdap_entry.update(outcome, result_obtained=outcome["status"] == "completed")

    async def collect_reputation(name: str, origin: str) -> None:
        if remote is None:
            await analyze_provider(name, httpx.URL(origin), coverage[name])
            return
        operation = "vt_history" if name == "virustotal" else "urlscan_history"
        outcome = await remote.request(operation, origin, scope=payload.reputation_target)
        coverage[name]["lookup"].update(outcome)

    async with asyncio.TaskGroup() as tasks:
        for name in providers:
            for entry in coverage[name].values():
                if entry["status"] != "not_requested":
                    entry["origin"] = reputation_origin
                if entry["status"] == "pending" and reputation_origin is None:
                    entry.update(state("unavailable", "O terminal observado é desconhecido.", reason="destination_unknown"))
            if reputation_origin is not None and any(entry["status"] == "pending" for entry in coverage[name].values()):
                tasks.create_task(collect_reputation(name, reputation_origin))
        if rdap_entry["status"] == "pending":
            if rdap_url is None:
                rdap_entry.update(state("unavailable", "O terminal observado é desconhecido.", reason="destination_unknown"))
            else:
                rdap_entry["requested_domain"] = domain_for(rdap_url)
                tasks.create_task(collect_rdap(rdap_url.host))

    signals.extend(provider_signals(coverage))
    initial_domain, terminal_domain = domain_for(url), domain_for(terminal_url)
    initial_tenant, terminal_tenant = tenant_for(url, initial_domain), tenant_for(terminal_url, terminal_domain)
    if coverage["active"]["status"] == "not_requested":
        domain = None if initial_tenant else initial_domain
    else:
        domain = None if terminal_tenant else terminal_domain
    if (rdap_entry.get("status") == "completed" and domain is not None and rdap_entry.get("domain") == domain
            and type(rdap_entry.get("age_days")) is int and 0 <= rdap_entry["age_days"] <= 30):
        signals.append({"source": "rdap", "domain": domain,
                        "message": "Cadastro recente no registro. Avalie junto aos demais sinais."})
    coverage["active"].pop("observed_chain", None)
    result = {
        "ok": True,
        "original_url": display_origin(url),
        "final_url": display_origin(final_url),
        "redirects": chain,
        "heuristics": heuristic,
        "virustotal": coverage["virustotal"],
        "urlscan": coverage["urlscan"],
        "coverage": coverage,
        "signals": signals,
        "verdict": verdict(heuristic["score"], coverage, domain),
        "privacy_notice": "A reputação cobre a origem selecionada. A inspeção pode divergir da navegação real.",
    }
    if inspection is not None:
        omitted = inspection.query_omitted or (not payload.query_origins and bool(url.query))
        result["inspection"] = {"method": payload.inspect_method, "status": inspection.status,
                                "terminal_observed": final_url is not None, "reason": inspection.reason,
                                "query_omitted": omitted}
        if payload.reveal_destination and hops:
            result["observed_url"] = final_url or hops[-1].url
    intermediate_urls = [httpx.URL(hop.url) for hop in (hops[1:-1] if final_url else hops[1:])]
    intermediate_domains = [domain_for(hop_url) for hop_url in intermediate_urls]
    result["domain_identity"] = {
        "initial": initial_domain,
        "intermediate": intermediate_domains,
        "final": terminal_domain,
        "tenant": {
            "initial": initial_tenant,
            "intermediate": [tenant_for(hop_url, base) for hop_url, base in zip(intermediate_urls, intermediate_domains)],
            "final": terminal_tenant,
        },
    }
    return result


def display_origin(url: str | httpx.URL | None) -> str | None:
    if url is None:
        return None
    return url_origin(httpx.URL(url))


def domain_for(url: httpx.URL | None, *, include_private: bool = False) -> str | None:
    if url is None:
        return None
    try:
        return registered_domain(url.host, include_private=include_private)
    except (OSError, UnicodeError, ValueError):
        return None


def tenant_for(url: httpx.URL | None, domain: str | None) -> str | None:
    tenant = domain_for(url, include_private=True)
    return tenant if tenant != domain else None


def operation_costs(coverage: dict, *, via_gateway=False) -> dict[str, int]:
    costs = {}
    if coverage["active"]["status"] == "pending":
        costs.update(active=1, active_egress=MAX_REDIRECTS + 1)
    if via_gateway:
        # Worker-side quotas debit only after mandate and terminal validation.
        return costs
    if coverage["rdap"]["status"] == "pending":
        costs["rdap_lookup"] = 1
    for provider, reservation in (("virustotal", {"vt_lookup": 1, "vt_total": 1}),
                                  ("urlscan", {"urlscan_lookup": 2})):
        entry = coverage[provider]["lookup"]
        if entry["status"] != "pending":
            continue
        blocker = lookup_blocker(provider, provider_available(provider))
        if blocker:
            entry.update(blocker)
        else:
            costs.update(reservation)
    return costs


async def until_disconnect(request: Request, payload: AnalyzeRequest, coverage: dict, hops: list[Hop]) -> dict:
    async def disconnected():
        while (await request.receive())["type"] != "http.disconnect":
            pass

    client = request.app.state.laboratory_gateway
    if client is None:
        work = asyncio.create_task(inspect_link(payload, coverage, hops))
    else:
        work = asyncio.create_task(inspect_link(payload, coverage, hops,
                                               remote=gateway.Analysis(client, payload.url, payload.gateway_consent)))
    watch = asyncio.create_task(disconnected())
    try:
        done, _ = await asyncio.wait((work, watch), return_when=asyncio.FIRST_COMPLETED)
        if work in done:
            return work.result()
        watch.result()
        raise ClientDisconnect
    finally:
        for task in (work, watch):
            task.cancel()
        await asyncio.gather(work, watch, return_exceptions=True)


@routes.get("/", response_class=HTMLResponse)
async def index(request: Request) -> str:
    settings = request.state.guard.settings
    offline = settings.offline or not await request.app.state.egress_check()
    authority = getattr(request.app.state, "web_authority", False)
    laboratory = not offline and (request.app.state.laboratory_gateway is not None or authority)
    return (
        INDEX_HTML.replace("@@NONCE@@", request.state.csp_nonce)
        .replace("@@SHARED_HIDDEN@@", "hidden" if settings.mode == "local" else "")
        .replace("@@GATEWAY_HIDDEN@@", "" if laboratory and not authority else "hidden")
        .replace("@@AUTHORITY_HIDDEN@@", "" if authority else "hidden")
        .replace("@@OFFLINE@@", "true" if offline else "false")
        .replace("@@VT_AVAILABLE@@", "true" if not offline and (laboratory or provider_available("virustotal")) else "false")
        .replace("@@US_AVAILABLE@@", "true" if not offline and (laboratory or provider_available("urlscan")) else "false")
    )


@routes.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@routes.post("/api/analyze", response_model=None)
async def analyze(request: Request) -> dict | JSONResponse:
    guard = request.state.guard
    content_types = request.headers.getlist("content-type")
    encoding = [item.lower() for item in request.headers.getlist("content-encoding")]
    if (
        len(content_types) != 1 or content_types[0].partition(";")[0].strip().lower() != "application/json"
        or encoding not in ([], ["identity"])
    ):
        return guard.failure("unsupported_media_type")
    lengths = request.headers.getlist("content-length")
    if lengths:
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
            return guard.failure("invalid_length")
        if int(lengths[0]) > MAX_REQUEST_BYTES:
            return guard.failure("request_too_large")
    if ANALYSIS_SLOTS.locked():
        return guard.failure("busy")
    await ANALYSIS_SLOTS.acquire()
    coverage = None
    hops: list[Hop] = []
    try:
        async with asyncio.timeout(ANALYSIS_TIMEOUT) as budget:
            body = bytearray()
            async for chunk in request.stream():
                if len(chunk) > MAX_REQUEST_BYTES - len(body):
                    return guard.failure("request_too_large")
                body.extend(chunk)
            payload = parse_analysis(body)
            via_gateway = request.app.state.laboratory_gateway is not None
            if not via_gateway and payload.gateway_consent is not None:
                return guard.failure("invalid_input")
            normalize_analysis(payload)
            wants_external = payload.lookup_virustotal or payload.lookup_urlscan or payload.lookup_rdap
            if request.state.access_role == "analysis" and (
                wants_external or payload.submit_virustotal or payload.submit_urlscan
            ):
                return guard.failure("operation_forbidden")
            wants_network = payload.inspect_active or wants_external
            check = request.app.state.egress_check
            online = wants_network and not guard.settings.offline and await check()
            coverage = requested_coverage(
                payload, offline=guard.settings.offline,
                egress_blocked=wants_network and not guard.settings.offline and not online,
                release_hold=not guard.settings.offline and request.app.state.online_release_hold,
            )
            retry = guard.quota.consume(operation_costs(coverage, via_gateway=via_gateway))
            if retry:
                return guard.failure("rate_limited", retry_after=retry)
            proof = EGRESS_CHECK.set(check) if online else None
            deadline = ANALYSIS_DEADLINE.set(budget.when())
            versions = CONNECTION_IP_VERSIONS.set(guard.settings.connection_ip_versions)
            try:
                result = await until_disconnect(request, payload, coverage, hops)
            finally:
                CONNECTION_IP_VERSIONS.reset(versions)
                ANALYSIS_DEADLINE.reset(deadline)
                if proof is not None:
                    EGRESS_CHECK.reset(proof)
            if coverage["active"]["status"] == "unavailable":
                guard.record("active_unavailable")
            for provider in ("virustotal", "urlscan"):
                for operation in ("lookup", "submission"):
                    if coverage[provider][operation]["status"] == "unavailable":
                        guard.record(f"{provider}_{operation}_unavailable")
            return result
    except (ValidationError, PolicyError):
        return guard.failure("invalid_input")
    except ClientDisconnect:
        return guard.failure("client_disconnected")
    except TimeoutError:
        if coverage is None:
            return guard.failure("deadline")
        active = coverage["active"]
        if active["status"] == "pending" and hops:
            active.update(state("partial", "A análise atingiu o limite de tempo.", reason="deadline",
                                method=payload.inspect_method, terminal_observed=False,
                                query_omitted=any(hop.query_omitted for hop in hops),
                                observed_chain=observed_chain(hops)))
        unfinished = [coverage["passive"], coverage["active"], coverage["rdap"]]
        for name in ("virustotal", "urlscan"):
            unfinished.extend(coverage[name].values())
        for operation in unfinished:
            if operation["status"] == "pending":
                operation.update(state("unavailable", "A análise atingiu o limite de tempo.", reason="deadline"))
        heuristic, signals = heuristics(payload.url, hops)
        signals.extend(provider_signals(coverage))
        return guard.failure("deadline", coverage=coverage, heuristics=heuristic, signals=signals,
                             verdict=verdict(heuristic["score"], coverage, complete=False))
    finally:
        ANALYSIS_SLOTS.release()


async def release_egress_check():
    return ONLINE_RELEASE_APPROVED and await host_egress_available()


def create_app(settings: Settings | None = None, *, quota: Quota | None = None, egress_check=None,
               laboratory_gateway: gateway.Client | None = None) -> FastAPI:
    settings = Settings.from_env() if settings is None else settings
    quota = Quota() if quota is None else quota
    application = FastAPI(
        title="LinkGuard", docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False,
    )
    application.state.egress_check = release_egress_check if egress_check is None else egress_check
    application.state.online_release_hold = egress_check is None and not ONLINE_RELEASE_APPROVED
    application.state.laboratory_gateway = laboratory_gateway
    application.add_middleware(SecurityGate, settings=settings, quota=quota)
    application.include_router(routes)

    @application.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "internal_error")
        allow = (exc.headers or {}).get("Allow")
        return request.state.guard.failure(code, allow=allow)

    return application


app = create_app()


INDEX_HTML = r"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <title>LinkGuard</title>
  <style nonce="@@NONCE@@">
    :root { font-family: Inter, system-ui, sans-serif; color-scheme: dark; }
    body { margin:0; background:#0d1117; color:#e6edf3; }
    main { max-width:820px; margin:auto; padding:28px 16px 60px; }
    h1 { margin-bottom:4px; }
    .sub { color:#9da7b3; margin-top:0; }
    .card { overflow-wrap:anywhere; background:#161b22; border:1px solid #30363d; border-radius:14px; padding:18px; margin:16px 0; }
    input[type=url], input[type=text], input[type=password], select { box-sizing:border-box; width:100%; padding:12px; border-radius:10px; border:1px solid #484f58; background:#0d1117; color:#fff; font-size:16px; }
    button { width:100%; margin-top:12px; padding:13px; border:0; border-radius:10px; font-weight:700; font-size:16px; cursor:pointer; }
    label { display:block; margin-top:12px; color:#c9d1d9; }
    label[hidden] { display:none; }
    small, .muted { color:#9da7b3; }
    pre { white-space:pre-wrap; overflow-wrap:anywhere; background:#0d1117; padding:12px; border-radius:10px; }
    .risk { font-size:22px; font-weight:800; }
    .ok { color:#3fb950; } .warn { color:#d29922; } .bad { color:#f85149; }
    ul { padding-left:22px; }
    [hidden] { display:none !important; }
    main { max-width:680px; line-height:1.52; }
    h1 { font-size:22px; letter-spacing:-.6px; }
    h1::before { content:""; display:inline-block; width:10px; height:15px; margin-right:9px; border:3px solid #5ee3c5; border-radius:10px; transform:rotate(36deg) translateY(3px); }
    h2 { font-size:clamp(22px,5vw,30px); line-height:1.2; letter-spacing:-.7px; margin:6px 0 20px; }
    details { margin-top:16px; border-top:1px solid #344253; padding-top:14px; }
    summary { color:#bcd6f6; cursor:pointer; padding:6px 0; font-weight:600; }
    input[type=checkbox] { width:18px; height:18px; vertical-align:middle; }
    button { background:#293849; color:white; min-height:46px; }
    #consent-label { padding:12px; border:1px solid #d29922; border-radius:10px; }
    #go { background:#79c0ff; color:#0d1117; }
    #online { background:#5ee3c5; color:#082f29; }
    #clear { width:auto; background:transparent; color:#bcd6f6; padding:8px; margin:0; }
    .row { display:flex; justify-content:space-between; align-items:center; }
    .row label { margin:0; font-weight:600; }
    :focus-visible { outline:3px solid #9ed9ff; outline-offset:3px; }
    button:disabled { opacity:.6; cursor:default; }
    small,.muted { color:#b2bfce; font-size:14px; }
    small { display:block; margin-top:6px; }
    .muted:empty { display:none; }
    .risk { margin:0; }
    li { margin:6px 0; }
    #result { scroll-margin-top:16px; }
    @media(max-width:480px){main { padding:10px 12px 44px; } .card { padding:15px; }}
  </style>
</head>
<body>
<main data-offline="@@OFFLINE@@" data-vt="@@VT_AVAILABLE@@" data-us="@@US_AVAILABLE@@">
  <h1>LinkGuard</h1>
  <h2>Vale a pena abrir este link?</h2>

  <section class="card">
    <div class="row"><label for="url">Link para análise</label>
      <button id="clear" type="button">Limpar</button>
    </div>
    <input id="url" aria-label="Link para análise" spellcheck="false" maxlength="4096" type="url" placeholder="Cole o link aqui" autocomplete="off" autocapitalize="off">
    <label id="access-label" @@SHARED_HIDDEN@@>Código de acesso compartilhado
      <input id="access-token" type="password" autocomplete="off" spellcheck="false" maxlength="128">
    </label>
    <div id="online-area" hidden>
      <p id="disclosure">Ao verificar online, você autoriza a visita ao link e aos redirecionamentos. O LinkGuard omite os parâmetros depois de “?”. A visita pode ficar registrada ou consumir um link de uso único.</p>
      <small id="sharing"></small>
      <button id="online" type="button" aria-describedby="disclosure sharing">Verificar destino online</button>
    </div>
    <p id="profile-status" class="muted"></p>
    <button id="passive" type="button" aria-describedby="passive-note">Analisar sem visitar</button>
    <small id="passive-note">Só o seu LinkGuard recebe o link. Não visita sites nem consulta terceiros. Prefira esta opção para senhas, convites e links de acesso.</small>
    <details id="advanced"><summary>Personalizar análise</summary>
    <small>Estas opções só valem para o botão no fim desta seção.</small>
    <button id="complete" type="button">Selecionar consulta completa</button>
    <small id="complete-help">Marca a inspeção, os serviços disponíveis e o RDAP para o destino final. Revise as opções antes de analisar.</small>
    <label><input id="active" type="checkbox"> Inspecionar destino e redirecionamentos por HTTPS</label>
    <small>HEAD envia o caminho e omite a query por padrão. Mesmo HEAD pode registrar a visita ou acionar links de uso único. Revise links de autenticação ou recuperação de senha antes de autorizar a inspeção.</small>
    <details id="inspection-options"><summary>Opções de inspeção</summary>
    <label><input id="get-mode" type="checkbox"> Usar GET em vez de HEAD, sem ler o conteúdo</label>
    <label>Origens HTTPS autorizadas a receber a própria query (opcional, separadas por espaço)
      <input id="query-origins" type="text" maxlength="2048" autocomplete="off" spellcheck="false">
    </label>
    <label><input id="reveal-request" type="checkbox"> Receber o destino integral nesta análise para revelação manual</label>
    </details>
    <label>Origem da reputação
      <select id="reputation-target"><option value="initial">Inicial</option><option value="final">Final observada</option></select>
    </label>
    <label><input id="vt-lookup" type="checkbox"> Consultar reputação no VirusTotal</label>
    <label><input id="us-lookup" type="checkbox"> Consultar reputação no urlscan.io</label>
    <small>A consulta de reputação envia somente a origem. O VirusTotal pode incluir a origem consultada no conjunto compartilhado. Use somente origens que você autoriza compartilhar.</small>
    <label><input id="rdap" type="checkbox"> Consultar cadastro RDAP do domínio registrável</label>
    <label>Domínio para o RDAP
      <select id="rdap-target"><option value="initial">Da entrada</option><option value="final">Do terminal observado</option></select>
    </label>
    <small>O registro recebe apenas o domínio registrável. A idade do cadastro é um dado contextual.</small>
    <label id="gateway-consent-label" @@GATEWAY_HIDDEN@@>Mandatos emitidos pela autoridade do laboratório
      <input id="gateway-consent" type="password" maxlength="1024" autocomplete="off" spellcheck="false">
    </label>
    <small @@AUTHORITY_HIDDEN@@>Ao analisar, você autoriza as operações marcadas. Se escolher o terminal, as consultas enviam somente a origem ou o domínio do destino que o LinkGuard conseguir confirmar.</small>
    <label id="consent-label"><input id="sensitive-consent" type="checkbox"> <span id="consent-text"></span></label>
    <p id="options-error" class="warn" role="alert" tabindex="-1" hidden></p>
    <button id="go" type="button">Analisar com estas opções</button>
    </details>
  </section>
  <section id="result" class="card" aria-live="polite" tabindex="-1" hidden></section>
  <div id="tools" hidden>

    <button id="copy" type="button" disabled>Copiar resumo sem endereços</button>
    <p id="copy-status" class="muted" role="status"></p>
  </div>
</main>
<script nonce="@@NONCE@@">
const result = document.getElementById("result");
const go = document.getElementById("go");
const copy = document.getElementById("copy");
const copyStatus = document.getElementById("copy-status");
const profile = document.querySelector("main").dataset;
const operations = ["active", "vt-lookup", "us-lookup", "get-mode", "sensitive-consent", "reveal-request", "rdap"];
const el = id => document.getElementById(id);
const offline = profile.offline === "true";
const manual = el("gateway-consent-label").hidden === false;
const histories = [profile.vt === "true" && "VirusTotal", profile.us === "true" && "urlscan.io"].filter(Boolean);
el("online-area").hidden = offline || manual;
el("advanced").hidden = offline;
el("profile-status").textContent = offline ? "Verificação online indisponível nesta sessão."
  : manual ? "Use Personalizar análise para informar a autorização do laboratório." : "";
el("sharing").textContent = (histories.length
  ? "Consultaremos o endereço do site final, sem o caminho, em " + histories.join(" e ") + ". " : "")
  + (profile.vt === "true" ? "O VirusTotal pode compartilhar esse endereço. " : "")
  + "O registro do domínio final recebe só o domínio. Nenhuma nova varredura é solicitada.";
function busy(value) {
  go.disabled = el("online").disabled = el("passive").disabled = value;
  el("url").readOnly = value;
}
for (const id of ["vt-lookup", "us-lookup"]) {
  document.getElementById(id).disabled = profile[id.startsWith("vt") ? "vt" : "us"] !== "true";
}
for (const id of ["active", "get-mode", "query-origins", "sensitive-consent", "reveal-request",
                  "rdap", "reputation-target", "rdap-target"]) {
  document.getElementById(id).disabled = profile.offline === "true";
}
const field = id => document.getElementById(id);
const origins = () => field("query-origins").disabled ? [] :
  field("query-origins").value.trim().split(/\s+/).filter(Boolean);
const optionsError = field("options-error");
function updateConsent() {
  optionsError.hidden = true;
  const sites = origins();
  const get = field("get-mode").checked;
  const required = get || sites.length > 0;
  field("consent-label").hidden = profile.offline === "true" || (!field("active").checked && !required);
  field("consent-text").textContent = (required ? "Obrigatório. " : "Opcional. ")
    + "Autorizo a inspeção de links sensíveis na origem inicial e nas origens indicadas"
    + (get ? " com GET" : " com HEAD") + "."
    + (sites.length ? " Cada origem a seguir poderá receber seus próprios parâmetros: " + sites.join(", ") + "." : "");
}
for (const id of ["active", "get-mode", "query-origins"]) {
  field(id).oninput = () => {
    field("sensitive-consent").checked = false;
    updateConsent();
  };
}
field("sensitive-consent").onchange = updateConsent;
field("complete").hidden = field("complete-help").hidden = profile.offline === "true";
field("complete").onclick = () => {
  if (profile.offline === "true") return;
  for (const id of ["active", "vt-lookup", "us-lookup", "rdap"]) {
    field(id).checked = !field(id).disabled;
  }
  field("reputation-target").value = field("rdap-target").value = "final";
  field("sensitive-consent").checked = false;
  updateConsent();
};
updateConsent();
let controller;
let copyReport;
function resetResult() {
  result.hidden = el("tools").hidden = true;
  result.textContent = copyStatus.textContent = "";
  copyReport = undefined;
  copy.disabled = true;
}
document.getElementById("clear").onclick = () => {
  controller?.abort();
  controller = undefined;
  for (const id of operations) document.getElementById(id).checked = false;
  document.getElementById("url").value = "";
  document.getElementById("access-token").value = "";
  document.getElementById("gateway-consent").value = "";
  document.getElementById("query-origins").value = "";
  document.getElementById("reputation-target").value = "initial";
  document.getElementById("rdap-target").value = "initial";
  updateConsent();
  resetResult();
  el("advanced").open = false;
  busy(false);
};
el("url").oninput = () => {
  field("sensitive-consent").checked = false;
  updateConsent();
  resetResult();
};
copy.onclick = async () => {
  if (!copyReport) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(copyReport, null, 2));
    copyStatus.textContent = "Resumo sem endereços copiado.";
  } catch {
    copyStatus.textContent = "Não foi possível copiar o relatório.";
  }
};
const statusLabels = {
  completed:"Concluída", pending:"Pendente", partial:"Parcial, terminal desconhecido",
  not_requested:"Não solicitada", unavailable:"Indisponível",
  blocked:"Bloqueada", not_found:"Relatório ausente", no_data:"Sem dados conclusivos",
  no_indicators:"Sem indícios", indicators:"Sinais detectados", submitted:"Aceita para análise, sem resultado",
  skipped:"Não efetuada"
};
const verdictLevels = ["ALTO RISCO", "CAUTELA", "SEM INDÍCIOS", "INCONCLUSIVO"];
const signalSources = ["passive", "active", "virustotal", "urlscan", "rdap"];
function sanitizedCoverage(item) {
  const counts = {};
  for (const name of ["malicious", "suspicious", "harmless"]) {
    const value = item.counts?.[name];
    if (Number.isInteger(value) && value >= 0 && value <= 10000) counts[name] = value;
  }
  return {
    status: typeof item.status === "string" && Object.hasOwn(statusLabels, item.status) ? item.status : undefined,
    counts: Object.keys(counts).length ? counts : undefined,
    score: Number.isInteger(item.score) && item.score >= -100 && item.score <= 100 ? item.score : undefined,
    freshness: ["recent", "stale", "unknown"].includes(item.freshness) ? item.freshness : undefined,
    analyzed_at: typeof item.analyzed_at === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$/.test(item.analyzed_at)
      ? item.analyzed_at : undefined,
    result_obtained: typeof item.result_obtained === "boolean" ? item.result_obtained : undefined,
    visibility: ["public", "unlisted", "private"].includes(item.visibility) ? item.visibility : undefined
  };
}
function signalList(signals) {
  return signals.map(signal => {
    const source = {virustotal:"VirusTotal", urlscan:"urlscan.io", rdap:"RDAP"}[signal.source];
    return "<li>" + esc((source ? source + " · " : "") + signal.message) + "</li>";
  }).join("");
}
function coverageList(coverage) {
  const rows = [
    ["Análise passiva", coverage.passive], ["Inspeção ativa", coverage.active],
    ["VirusTotal · consulta", coverage.virustotal.lookup],
    ["VirusTotal · submissão", coverage.virustotal.submission],
    ["urlscan.io · consulta", coverage.urlscan.lookup],
    ["urlscan.io · submissão", coverage.urlscan.submission],
    ["Cadastro RDAP", coverage.rdap]
  ];
  return rows.map(([label, value]) => {
    const counts = value.counts ? " · maliciosos " + value.counts.malicious
      + ", suspeitos " + value.counts.suspicious + ", inofensivos " + value.counts.harmless : "";
    const age = value.freshness === "unknown" ? " · data desconhecida" : value.analyzed_at
      ? " · " + value.analyzed_at + (value.freshness === "stale" ? " (dado antigo)" : "") : "";
    const target = value.scope ? " · " + (value.scope === "final" ? "final" : "inicial") : "";
    const registration = value.registered_at ? " · " + value.domain + " · " + value.age_days + " dias" : "";
    const visibility = value.visibility ? " · visibilidade " + value.visibility : "";
    const outcome = value.result_obtained === false ? " · sem resultado analítico" : "";
    const score = Number.isInteger(value.score) ? " · pontuação " + value.score : "";
    const detail = target + (value.origin ? " · " + value.origin : "") + registration + visibility + outcome + score
      + (value.detail ? " (" + value.detail + ")" : "") + counts + age;
    return "<li>" + esc(label + " · " + (statusLabels[value.status] || value.status) + detail) + "</li>";
  }).join("");
}
function explain(d) {
  const c = d.coverage;
  const notes = [];
  const history = [c.virustotal.lookup, c.urlscan.lookup].filter(x => x.status !== "not_requested");
  const reason = d.inspection?.reason || c.active.reason;
  const causes = {
    method_not_supported:"O site recusou a verificação sem conteúdo. Uma nova tentativa com GET exige sua autorização.",
    sensitive_confirmation:"O link pode dar acesso a uma conta. Confirme a origem antes de tentar de novo.",
    transport:"Falha de conexão.", network_unavailable:"Falha de conexão.", timeout:"O tempo de espera terminou.",
    policy:"A política de segurança impediu a visita.", cycle:"O site redirecionou de volta a um endereço anterior.",
    redirect_limit:"O link passou por sites demais.", invalid_redirect:"O redirecionamento é inválido. Evite abrir o link.",
    egress_policy:"A proteção de rede não está pronta.", http_status:"O site não confirmou o destino."
  };
  if (c.active.status === "not_requested") notes.push("O LinkGuard não visitou o link. O destino após possíveis redirecionamentos é desconhecido.");
  else if (!d.final_url) notes.push("Destino não confirmado. " + (Object.hasOwn(causes, reason) ? causes[reason] : "Não foi possível concluir a visita."));
  if (d.inspection?.query_omitted) notes.push("Parâmetros omitidos. O link original pode levar a outro lugar.");
  if (d.final_url && d.final_url !== d.original_url && history.some(x => x.scope === "initial"))
    notes.push("Você pediu o histórico do site inicial. A reputação do destino continua desconhecida.");
  if (!history.length) notes.push("Nenhum histórico de reputação foi solicitado.");
  for (const [name, item] of [["VirusTotal", c.virustotal.lookup], ["urlscan.io", c.urlscan.lookup]]) {
    if (item.status === "not_requested") continue;
    const message = item.reason === "provider_configuration" ? "sem chave válida nesta instalação"
      : item.reason === "deadline" ? "o tempo de espera terminou"
      : item.reason === "provider_cooldown" || item.reason === "rate_limited" ? "limite de consultas atingido. Tente mais tarde"
      : item.status === "no_data" && item.score === 0 ? "pontuação zero é neutra. O relatório não permite concluir se há risco"
      : item.status === "no_data" ? "o relatório não permite concluir se há risco"
      : item.status === "no_indicators" ? "sem alertas no histórico consultado"
      : (statusLabels[item.status] || "sem resposta conclusiva");
    notes.push(name + " — " + message + (item.freshness === "stale" ? " (relatório antigo)" : "") + ".");
  }
  if (c.rdap.status !== "not_requested") {
    const age = c.rdap.age_days;
    notes.push(c.rdap.status === "completed" && Number.isInteger(age)
      ? "Idade do domínio consultado em dias — " + age + "."
      : "A idade do domínio não foi confirmada.");
  }
  if (d.verdict.level === "INCONCLUSIVO" && d.heuristics.score > 0)
    notes.push("O próprio endereço tem sinais de atenção, mesmo que os históricos não apontem ameaças.");
  return notes.map(note => "<li>" + esc(note) + "</li>").join("");
}
go.onclick = () => runAnalysis("custom");
el("passive").onclick = () => runAnalysis("passive");
el("online").onclick = () => runAnalysis("online");
async function runAnalysis(mode) {
  const online = mode === "online";
  const custom = mode === "custom";
  if (controller || (online && (offline || manual)) || (custom && offline)) return;
  resetResult();
  optionsError.hidden = true;
  if (!el("url").value.trim()) {
    result.hidden = false;
    result.textContent = "Cole um link para analisar.";
    el("url").focus?.();
    return;
  }
  const needsConsent = field("get-mode").checked || origins().length > 0;
  if (custom && needsConsent && (!field("active").checked || !field("sensitive-consent").checked)) {
    field("inspection-options").open = true;
    optionsError.textContent = !field("active").checked
      ? "Ative Inspecionar ou desmarque GET e apague as origens nas opções de inspeção."
      : "Marque a autorização acima para usar GET ou enviar parâmetros. Nenhuma consulta foi enviada.";
    optionsError.hidden = false;
    optionsError.focus();
    return;
  }
  let gatewayConsent;
  const consentInput = el("gateway-consent");
  if (custom && manual && consentInput.value) {
    const value = consentInput.value;
    consentInput.value = "";
    try {
      gatewayConsent = JSON.parse(value);
    } catch {
      el("access-token").value = "";
      optionsError.textContent = "O mandato contém JSON inválido. Confira o formato e informe os dados novamente. Nenhuma consulta foi enviada.";
      optionsError.hidden = false;
      optionsError.focus();
      return;
    }
  }
  const request = new AbortController();
  controller = request;
  const chosen = id => {
    const checkbox = document.getElementById(id);
    if (online) return !checkbox.disabled && ["active", "vt-lookup", "us-lookup", "rdap"].includes(id);
    return Boolean(custom && !checkbox.disabled && checkbox.checked);
  };
  result.hidden = false;
  result.innerHTML = "<p>Analisando…</p>";
  busy(true);
  try {
    const headers = {"Content-Type":"application/json"};
    const tokenInput = document.getElementById("access-token");
    if (!document.getElementById("access-label").hidden) {
      if (tokenInput.value) headers.Authorization = "Bearer " + tokenInput.value;
      tokenInput.value = "";
    }
    const response = await fetch("/api/analyze", {
      method:"POST",
      headers,
      credentials:"omit",
      redirect:"error",
      signal:request.signal,
      body:JSON.stringify({
        url:document.getElementById("url").value,
        inspect_active:chosen("active"),
        lookup_virustotal:chosen("vt-lookup"),
        lookup_urlscan:chosen("us-lookup"),
        inspect_method:chosen("get-mode") ? "GET" : "HEAD",
        confirm_sensitive:chosen("sensitive-consent"),
        query_origins: custom ? origins() : [],
        reveal_destination:chosen("reveal-request"),
        reputation_target:online ? "final" : !custom ? "initial" : document.getElementById("reputation-target").value,
        lookup_rdap:chosen("rdap"),
        rdap_target:online ? "final" : !custom ? "initial" : document.getElementById("rdap-target").value,
        gateway_consent:gatewayConsent
      })
    });
    if (!(response.headers.get("content-type") || "").split(";", 1)[0].trim().toLowerCase().endsWith("/json")) {
      throw new Error();
    }
    const d = await response.json();
    if (controller !== request) return;
    if (!d || !response.ok || d.ok !== true) {
      const coverage = d?.coverage ? "<h3>Cobertura</h3><ul>" + coverageList(d.coverage) + "</ul>" : "";
      const message = d?.code === "operation_forbidden"
        ? "Seu código não permite as consultas externas. Use um código com essa permissão ou analise sem visitar."
        : d?.error || "Não foi possível concluir a requisição.";
      result.innerHTML = `<p class="bad"><strong>${esc(message)}</strong></p>${coverage}`;
      if (d?.code === "deadline" && d.verdict) {
        result.innerHTML += "<h3>Resultado parcial</h3><p><strong>" + esc(d.verdict.level) + "</strong> · "
          + esc(d.verdict.recommendation) + "</p>";
        if (d.signals?.length) result.innerHTML += "<h3>Alertas observados</h3><ul>" + signalList(d.signals) + "</ul>";
      }
      if (d?.coverage?.active?.observed_chain?.length) {
        const chain = document.createElement("pre");
        chain.textContent = JSON.stringify(d.coverage.active.observed_chain, null, 2);
        result.append(chain);
      }
      return;
    }
    copyReport = {
      verdict:verdictLevels.includes(d.verdict.level) ? d.verdict.level : "INCONCLUSIVO",
      scope:"origem para reputação; relatório sem URLs nem hostnames",
      coverage:{
        passive:sanitizedCoverage(d.coverage.passive), active:sanitizedCoverage(d.coverage.active),
        virustotal:{lookup:sanitizedCoverage(d.coverage.virustotal.lookup),submission:sanitizedCoverage(d.coverage.virustotal.submission)},
        urlscan:{lookup:sanitizedCoverage(d.coverage.urlscan.lookup),submission:sanitizedCoverage(d.coverage.urlscan.submission)},
        rdap:{...sanitizedCoverage(d.coverage.rdap),
          age_days:Number.isInteger(d.coverage.rdap.age_days) && d.coverage.rdap.age_days >= 0
            && d.coverage.rdap.age_days <= 100000 ? d.coverage.rdap.age_days : undefined}
      },
      signal_counts:d.signals.reduce((counts, signal) => {
        if (signalSources.includes(signal.source)) counts[signal.source] = (counts[signal.source] || 0) + 1;
        return counts;
      }, Object.create(null))
    };
    copy.disabled = el("tools").hidden = false;
    const cls = d.verdict.level === "ALTO RISCO" ? "bad" : d.verdict.level === "SEM INDÍCIOS" ? "ok" : "warn";
    const warnings = d.signals.length ? signalList(d.signals) : "<li>Nenhum sinal detectado na cobertura disponível.</li>";
    const positives = d.heuristics.positives.map(x=>`<li>${esc(x)}</li>`).join("");
    const guidance = d.verdict.level === "INCONCLUSIVO"
      ? "Ainda não dá para confirmar o risco. Se não esperava este link, fale com quem enviou por outro canal."
      : d.verdict.level === "SEM INDÍCIOS"
        ? "Nenhum alerta nas fontes consultadas. Isso não garante que a página seja segura."
        : d.verdict.recommendation;
    result.innerHTML = `
      <h2 class="risk ${cls}">${esc(d.verdict.level)}</h2>
      <p>${esc(guidance)}</p>
      ${d.final_url ? `<strong>Site de destino</strong><pre>${esc(d.final_url)}</pre>` : ""}
      ${d.signals.length ? `<h3>O que chamou atenção</h3><ul>${warnings}</ul>` : ""}
      <h3>Cobertura da análise</h3><ul>${explain(d)}</ul>
      <details><summary>Ver relatório técnico</summary>
        <p>Site inicial · ${esc(d.original_url)}</p>
        <p>${esc(d.verdict.recommendation)}</p>
        <ul>${coverageList(d.coverage)}</ul>
        ${positives ? `<h3>Sinais positivos</h3><ul>${positives}</ul>` : ""}
        <p>${esc(d.privacy_notice || "")}</p>
        <pre>${esc(JSON.stringify({verdict:d.verdict, inspection:d.inspection, redirects:d.redirects,
          domain_identity:d.domain_identity, heuristics:d.heuristics, coverage:d.coverage, signals:d.signals}, null, 2))}</pre>
      </details>`;
    if (d.observed_url) {
      const reveal = document.createElement("button");
      reveal.type = "button";
      reveal.textContent = "Revelar endereço observado como texto";
      reveal.onclick = () => {
        const observed = document.createElement("pre");
        observed.textContent = d.observed_url;
        reveal.replaceWith(observed);
      };
      result.append(reveal);
    }
  } catch {
    if (controller === request && !request.signal.aborted) {
      result.textContent = "Não foi possível concluir a requisição.";
    }
  } finally {
    if (controller === request) {
      controller = undefined;
      busy(false);
      result.focus?.();
    }
  }
}
function esc(v) {
  return String(v).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
}
</script>
</body>
</html>"""
