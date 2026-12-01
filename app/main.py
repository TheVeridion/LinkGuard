from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx
from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import ClientDisconnect

from .network import Hop, MAX_URL_LENGTH, NetworkUnavailable, PolicyError, normalize_url, resolve_redirects
from .providers import analyze_provider, provider_available, state
from .security import Quota, SecurityGate, Settings


routes = APIRouter()
MAX_REQUEST_BYTES = 64 * 1024
ANALYSIS_TIMEOUT = 12.0
ANALYSIS_SLOTS = asyncio.Semaphore(4)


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


def hostname_matches(host: str, expected: str) -> bool:
    return host == expected or host.endswith("." + expected)


def heuristics(original: str, final: str, hops: list[Hop]) -> dict[str, Any]:
    p = urlsplit(final)
    host = (p.hostname or "").lower()
    labels = host.split(".")
    warnings: list[str] = []
    positives: list[str] = []
    score = 0

    if p.scheme == "https":
        positives.append("A URL declara HTTPS. TLS não verificado pela análise passiva.")
    else:
        warnings.append("A URL usa HTTP sem TLS.")
        score += 25

    if len(hops) > 3:
        warnings.append(f"Cadeia longa de redirecionamentos: {len(hops) - 1}.")
        score += 10

    original_host = (urlsplit(original).hostname or "").lower()
    if original_host in SHORTENERS:
        warnings.append("O link original usa encurtador e oculta o destino.")
        score += 8

    if len(host) > 50 or len(labels) > 5:
        warnings.append("Domínio excessivamente longo ou com muitos subdomínios.")
        score += 12

    if "xn--" in host:
        warnings.append("Domínio internacionalizado/Punycode; pode haver caracteres visualmente enganosos.")
        score += 18

    url_text = (host + unquote(p.path + "?" + p.query, errors="replace")[:MAX_URL_LENGTH]).lower()
    found_words = sorted(word for word in SUSPICIOUS_WORDS if word in url_text)
    if found_words:
        warnings.append("Termos sensíveis na URL: " + ", ".join(found_words[:8]) + ".")
        score += min(20, len(found_words) * 4)

    for brand, official_domains in BRANDS.items():
        if brand in re.split(r"[.-]", host):
            if not any(hostname_matches(host, official) for official in official_domains):
                warnings.append(f"Possível imitação da marca '{brand}' em domínio não oficial.")
                score += 35

    if re.search(r"\d{5,}", host):
        warnings.append("O domínio contém uma sequência numérica incomum.")
        score += 7

    score = min(score, 100)
    return {
        "score": score,
        "warnings": warnings,
        "positives": positives,
    }


def verdict(heuristic_score: int, coverage: dict) -> dict[str, str]:
    lookups = [coverage[name]["lookup"] for name in ("virustotal", "urlscan")]
    if heuristic_score >= 60 or any(lookup.get("level") == "high" for lookup in lookups):
        return {
            "level": "ALTO RISCO",
            "recommendation": "Não abra e não forneça dados. Confirme o endereço pelo canal oficial.",
        }
    if heuristic_score >= 25 or any(lookup["status"] == "indicators" for lookup in lookups):
        return {
            "level": "CAUTELA",
            "recommendation": "Foi detectado sinal de risco. Confirme o endereço pelo canal oficial.",
        }
    active_available = coverage["active"]["status"] in {"completed", "not_requested"}
    if (
        heuristic_score == 0
        and active_available
        and all(lookup["status"] in {"no_indicators", "not_requested"} for lookup in lookups)
        and any(lookup["status"] == "no_indicators" for lookup in lookups)
    ):
        return {
            "level": "SEM INDÍCIOS",
            "recommendation": "As consultas com resultado não sinalizaram a origem. O caminho e a página não foram avaliados pelos provedores.",
        }
    return {
        "level": "INCONCLUSIVO",
        "recommendation": "A cobertura disponível não sustenta uma avaliação negativa de ameaça.",
    }


def requested_coverage(payload: AnalyzeRequest, offline: bool = False) -> dict:
    def operation(requested: bool) -> dict:
        if not requested:
            return state("not_requested")
        return state("unavailable", "Operação de rede indisponível no perfil offline.") if offline else state("pending")

    return {
        "passive": state("pending"),
        "active": operation(payload.inspect_active),
        "virustotal": {
            "lookup": operation(payload.lookup_virustotal),
            "submission": operation(payload.submit_virustotal),
        },
        "urlscan": {
            "lookup": operation(payload.lookup_urlscan),
            "submission": operation(payload.submit_urlscan),
        },
    }


async def inspect_link(payload: AnalyzeRequest, coverage: dict) -> dict:
    normalized = normalize_url(payload.url)
    url = httpx.URL(normalized)
    final_url, hops = None, []
    heuristic = heuristics(normalized, normalized, hops)
    signals = [{"source": "passive", "message": warning} for warning in heuristic["warnings"]]
    coverage["passive"] = state("completed")
    if coverage["active"]["status"] == "pending":
        try:
            final_url, hops = await resolve_redirects(normalized)
        except PolicyError:
            coverage["active"] = state("blocked", "O destino não atende à política de inspeção ativa.")
        except (NetworkUnavailable, httpx.HTTPError):
            coverage["active"] = state("unavailable", "O destino não pôde ser inspecionado.")
        else:
            coverage["active"] = state("completed", tls_verified=True)
            observed = dict.fromkeys([*(hop.url for hop in hops), final_url])
            for inspected in observed:
                active_heuristic = heuristics(normalized, inspected, hops)
                for warning in active_heuristic["warnings"]:
                    if warning not in heuristic["warnings"]:
                        signals.append({"source": "active", "message": warning})
                        heuristic["warnings"].append(warning)
                heuristic["score"] = max(heuristic["score"], active_heuristic["score"])
            heuristic["positives"] = ["TLS verificado nos saltos HTTPS observados pela inspeção HEAD."]
    providers = ("virustotal", "urlscan")
    async with asyncio.TaskGroup() as tasks:
        for name in providers:
            if any(entry["status"] == "pending" for entry in coverage[name].values()):
                tasks.create_task(analyze_provider(name, url, coverage[name]))
    for name in providers:
        lookup = coverage[name]["lookup"]
        if lookup["status"] == "indicators":
            signals.append({
                "source": name,
                "message": "O provedor retornou sinais de risco para a origem.",
                "level": lookup["level"],
            })
    return {
        "ok": True,
        "original_url": display_origin(url),
        "final_url": display_origin(final_url),
        "redirects": [
            {"url": display_origin(hop.url), "status_code": hop.status_code, "location": display_origin(hop.location)}
            for hop in hops
        ],
        "heuristics": heuristic,
        "virustotal": coverage["virustotal"],
        "urlscan": coverage["urlscan"],
        "coverage": coverage,
        "signals": signals,
        "verdict": verdict(heuristic["score"], coverage),
        "privacy_notice": "A resposta exibe apenas origens. A reputação cobre esquema e host. A inspeção HEAD sem query pode divergir da navegação real.",
    }


def display_origin(url: str | httpx.URL | None) -> str | None:
    if url is None:
        return None
    return str(httpx.URL(url).copy_with(path="/", query=None, fragment=None))


def operation_costs(payload: AnalyzeRequest) -> dict[str, int]:
    flags = (
        ("active", payload.inspect_active, 1),
        ("vt_lookup", payload.lookup_virustotal, 1),
        ("urlscan_lookup", payload.lookup_urlscan, 2),
        ("vt_submit", payload.submit_virustotal, 1),
        ("urlscan_submit", payload.submit_urlscan, 1),
    )
    return {name: units for name, enabled, units in flags if enabled}


async def until_disconnect(request: Request, payload: AnalyzeRequest, coverage: dict) -> dict:
    async def disconnected():
        while (await request.receive())["type"] != "http.disconnect":
            pass

    work = asyncio.create_task(inspect_link(payload, coverage))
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
    return (
        INDEX_HTML.replace("@@NONCE@@", request.state.csp_nonce)
        .replace("@@SHARED_HIDDEN@@", "hidden" if settings.mode == "local" else "")
        .replace("@@OFFLINE@@", "true" if settings.offline else "false")
        .replace("@@VT_AVAILABLE@@", "true" if not settings.offline and provider_available("virustotal") else "false")
        .replace("@@US_AVAILABLE@@", "true" if not settings.offline and provider_available("urlscan") else "false")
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
    try:
        async with asyncio.timeout(ANALYSIS_TIMEOUT):
            body = bytearray()
            async for chunk in request.stream():
                if len(chunk) > MAX_REQUEST_BYTES - len(body):
                    return guard.failure("request_too_large")
                body.extend(chunk)
            payload = AnalyzeRequest.model_validate_json(body)
            costs = operation_costs(payload)
            if request.state.access_role == "analysis" and any(name != "active" for name in costs):
                return guard.failure("operation_forbidden")
            retry = guard.quota.consume({} if guard.settings.offline else costs)
            if retry:
                return guard.failure("rate_limited", retry_after=retry)
            coverage = requested_coverage(payload, guard.settings.offline)
            result = await until_disconnect(request, payload, coverage)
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
        unfinished = [coverage["passive"], coverage["active"]]
        for name in ("virustotal", "urlscan"):
            unfinished.extend(coverage[name].values())
        for operation in unfinished:
            if operation["status"] == "pending":
                operation.update(state("unavailable", "A análise atingiu o limite de tempo."))
        return guard.failure("deadline", coverage=coverage)
    finally:
        ANALYSIS_SLOTS.release()


def create_app(settings: Settings | None = None, *, quota: Quota | None = None) -> FastAPI:
    settings = Settings.from_env() if settings is None else settings
    quota = Quota() if quota is None else quota
    application = FastAPI(
        title="LinkGuard", docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False,
    )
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
    .card { background:#161b22; border:1px solid #30363d; border-radius:14px; padding:18px; margin:16px 0; }
    input[type=url] { box-sizing:border-box; width:100%; padding:14px; border-radius:10px; border:1px solid #484f58; background:#0d1117; color:#fff; font-size:16px; }
    button { width:100%; margin-top:12px; padding:13px; border:0; border-radius:10px; font-weight:700; font-size:16px; cursor:pointer; }
    label { display:block; margin-top:12px; color:#c9d1d9; }
    label[hidden] { display:none; }
    small, .muted { color:#9da7b3; }
    pre { white-space:pre-wrap; overflow-wrap:anywhere; background:#0d1117; padding:12px; border-radius:10px; }
    .risk { font-size:22px; font-weight:800; }
    .ok { color:#3fb950; } .warn { color:#d29922; } .bad { color:#f85149; }
    ul { padding-left:22px; }
    details { margin-top:12px; }
  </style>
</head>
<body>
<main data-offline="@@OFFLINE@@" data-vt="@@VT_AVAILABLE@@" data-us="@@US_AVAILABLE@@">
  <h1>LinkGuard</h1>
  <p class="sub">Análise passiva local. Ative apenas as operações de rede que deseja autorizar.</p>

  <section class="card">
    <input id="url" type="url" placeholder="Cole o link aqui" autocomplete="off" autocapitalize="off">
    <label id="access-label" @@SHARED_HIDDEN@@>Token do acesso compartilhado
      <input id="access-token" type="password" autocomplete="off" spellcheck="false" maxlength="128">
    </label>
    <label><input id="active" type="checkbox"> Inspecionar destino e redirecionamentos por HTTPS</label>
    <small>A inspeção HEAD envia o caminho sem a query. O resultado pode divergir da navegação real.</small>
    <label><input id="vt-lookup" type="checkbox"> Consultar reputação no VirusTotal</label>
    <label><input id="vt" type="checkbox"> Submeter a origem ao VirusTotal</label>
    <label><input id="us-lookup" type="checkbox"> Consultar reputação no urlscan.io</label>
    <label><input id="us" type="checkbox"> Submeter a origem ao urlscan.io com visibilidade privada</label>
    <small>A reputação cobre esquema e host. A avaliação da URL completa também exige caminho e query. Consultar ou submeter no VirusTotal pode disponibilizar a origem à comunidade. No urlscan.io, o pedido de submissão usa visibilidade privada. Use somente origens que você autoriza compartilhar.</small>
    <p id="profile-status" class="muted"></p>
    <button id="go">Analisar</button>
    <button id="clear" type="button">Limpar</button>
    <button id="copy" type="button" disabled>Copiar relatório sanitizado</button>
    <p id="copy-status" class="muted" role="status"></p>
  </section>

  <section id="result" class="card" hidden></section>
</main>
<script nonce="@@NONCE@@">
const result = document.getElementById("result");
const go = document.getElementById("go");
const copy = document.getElementById("copy");
const copyStatus = document.getElementById("copy-status");
const profile = document.querySelector("main").dataset;
const operations = ["active", "vt-lookup", "vt", "us-lookup", "us"];
document.getElementById("profile-status").textContent = profile.offline === "true"
  ? "Perfil offline. Apenas análise passiva disponível."
  : "Operações habilitadas exigem consentimento e, no modo compartilhado, a permissão correspondente.";
document.getElementById("active").disabled = profile.offline === "true";
for (const id of operations.slice(1)) {
  document.getElementById(id).disabled = profile[id.startsWith("vt") ? "vt" : "us"] !== "true";
}
let controller;
let copyReport;
document.getElementById("clear").onclick = () => {
  controller?.abort();
  controller = undefined;
  for (const id of operations) document.getElementById(id).checked = false;
  document.getElementById("url").value = "";
  document.getElementById("access-token").value = "";
  result.textContent = "";
  result.hidden = true;
  copyReport = undefined;
  copy.disabled = true;
  copyStatus.textContent = "";
  go.disabled = false;
};
copy.onclick = async () => {
  if (!copyReport) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(copyReport, null, 2));
    copyStatus.textContent = "Relatório sanitizado copiado.";
  } catch {
    copyStatus.textContent = "Não foi possível copiar o relatório.";
  }
};
const statusLabels = {
  completed:"Concluída", not_requested:"Não solicitada", unavailable:"Indisponível",
  blocked:"Bloqueada", not_found:"Relatório ausente", no_data:"Sem dados conclusivos",
  no_indicators:"Sem indícios", indicators:"Sinais detectados", submitted:"Submetida",
  skipped:"Não efetuada"
};
function coverageList(coverage) {
  const rows = [
    ["Análise passiva", coverage.passive], ["Inspeção ativa", coverage.active],
    ["VirusTotal · consulta", coverage.virustotal.lookup],
    ["VirusTotal · submissão", coverage.virustotal.submission],
    ["urlscan.io · consulta", coverage.urlscan.lookup],
    ["urlscan.io · submissão", coverage.urlscan.submission]
  ];
  return rows.map(([label, value]) => {
    const counts = value.counts ? " · maliciosos " + value.counts.malicious
      + ", suspeitos " + value.counts.suspicious + ", inofensivos " + value.counts.harmless : "";
    const age = value.freshness === "unknown" ? " · data desconhecida" : value.analyzed_at
      ? " · " + value.analyzed_at + (value.freshness === "stale" ? " (dado antigo)" : "") : "";
    const detail = (value.detail ? " (" + value.detail + ")" : "") + counts + age;
    return "<li>" + esc(label + " · " + (statusLabels[value.status] || value.status) + detail) + "</li>";
  }).join("");
}
go.onclick = async () => {
  const request = new AbortController();
  controller = request;
  copyReport = undefined;
  copy.disabled = true;
  copyStatus.textContent = "";
  const chosen = id => {
    const checkbox = document.getElementById(id);
    return !checkbox.disabled && checkbox.checked;
  };
  result.hidden = false;
  result.innerHTML = "<p>Analisando…</p>";
  go.disabled = true;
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
        submit_virustotal:chosen("vt"),
        lookup_urlscan:chosen("us-lookup"),
        submit_urlscan:chosen("us")
      })
    });
    if (!(response.headers.get("content-type") || "").split(";", 1)[0].trim().toLowerCase().endsWith("/json")) {
      throw new Error();
    }
    const d = await response.json();
    if (controller !== request) return;
    if (!d || !response.ok || d.ok !== true) {
      const coverage = d?.coverage ? "<h3>Cobertura</h3><ul>" + coverageList(d.coverage) + "</ul>" : "";
      result.innerHTML = `<p class="bad"><strong>Falha:</strong> ${esc(d?.error || "Não foi possível concluir a requisição.")}</p>${coverage}`;
      return;
    }
    const summarize = item => ({
      status:item.status, counts:item.counts, score:item.score, freshness:item.freshness, analyzed_at:item.analyzed_at
    });
    copyReport = {
      verdict:d.verdict.level,
      scope:"origem para reputação; relatório sem URLs nem hostnames",
      coverage:{
        passive:summarize(d.coverage.passive), active:summarize(d.coverage.active),
        virustotal:{lookup:summarize(d.coverage.virustotal.lookup),submission:summarize(d.coverage.virustotal.submission)},
        urlscan:{lookup:summarize(d.coverage.urlscan.lookup),submission:summarize(d.coverage.urlscan.submission)}
      },
      signal_counts:d.signals.reduce((counts, signal) => {
        counts[signal.source] = (counts[signal.source] || 0) + 1;
        return counts;
      }, Object.create(null))
    };
    copy.disabled = false;
    const cls = d.verdict.level === "ALTO RISCO" ? "bad" : d.verdict.level === "SEM INDÍCIOS" ? "ok" : "warn";
    const warnings = d.signals.length ? d.signals.map(x=>`<li>${esc(x.message)}</li>`).join("") : "<li>Nenhum sinal detectado na cobertura disponível.</li>";
    const positives = d.heuristics.positives.map(x=>`<li>${esc(x)}</li>`).join("");
    result.innerHTML = `
      <div class="risk ${cls}">${esc(d.verdict.level)}</div>
      <p>${esc(d.verdict.recommendation)}</p>
      ${d.final_url ? `<h3>Origem final observada</h3><pre>${esc(d.final_url)}</pre>
      <p><strong>Redirecionamentos:</strong> ${Math.max(0, d.redirects.length - 1)}</p>` : ""}
      <h3>Cobertura</h3><ul>${coverageList(d.coverage)}</ul>
      <h3>Alertas</h3><ul>${warnings}</ul>
      ${positives ? `<h3>Sinais positivos</h3><ul>${positives}</ul>` : ""}
      <details><summary>Detalhes técnicos</summary><pre>${esc(JSON.stringify(d.redirects, null, 2))}</pre></details>
      <p class="muted">${esc(d.privacy_notice)}</p>`;
  } catch {
    if (controller === request && !request.signal.aborted) {
      result.textContent = "Não foi possível concluir a requisição.";
    }
  } finally {
    if (controller === request) {
      controller = undefined;
      go.disabled = false;
    }
  }
};
function esc(v) {
  return String(v).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
}
</script>
</body>
</html>"""
