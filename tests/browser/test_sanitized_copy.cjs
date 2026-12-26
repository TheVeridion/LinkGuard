const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const source = readFileSync(path.join(__dirname, "../../app/main.py"), "utf8");
const script = source.match(/<script nonce="@@NONCE@@">([\s\S]*?)<\/script>/)[1];

async function copyFromPage(body) {
  const elements = new Map();
  const getElementById = id => {
    if (!elements.has(id)) {
      elements.set(id, { value: "", append() {}, prepend() {} });
    }
    return elements.get(id);
  };
  getElementById("url").value = "https://clipboard.example.invalid/full?token=synthetic-query";
  getElementById("access-token").value = "synthetic-bearer";

  let copied;
  let authorization;
  vm.runInNewContext(script, {
    AbortController,
    document: {
      getElementById,
      querySelector: () => ({ dataset: { offline: "false", vt: "true", us: "true" } }),
      createElement: () => ({}),
    },
    fetch: async (_url, options) => {
      authorization = options.headers.Authorization;
      return {
        ok: body.ok,
        headers: { get: () => "application/json" },
        json: async () => body,
      };
    },
    navigator: { clipboard: { writeText: async text => { copied = text; } } },
  });
  await getElementById("go").onclick();
  assert.equal(authorization, "Bearer synthetic-bearer");
  await getElementById("copy").onclick();
  return { copied, result: getElementById("result").innerHTML };
}

function analysis(identity) {
  const operation = { status: "not_requested", ...identity };
  return {
    ok: true,
    original_url: identity.origin,
    final_url: identity.terminal_origin,
    observed_url: identity.full_url,
    redirects: [{ url: identity.full_url, location: identity.terminal_origin }],
    domain_identity: { final: identity.domain, tenant: { final: identity.tenant } },
    verdict: { level: "CAUTELA", recommendation: identity.full_url, ...identity },
    heuristics: { positives: [identity.origin], warnings: [] },
    signals: [{ source: "virustotal", message: identity.full_url, ...identity },
              { source: "active", message: "Alerta local", ...identity }],
    coverage: {
      passive: operation,
      active: { ...operation, observed_chain: [{ url: identity.full_url }] },
      virustotal: {
        lookup: { ...operation, status: "indicators",
          counts: { malicious: 2, suspicious: 1, harmless: 3, extra: identity },
          analyzed_at: "2026-12-08T00:00:00+00:00", freshness: "recent", result_obtained: true },
        submission: operation,
      },
      urlscan: { lookup: operation, submission: operation },
      rdap: { ...operation, status: "completed" },
    },
  };
}

const identity = {
  origin: "https://origin.example.invalid/",
  origins: ["https://signal.example.invalid/"],
  consulted_origin: "https://consulted.example.invalid/",
  terminal_origin: "https://terminal.example.invalid/",
  initial_origin: "https://initial.example.invalid/",
  authority_origin: "https://authority.example.invalid/",
  requested_domain: "requested.example.invalid",
  domain: "registry.example.invalid",
  tenant: "tenant.example.invalid",
  full_url: "https://clipboard.example.invalid/full?option=synthetic-query",
  credentials: { api_key: "synthetic-provider-key", authorization: "synthetic-bearer" },
};

test("the real copy button serializes only typed summary fields", async () => {
  const { copied } = await copyFromPage(analysis(identity));
  assert.ok(copied);
  assert.doesNotMatch(copied, /example\.invalid|synthetic-|https?:|\?|consulted_origin|requested_domain|tenant/);
  const summary = JSON.parse(copied);
  assert.equal(summary.verdict, "CAUTELA");
  assert.deepEqual(summary.coverage.virustotal.lookup, {
    status: "indicators", counts: { malicious: 2, suspicious: 1, harmless: 3 },
    analyzed_at: "2026-12-08T00:00:00+00:00", freshness: "recent", result_obtained: true,
  });
  assert.deepEqual(summary.signal_counts, { virustotal: 1, active: 1 });
});

test("unexpected field types and signal sources do not enter the clipboard", async () => {
  const body = analysis(identity);
  body.verdict.level = identity.full_url;
  body.coverage.urlscan.lookup = {
    status: identity.origin, score: { credentials: identity.credentials },
    analyzed_at: identity.full_url, freshness: identity.origin, result_obtained: identity.credentials,
    visibility: identity.tenant, counts: { malicious: { origin: identity.origin } },
  };
  body.signals.push({ source: identity.authority_origin, message: "ignored" });
  const { copied } = await copyFromPage(body);
  const summary = JSON.parse(copied);
  assert.equal(summary.verdict, "INCONCLUSIVO");
  assert.deepEqual(summary.coverage.urlscan.lookup, {});
  assert.deepEqual(summary.signal_counts, { virustotal: 1, active: 1 });
  assert.doesNotMatch(copied, /example\.invalid|synthetic-/);
});

test("a global timeout renders preserved alerts and leaves copying disabled", async () => {
  const body = analysis(identity);
  body.ok = false;
  body.code = "deadline";
  body.verdict.level = "ALTO RISCO";
  const { copied, result } = await copyFromPage(body);
  assert.equal(copied, undefined);
  assert.match(result, /ALTO RISCO/);
  assert.match(result, /Alerta local/);
});

function form(profile = { offline: "false", vt: "true", us: "true" }) {
  const fields = {};
  const sent = [];
  const field = id => fields[id] ??= { value: "", checked: false, focus() { this.focused = true; } };
  field("url").value = "https://initial.example.invalid/";
  vm.runInNewContext(script, {
    AbortController,
    document: { getElementById: field, querySelector: () => ({ dataset: profile }) },
    fetch: async (url, options) => {
      sent.push({ url, headers: options.headers, body: JSON.parse(options.body) });
      return { headers: { get: () => "application/json" }, json: async () => ({ ok: false }) };
    },
  });
  return { field, sent };
}

test("complete inspection keeps the access token until explicit authorization", async () => {
  const { field, sent } = form();
  field("access-token").value = "synthetic";
  field("complete").onclick();
  field("query-origins").value = "https://origin.example.invalid";
  field("query-origins").oninput();
  assert.match(field("consent-text").textContent, /Obrigatório.*origin.example.invalid/);
  assert.equal(field("consent-label").hidden, false);
  await field("go").onclick();
  assert.equal(sent.length, 0);
  assert.equal(field("access-token").value, "synthetic");
  assert.equal(field("options-error").focused, true);
  assert.equal(field("inspection-options").open, true);
  field("sensitive-consent").checked = true;
  await field("go").onclick();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].headers.Authorization, "Bearer synthetic");
  assert.equal(field("access-token").value, "");
  assert.deepEqual(sent[0].body, {
    url: "https://initial.example.invalid/", inspect_active: true, inspect_method: "HEAD", confirm_sensitive: true,
    query_origins: ["https://origin.example.invalid"], reveal_destination: false,
    lookup_virustotal: true, lookup_urlscan: true, lookup_rdap: true,
    reputation_target: "final", rdap_target: "final",
  });
});

test("GET needs inspection and fresh consent after an edit", async () => {
  const { field, sent } = form();
  field("get-mode").checked = true;
  field("get-mode").oninput();
  await field("go").onclick();
  assert.match(field("options-error").textContent, /Ative Inspecionar/);
  field("active").checked = true;
  field("sensitive-consent").checked = true;
  field("url").oninput();
  await field("go").onclick();
  assert.match(field("options-error").textContent, /Marque a autorização/);
  assert.equal(sent.length, 0);
  field("clear").onclick();
  assert.equal(field("consent-label").hidden, true);
  assert.equal(field("options-error").hidden, true);
});

test("complete preset respects unavailable services and offline mode", () => {
  for (const offline of ["true", "false"]) {
    const { field } = form({ offline, vt: "false", us: "false" });
    field("complete").onclick();
    assert.equal(field("active").checked, offline === "false");
    for (const id of ["vt-lookup", "us-lookup", "sensitive-consent", "get-mode", "reveal-request"]) {
      assert.equal(field(id).checked, false);
    }
  }
});
