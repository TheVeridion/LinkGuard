// Drive the actual isolated LinkGuard UI. Only selected evidence is printed.
const fs = require("node:fs");
const { setTimeout: sleep } = require("node:timers/promises");

async function run() {
  const [debugFile, url, stage] = process.argv.slice(2);
  const ports = {redirect: 28788, reputation: 28789, rdap: 28789, histories: 28789, virustotal: 28790};
  if (!ports[stage] || url !== "https://127.0.0.1:" + ports[stage]) throw Error("Unexpected preview");
  const token = fs.readFileSync(0, "utf8").trim();
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(token)) throw Error("Missing preview credential");
  for (let i = 0; i < 50 && !fs.existsSync(debugFile); i++) await sleep(100);
  const port = Number(fs.readFileSync(debugFile, "utf8").split(String.fromCharCode(10))[0]);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw Error("Invalid browser debugger port");
  const pages = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json();
  const page = pages.find(entry => entry.type === "page");
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  try {
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve, {once: true});
      ws.addEventListener("error", reject, {once: true});
    });
    const callbacks = new Map();
    let next = 0, collect, activeRequest;
    const command = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++next;
      callbacks.set(id, {resolve, reject});
      ws.send(JSON.stringify({id, method, params}));
    });
    ws.addEventListener("message", event => {
      const msg = JSON.parse(event.data);
      if (msg.id && callbacks.has(msg.id)) {
        const pending = callbacks.get(msg.id);
        callbacks.delete(msg.id);
        if (msg.error) pending.reject(Error("Browser command failed"));
        else pending.resolve(msg.result);
      }
      if (msg.method === "Network.responseReceived" && msg.params.response.url === url + "/api/analyze") {
        activeRequest = msg.params.requestId;
      }
      if (collect && msg.method === "Network.loadingFinished" && msg.params.requestId === activeRequest) {
        collect(activeRequest);
        collect = undefined;
      }
    });
    await command("Network.enable");
    await command("Page.navigate", {url});
    const evaluate = expression => command("Runtime.evaluate", {expression, returnByValue: true});
    for (let i = 0; i < 50; i++) {
      const check = await evaluate("document.title === 'LinkGuard' && Boolean(document.getElementById('go'))");
      if (check.result.value) break;
      if (i === 49) throw Error("LinkGuard did not load");
      await sleep(100);
    }
    const source = stage === "redirect" ? "https://httpbingo.org/relative-redirect/1" : "https://example.com/";
    const selection = {
      redirect: ["active", "get-mode", "sensitive-consent"],
      rdap: ["rdap"],
      histories: ["vt-lookup", "us-lookup"],
      reputation: ["vt-lookup", "us-lookup", "rdap"],
      virustotal: ["vt-lookup", "us-lookup"],
    }[stage];
    const response = new Promise(resolve => { collect = resolve; });
    const fill = (source, token, choices) => {
      document.getElementById("url").value = source;
      document.getElementById("access-token").value = token;
      for (const name of choices) {
        const input = document.getElementById(name);
        if (!input || input.disabled) return false;
        if (!input.checked) input.click();
      }
      document.getElementById("go").click();
      return true;
    };
    const filled = await evaluate("(" + fill.toString() + ")(..." + JSON.stringify([source, token, selection]) + ")");
    if (!filled.result.value) throw Error("Expected operation unavailable in the UI");
    const requestId = await Promise.race([response, sleep(18000, null, {ref: false}).then(() => {
      throw Error("Browser response timed out");
    })]);
    const result = await command("Network.getResponseBody", {requestId});
    const body = JSON.parse(result.base64Encoded ? Buffer.from(result.body, "base64") : result.body);
    const entry = op => op && {status: op.status, reason: op.reason, consulted_origin: op.consulted_origin,
                             domain: op.domain, authority_origin: op.authority_origin, result_obtained: op.result_obtained,
                             freshness: op.freshness, counts: op.counts};
    const rendered = await evaluate("document.getElementById('result').innerText.includes('Cobertura')");
    console.log(JSON.stringify({stage, browser: "Edge", ok: body.ok, error: body.code,
      coverageRendered: rendered.result.value, active: entry(body.coverage?.active), rdap: entry(body.coverage?.rdap),
      virustotal: entry(body.coverage?.virustotal?.lookup), urlscan: entry(body.coverage?.urlscan?.lookup),
      http_chain: body.redirects?.map(hop => hop.status_code), terminal: body.final_url,
      verdict: body.verdict && {level: body.verdict.level, scope: body.verdict.scope}}));
  } finally {
    ws.close();
  }
}

run().catch(error => { console.error(error.message); process.exitCode = 1; });
