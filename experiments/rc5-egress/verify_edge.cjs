// Standalone, short-lived Edge profile. No bearer, provider key or raw API response in output.
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const {spawn} = require("node:child_process");
const {setTimeout: sleep} = require("node:timers/promises");
const {once} = require("node:events");
const assert = require("node:assert/strict");

async function verify() {
  const offline = process.argv.includes("--offline");
  const cfg = offline ? {} : JSON.parse(fs.readFileSync(0, "utf8"));
  const site = offline ? "http://127.0.0.1:28792" : "https://127.0.0.1:28791";
  if (!offline) {
    assert.match(cfg.pin, /^[A-Za-z0-9+/]{43}=$/);
    assert.match(cfg.token, /^[A-Za-z0-9_-]{43,128}$/);
  }
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "lg-edge-"));
  const edge = spawn(path.join(process.env["ProgramFiles(x86)"], "Microsoft/Edge/Application/msedge.exe"),
    ["--headless=new", "--no-first-run", "--disable-background-networking", "--disable-sync",
     "--user-data-dir=" + profile, "--remote-debugging-port=0",
     ...(offline ? [] : ["--ignore-certificate-errors-spki-list=" + cfg.pin]), "about:blank"],
    {windowsHide:true, stdio:"ignore"});
  let ws, call;
  try {
    const file = path.join(profile, "DevToolsActivePort");
    for (let i=0; i<120 && !fs.existsSync(file); ++i) await sleep(100);
    const port = Number(fs.readFileSync(file,"utf8").split("\n")[0]);
    assert(port > 1024 && port <= 65535);
    const pages = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json();
    const page = pages.find(p => p.type === "page" && p.url === "about:blank");
    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((ok, fail) => {ws.onopen = ok; ws.onerror = fail;});
    let id = 0, api, response, leaked = false;
    const pending = new Map();
    ws.onmessage = event => {
      const m = JSON.parse(event.data);
      if (pending.has(m.id)) {
        const done = pending.get(m.id);
        pending.delete(m.id);
        done(m.result);
      }
      if (m.method === "Network.requestWillBeSent" && /^https?:/.test(m.params.request.url)
          && !m.params.request.url.startsWith(site + "/")) leaked = true;
      if (m.method === "Network.responseReceived" && m.params.response.url === site + "/api/analyze")
        api = m.params.requestId;
      if (m.method === "Network.loadingFinished" && api === m.params.requestId) response = api;
    };
    call = (method, params={}) => new Promise(resolve => {
      pending.set(++id,resolve);
      ws.send(JSON.stringify({id,method,params}));
    });
    const evaluate = async expression => (await call("Runtime.evaluate", {expression, returnByValue:true})).result.value;
    await call("Network.enable");
    await call("Page.navigate", {url:site});
    for (let i=0; i<100 && !await evaluate("document.title==='LinkGuard' && !!document.getElementById('go')"); ++i)
      await sleep(100);
    assert.equal(await evaluate("document.querySelector('main')?.dataset.offline"),String(offline));
    const cases = [
      ["desktop",1280,"https://" + "a".repeat(60) + ".example.org/path?q=synthetic",[]],
      ["mobile",360,"https://example.org/login?token=synthetic",[]],
    ];
    if (cfg.redirect) cases.push(["redirect",360,"https://httpbingo.org/relative-redirect/1",["active","get-mode","sensitive-consent"]]);
    if (cfg.reputation) cases.push(["reputation",1280,"https://example.com/",["vt-lookup","us-lookup","rdap"]]);
    if (cfg.urlscan) cases.push(["urlscan",360,"https://example.com/",["us-lookup"]]);
    let failed = false;
    for (const [stage,width,url,choices] of cases) {
      await call("Emulation.setDeviceMetricsOverride",{width,height:800,deviceScaleFactor:1,mobile:width<500});
      api = response = undefined;
      const submit = (url,token,choices) => {
        const el = id => document.getElementById(id);
        el("clear").click();
        el("url").value = url;
        el("access-token").value = token;
        for (const id of choices) {
          if (el(id).disabled) return false;
          el(id).click();
        }
        if (choices.length) el("advanced").open = true;
        el(choices.length ? "go" : "passive").click();
        return true;
      };
      assert(await evaluate("(" + submit + ")(..." + JSON.stringify([url,cfg.token || "",choices]) + ")"));
      for (let i=0; i<180 && !response; ++i) await sleep(100);
      assert(response);
      const raw = await call("Network.getResponseBody",{requestId:response});
      const body = JSON.parse(raw.base64Encoded ? Buffer.from(raw.body,"base64") : raw.body);
      await sleep(150);
      const view = await evaluate("({coverage:document.getElementById('result').innerText.includes('Cobertura'), fits:document.documentElement.scrollWidth<=innerWidth, cleared:!document.getElementById('access-token').value, textOnly:!document.querySelector('#result a, #result iframe, #result script, #result img')})");
      const entry = op => op && ({status:op.status,reason:op.reason,http:op.http_status,obtained:op.result_obtained,
                                 freshness:op.freshness,score:op.score,counts:op.counts,domain:op.domain,origin:op.consulted_origin});
      const cov = body.coverage;
      const chain = body.redirects?.map(hop=>hop.status_code);
      console.log(JSON.stringify({stage,width,offline,view,leaked,ok:body.ok,error:body.code,chain,
        active:entry(cov?.active),rdap:entry(cov?.rdap),vt:entry(cov?.virustotal.lookup),
        us:entry(cov?.urlscan.lookup),terminal:body.final_url,verdict:body.verdict?.level}));
      if (!body.ok || leaked || !Object.values(view).every(Boolean) || raw.body.includes("synthetic")) failed = true;
      if (stage==="redirect" && (String(chain)!=="302,200" || body.final_url!=="https://httpbingo.org/")) failed = true;
      if (stage==="urlscan" || stage==="reputation") {
        const us = cov?.urlscan.lookup;
        // A fresh, matched report can still provide no directional evidence.
        if (us?.consulted_origin!=="https://example.com/" || us.freshness!=="recent" ||
            !Number.isInteger(us.score) || Math.abs(us.score)>100) failed = true;
        else if (us.status==="no_data") {
          if (us.result_obtained!==false || us.score>0 || body.verdict.level==="SEM INDÍCIOS") failed = true;
        } else if (!us.result_obtained || !["no_indicators","indicators"].includes(us.status) ||
                   (us.status==="no_indicators" && us.score>=0)) failed = true;
      }
      if (stage==="reputation" && (!cov?.rdap.result_obtained || cov.rdap.domain!=="example.com" ||
          !cov.virustotal.lookup.result_obtained || cov.virustotal.lookup.consulted_origin!=="https://example.com/"))
        failed = true;
    }
    assert(!failed);
  } finally {
    if (ws?.readyState===1 && call) {
      await Promise.race([call("Browser.close"),sleep(1500)]);
      ws.close();
    }
    if (edge.exitCode===null) await Promise.race([once(edge,"exit"),sleep(2000)]);
    if (edge.exitCode===null) edge.kill();
    if (path.dirname(profile)===path.resolve(os.tmpdir()) && path.basename(profile).startsWith("lg-edge-"))
      fs.rmSync(profile,{recursive:true,force:true,maxRetries:5,retryDelay:250});
  }
}
verify().catch(error=>{ console.error("Edge verification failed",error.name,error.stack?.match(/verify_edge.cjs:\d+/)?.[0]);process.exitCode=1; });
