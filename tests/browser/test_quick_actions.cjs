const assert = require("node:assert/strict");
const test = require("node:test");
const vm = require("node:vm");
const path = require("node:path");
const source = require("node:fs").readFileSync(path.join(__dirname, "../../app/main.py"), "utf8");
const script = source.match(/<script nonce="@@NONCE@@">([\s\S]*?)<\/script>/)[1];

function page({offline = false, vt = true, manual = false} = {}) {
  const elements = new Map();
  for (const [, id] of source.matchAll(/ id="([^"]+)"/g)) {
    assert.ok(!elements.has(id), id);
    elements.set(id, {value:"", hidden:false, checked:false, disabled:false, append(){}, focus(){this.focused=true;}});
  }
  const el = id => elements.get(id);
  el("gateway-consent-label").hidden = !manual;
  el("url").value = "https://initial.example.org/path";
  const calls = [];
  let copied;
  const lookup = {status:"no_data", score:0, scope:"final"};
  const body = {
    ok:true, verdict:{level:"INCONCLUSIVO"}, signals:[], heuristics:{score:0, positives:[]},
    original_url:"https://initial.example.org/", final_url:"https://final.example.net/",
    redirects:[], coverage:{
      passive:{status:"completed"}, active:{status:"completed"},
      virustotal:{lookup,submission:{}},urlscan:{lookup,submission:{}},
      rdap:{status:"completed", age_days:41}
    }
  };
  vm.runInNewContext(script, {
    AbortController,
    navigator:{clipboard:{writeText:async value => {copied = value;}}},
    document:{getElementById:el,querySelector:()=>({dataset:{offline:String(offline),vt:String(vt),us:"true"}})},
    fetch:async (url,opts)=>{
      calls.push(JSON.parse(opts.body));
      return {ok:true,headers:{get:()=>"application/json"},json:async()=>body};
    }
  });
  assert.equal(calls.length,0);
  return {el, calls, body, copied:()=>copied};
}

test("online action follows the destination without inheriting advanced consent", async () => {
  const {el,calls,copied} = page();
  for (const id of ["sensitive-consent","get-mode","reveal-request"]) el(id).checked = true;
  el("query-origins").value = "https://initial.example.org/";
  await el("online").onclick();
  assert.deepEqual(calls,[{
    url:el("url").value, inspect_active:true, lookup_virustotal:true, lookup_urlscan:true,
    inspect_method:"HEAD", confirm_sensitive:false, query_origins:[], reveal_destination:false,
    reputation_target:"final", lookup_rdap:true, rdap_target:"final"
  }]);
  assert.match(el("result").innerHTML,/relatório não permite concluir/);
  assert.match(el("result").innerHTML,/<details><summary>Ver relatório técnico/);
  await el("copy").onclick();
  assert.equal(JSON.parse(copied()).coverage.rdap.age_days,41);
  assert.doesNotMatch(copied(),/example/);
  el("clear").onclick();
  assert.equal(el("tools").hidden,true);
  assert.equal(el("url").value,"");
  assert.equal(el("advanced").open,false);
});

test("passive action never inherits any external operation",async () => {
  const {el,calls} = page();
  for (const id of ["active","vt-lookup","us-lookup","rdap","sensitive-consent","get-mode","reveal-request"]) el(id).checked=true;
  await el("passive").onclick();
  const [op] = calls;
  assert.deepEqual(Object.values(op).filter(x=>x===true),[]);
  assert.deepEqual(op.query_origins,[]);
  assert.equal(op.inspect_method,"HEAD");
  assert.equal(op.gateway_consent,undefined);
});

test("offline and manual profiles do not offer automatic online action",async () => {
  for (const config of [{offline:true},{manual:true}]) {
    const {el,calls} = page(config);
    assert.equal(el("online-area").hidden,true);
    await el("online").onclick();
    assert.equal(calls.length,0);
    await el("passive").onclick();
    assert.equal(calls.length,1);
  }
});

test("unsupported provider is skipped and old results disappear on edit",async () => {
  const {el,calls} = page({vt:false});
  await el("online").onclick();
  assert.equal(calls[0].lookup_virustotal,false);
  assert.equal(calls[0].lookup_urlscan,true);
  el("url").oninput();
  assert.equal(el("result").hidden,true);
  assert.equal(el("copy").disabled,true);
});

test("advanced initial-only history is clearly distinguished from final",async () => {
  const {el,body,calls} = page();
  el("reputation-target").value = "initial";
  el("active").checked = el("vt-lookup").checked = true;
  body.coverage.virustotal.lookup.scope = "initial";
  body.inspection = {query_omitted:true};
  body.signals.push({message:"<unsafe>"});
  await el("go").onclick();
  assert.equal(calls[0].reputation_target,"initial");
  assert.match(el("result").innerHTML,/reputação do destino continua desconhecida/);
  assert.match(el("result").innerHTML,/Parâmetros omitidos/);
  assert.doesNotMatch(el("result").innerHTML,/<unsafe>/);
});

test("a blocked custom analysis clears the previous result and copy", async () => {
  const {el, calls, copied} = page();
  await el("passive").onclick();
  assert.equal(el("copy").disabled, false);
  el("active").checked = el("get-mode").checked = true;
  el("get-mode").oninput();
  await el("go").onclick();
  assert.equal(calls.length, 1);
  assert.equal(el("options-error").hidden, false);
  assert.equal(el("result").hidden, true);
  assert.equal(el("tools").hidden, true);
  assert.equal(el("copy").disabled, true);
  await el("copy").onclick();
  assert.equal(copied(), undefined);
  el("sensitive-consent").checked = true;
  await el("go").onclick();
  assert.equal(calls.length, 2);
  assert.equal(el("copy").disabled, false);
});

test("invalid manual consent shows a local error and allows a clean retry", async () => {
  const {el, calls} = page({manual:true});
  el("access-token").value = "sample";
  el("gateway-consent").value = "{invalid-fixture";
  await el("go").onclick();
  assert.equal(calls.length, 0);
  assert.equal(el("gateway-consent").value, "");
  assert.equal(el("access-token").value, "");
  assert.equal(el("options-error").hidden, false);
  assert.match(el("options-error").textContent, /JSON/);
  assert.doesNotMatch(el("options-error").textContent, /fixture/);
  assert.equal(el("options-error").focused, true);
  assert.equal(el("result").hidden, true);
  assert.equal(el("go").disabled, false);
  el("gateway-consent").value = "{}";
  await el("go").onclick();
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].gateway_consent, {});
  assert.equal(el("options-error").hidden, true);
});
