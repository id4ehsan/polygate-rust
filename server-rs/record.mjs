// Offline characterization recorder for vendor/bridge/server.js.
// No live endpoints: upstream is a local mock, identity/catalog/update
// endpoints point at 127.0.0.1:9, AUTO_UPDATE=0, cache off.
// Usage: bun rust/server-rs/record.mjs > rust/server-rs/cases.jsonl
import http from "node:http";
import { createRequire } from "node:module";

const calls = [];
let protoHits = 0, flakyHits = 0, gateHits = 0;
const sse = (events) => events.map((e) => `data: ${typeof e === "string" ? e : JSON.stringify(e)}\n\n`).join("");
const chatOk = sse([
  { id: "chatcmpl-up", object: "chat.completion.chunk", created: 1, model: "m", choices: [{ index: 0, delta: { role: "assistant", content: "Hel" }, finish_reason: null }] },
  { id: "chatcmpl-up", object: "chat.completion.chunk", created: 1, model: "m", choices: [{ index: 0, delta: { content: "lo", reasoning_content: "think" }, finish_reason: null }] },
  { id: "chatcmpl-up", object: "chat.completion.chunk", created: 1, model: "m", choices: [{ index: 0, delta: {}, finish_reason: "stop" }], usage: { prompt_tokens: 3, completion_tokens: 2, total_tokens: 5 } },
  "[DONE]",
]);
const respOk = sse([
  { type: "response.output_text.delta", delta: "Hi " },
  { type: "response.reasoning_text.delta", delta: "why" },
  { type: "response.output_text.delta", delta: "there" },
  { type: "response.completed", response: { status: "completed", usage: { input_tokens: 4, output_tokens: 6, total_tokens: 10 } } },
]);
const mock = http.createServer((req, res) => {
  let body = ""; req.on("data", (c) => body += c); req.on("end", () => {
    let parsed = {}; try { parsed = JSON.parse(body || "{}"); } catch {}
    calls.push({ path: req.url, model: parsed.model || null, keys: Object.keys(parsed) });
    const send = (status, text, type = "application/json") => { res.writeHead(status, { "Content-Type": type, "x-opencode-log-id": "log-123" }); res.end(text); };
    if (req.url === "/models") return send(200, JSON.stringify({ data: [
      { id: "alpha-free", owned_by: "opencode" }, { id: "jev-eval" }, { id: "paid-model" },
      { id: "big-pickle", owned_by: "zen" }, { id: "beta-contributor-x" }, { id: "ALPHA-FREE" }] }));
    const model = parsed.model || "";
    if (model === "proto-model" && req.url === "/chat") { protoHits++; return send(400, JSON.stringify({ error: { type: "ModelProtocolUnsupported", message: "does not support this protocol" } })); }
    if (model === "flaky-model" && ++flakyHits === 1) return send(503, "");
    if (model === "gate-model") { gateHits++; return send(403, JSON.stringify({ error: { type: "FreeTierError", message: "Free tier only available in OpenCode" } })); }
    if (model === "abuse-model") return send(403, JSON.stringify({ error: { type: "FreeTierError", message: "abusive traffic detected" } }));
    if (model === "err400-model") return send(400, JSON.stringify({ error: { type: "BadThing", message: "nope" } }));
    if (model === "instream-model") return send(200, sse([{ error: { message: "boom inside", type: "upstream_error" } }]), "text/event-stream");
    if (model === "truncated-model") return send(200, sse([{ choices: [{ index: 0, delta: { content: "part" }, finish_reason: null }] }]), "text/event-stream");
    if (req.url === "/responses") return send(200, respOk, "text/event-stream");
    return send(200, chatOk, "text/event-stream");
  });
});
await new Promise((r) => mock.listen(0, "127.0.0.1", r));
const mockPort = mock.address().port;
Object.assign(process.env, {
  AUTO_UPDATE: "0", OPENCODE_CACHE_DIR: "off",
  OPENCODE_CATALOG_URL: "http://127.0.0.1:9/catalog.json",
  OPENCODE_UPDATE_API_BASE: "http://127.0.0.1:9/update",
  OPENCODE_RELEASES_ATOM_URL: "http://127.0.0.1:9/releases.atom",
  OPENCODE_SOURCE_BASE: "http://127.0.0.1:9/source",
  OPENCODE_GITHUB_API: "http://127.0.0.1:9/github",
  OPENCODE_CHAT_URL: `http://127.0.0.1:${mockPort}/chat`,
  OPENCODE_RESPONSES_URL: `http://127.0.0.1:${mockPort}/responses`,
  OPENCODE_MODELS_URL: `http://127.0.0.1:${mockPort}/models`,
  RESPONSES_MODELS: "resp-model", HOST: "127.0.0.1", PORT: "20129",
});
delete process.env.OPENCODE_USER_AGENT; delete process.env.CORS_ORIGIN;
delete process.env.UPSTREAM_RELAY_URL; delete process.env.TOOL_PROFILE_SCOPE;
const require = createRequire(import.meta.url);
const srv = require("../../original/vendor/bridge/server.js");
const out = [];
const rec = (fn, args, result) => out.push({ fn, args, result });
const norm = (v) => JSON.parse(JSON.stringify(v, (k, val) => val instanceof Map ? { $map: [...val.entries()] } : val));

// --- pure exports ---
for (const [a, b] of [["1.2.3","1.2.4"],["1.2.3","1.2.3"],["2.0.0","1.9.9"],["x","1.0.0"],["1.2","1.2.1"]])
  rec("isNewerVersion", [a, b], srv.isNewerVersion(a, b));
for (const ua of ["opencode/latest/2.3.0/cli","opencode/latest/1.9.0/cli","Mozilla/5.0"," opencode/beta/2.0.0/x ", null, ""])
  rec("isValidV2UserAgent", [ua], srv.isValidV2UserAgent(ua));
for (const m of ["alpha-free"," opencode/alpha-free ","oc/beta","zen/gamma","9router/delta","openai/eps","", "  ", null, 42])
  rec("normalizeModel", [m], srv.normalizeModel(m));
for (const [s, t, m] of [[403,"FreeTierError",""],[426,"",""],[403,"","free tier only"],[401,"","upgrade required"],[500,"FreeTierError",""],[403,"Other","nope"]])
  rec("isFreeTierCliGateError", [s, t, m], srv.isFreeTierCliGateError(s, t, m));
for (const o of ["http://localhost:3000","https://127.0.0.1","http://[::1]:8080","http://evil.example","",null," http://localhost "])
  rec("isLocalOrigin", [o], srv.isLocalOrigin(o));
const contents = ["hello", [{type:"text",text:"a"},"b",{text:42},{type:"image"}], 42, null, {x:1}, ""];
for (const c of contents) rec("extractContent", [c], srv.extractContent(c));
for (const c of contents) rec("shortText", [c, 3], srv.shortText(c, 3));
rec("messageSignatureSample", ["abcdefghij", 4], srv.messageSignatureSample("abcdefghij", 4));
rec("messageSignatureSample", [[{type:"text",text:"head"},{type:"text",text:"tail"}], 8], srv.messageSignatureSample([{type:"text",text:"head"},{type:"text",text:"tail"}], 8));
const rc = [[{type:"text",text:"a"},{type:"image_url",image_url:{url:"u1"}},{type:"input_file",file_id:"f"},{text:"z"}], "plain", [{type:"text",text:"only"}]];
for (const c of rc) { rec("transformResponsesContent", [c, "user"], norm(srv.transformResponsesContent(c, "user"))); rec("transformResponsesContent", [c, "assistant"], norm(srv.transformResponsesContent(c, "assistant"))); }
const msgs = [
  {role:"system",content:"sys"}, {role:"user",content:"hi"},
  {role:"assistant",content:"ok",tool_calls:[{id:"c1",function:{name:"read",arguments:"{}"}}]},
  {role:"tool",tool_call_id:"c1",content:"result"}, null, {content:"norole"}];
rec("transformToResponsesInput", [msgs], norm(srv.transformToResponsesInput(msgs)));
rec("extractStreamError", [{error:"str"}], srv.extractStreamError({error:"str"}));
rec("extractStreamError", [{error:{message:"m"}}], srv.extractStreamError({error:{message:"m"}}));
rec("extractStreamError", [{}], srv.extractStreamError({}));
rec("extractResponsesFinishReason", [{type:"response.incomplete",response:{incomplete_details:{reason:"content_filter"}}}, false],
  srv.extractResponsesFinishReason({type:"response.incomplete",response:{incomplete_details:{reason:"content_filter"}}}, false));
rec("extractResponsesFinishReason", [{type:"response.completed"}, true], srv.extractResponsesFinishReason({type:"response.completed"}, true));
rec("restoreClientToolName", ["read_client", {"$map":[["read_client","read"]]}], srv.restoreClientToolName("read_client", new Map([["read_client","read"]])));
rec("__localRequires", ['const a=require("./proxy"); const b=loadLocalModule("panel",x); /* require("./bogus") */ const c=require("./package.json");'],
  srv.__localRequires('const a=require("./proxy"); const b=loadLocalModule("panel",x); /* require("./bogus") */ const c=require("./package.json");'));
rec("__auditGateShape", [{tools:[{function:{name:"read"}}]}, {"User-Agent":"opencode/latest/2.3.0/cli","x-opencode-session":"s"}],
  srv.__auditGateShape({tools:[{function:{name:"read"}}]}, {"User-Agent":"opencode/latest/2.3.0/cli","x-opencode-session":"s"}));
rec("upstreamDiagnosticHeaders", ["mock"], srv.upstreamDiagnosticHeaders({headers:{get:(n)=>({ "cf-ray":"ray1","retry-after":"5","set-cookie":"no" }[n]||null)}}));
for (const h of [{host:"127.0.0.1:20129"},{host:"evil.example"},{},{host:"localhost",origin:"http://evil.example"},{host:"localhost","sec-fetch-site":"cross-site"},{host:"localhost",origin:"not a url"}])
  rec("__adminRequestError", [h], srv.__adminRequestError({headers:h}));
rec("isResponsesModel", ["resp-model"], srv.isResponsesModel("resp-model"));
rec("isResponsesModel", ["other"], srv.isResponsesModel("other"));
srv.markProtocolSupport("learned", true); rec("isResponsesModel-after-mark", ["learned"], srv.isResponsesModel("learned"));
srv.__resetProtocolLanes(); rec("isResponsesModel-after-reset", ["learned"], srv.isResponsesModel("learned"));
const prep = srv.prepareToolsWithFingerprint([{type:"function",function:{name:"mytool",description:"d",parameters:{type:"object"}}}], false, null, "alpha-free");
rec("prepareToolsWithFingerprint", ["mytool"], norm({tools:prep.tools.map(t=>t.function.name),appended:prep.appended,allowed:[...prep.allowedTools.entries()],note:prep.placeholderNote}));
const prep2 = srv.prepareToolsWithFingerprint([], false, null, "alpha-free");
rec("prepareToolsWithFingerprint", ["empty"], norm({tools:prep2.tools.map(t=>t.function.name),appended:prep2.appended,allowed:[...prep2.allowedTools.entries()]}));
const payload = srv.buildUpstreamPayload({model:"alpha-free",messages:[{role:"user",content:"hi"}],max_tokens:100,temperature:0.5}, "alpha-free", false);
rec("buildUpstreamPayload-chat", ["keys"], {keys:Object.keys(payload.upstreamBody), max:payload.upstreamBody.max_completion_tokens, store:payload.upstreamBody.store, sysHasEnv: payload.upstreamBody.messages[0].content.includes("<env>")});
const payloadR = srv.buildUpstreamPayload({model:"resp-model",messages:[{role:"system",content:"be nice"},{role:"user",content:"hi"}]}, "resp-model", true);
rec("buildUpstreamPayload-responses", ["keys"], {keys:Object.keys(payloadR.upstreamBody), tool_choice:payloadR.upstreamBody.tool_choice, instrHasEnv: payloadR.upstreamBody.instructions.includes("Working directory:")});
rec("withHarnessEnvBlock", ["plain"], srv.withHarnessEnvBlock("plain").replace(/Working directory: .*/,"Working directory: <cwd>").replace(/Workspace root folder: .*/,"Workspace root folder: <cwd>").replace(/Is directory a git repo: .*/,"Is directory a git repo: <x>").replace(/Platform: .*/,"Platform: <p>"));
rec("withHarnessEnvBlock", ["<env>\n  Shell: bash\n</env>"], srv.withHarnessEnvBlock("<env>\n  Shell: bash\n</env>").replace(/Working directory: .*/,"Working directory: <cwd>").replace(/Workspace root folder: .*/,"Workspace root folder: <cwd>"));
// chatToolGuard sequence
{
  const g = srv.__chatToolGuard(new Map([["mytool","mytool"]]));
  const seq = [];
  seq.push(g.feed({choices:[{index:0,delta:{tool_calls:[{index:0,id:"c1",type:"function",function:{name:"my",arguments:"{\"a\":"}}]},finish_reason:null}]}));
  seq.push(g.feed({choices:[{index:0,delta:{tool_calls:[{index:0,function:{name:"tool",arguments:"1}"}}]},finish_reason:"tool_calls"}]}));
  rec("__chatToolGuard", ["seq"], norm(seq));
  const g2 = srv.__chatToolGuard(new Map([["mytool","mytool"]]));
  let err = null; try { g2.feed({choices:[{index:0,delta:{tool_calls:[{index:0,function:{name:"evil",arguments:""}}]},finish_reason:null}]}); } catch (e) { err = `${e.type}: ${e.message}`; }
  rec("__chatToolGuard", ["evil"], err);
}

// --- HTTP routes against mock upstream ---
await new Promise((r) => srv.server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${srv.server.address().port}`;
const httpRec = async (name, path, init = {}) => {
  const res = await fetch(base + path, init);
  const text = await res.text();
  let body = text; try { body = JSON.parse(text); } catch {}
  if (body && typeof body === "object") { delete body.id; delete body.created; if (body.configPath) body.configPath = "<configPath>"; }
  if (typeof body === "string") body = body.replace(/chatcmpl-[0-9a-f]+/g, "chatcmpl-<id>").replace(/"created":\d+/g, '"created":<t>');
  rec("http:" + name, [init.method || "GET", path], { status: res.status, body: typeof body === "string" && body.length > 400 ? body.slice(0, 400) : body,
    gate: res.headers.get("x-opencode-gate"), allow: res.headers.get("allow") });
};
await httpRec("options", "/anything", { method: "OPTIONS" });
await httpRec("notfound", "/nope");
await httpRec("panel", "/");
await httpRec("proxy-get", "/api/proxy");
await httpRec("proxy-badtype", "/api/proxy", { method: "POST", headers: {"Content-Type":"text/plain"}, body: "{}" });
await httpRec("proxy-badbody", "/api/proxy", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({url: 5}) });
await httpRec("proxy-method", "/api/proxy", { method: "DELETE" });
await httpRec("models", "/v1/models");
await httpRec("models-alias", "/models/");
const chat = (model, extra = {}) => ({ method: "POST", headers: {"Content-Type":"application/json","x-session-id":"sess-1"},
  body: JSON.stringify({ model, messages: [{role:"user",content:"hi"}], ...extra }) });
await httpRec("chat-ok", "/v1/chat/completions", chat("alpha-free"));
await httpRec("chat-stream", "/chat/completions", chat("alpha-free", { stream: true }));
await httpRec("chat-responses", "/v1/chat/completions", chat("resp-model"));
await httpRec("chat-responses-stream", "/v1/chat/completions", chat("resp-model", { stream: true, stream_options:{include_usage:true} }));
await httpRec("chat-proto-retry", "/v1/chat/completions", chat("proto-model"));
await httpRec("chat-flaky-5xx", "/v1/chat/completions", chat("flaky-model"));
await httpRec("chat-gate", "/v1/chat/completions", chat("gate-model"));
await httpRec("chat-abuse", "/v1/chat/completions", chat("abuse-model"));
await httpRec("chat-err400", "/v1/chat/completions", chat("err400-model"));
await httpRec("chat-instream", "/v1/chat/completions", chat("instream-model"));
await httpRec("chat-truncated", "/v1/chat/completions", chat("truncated-model"));
await httpRec("chat-nomodel", "/v1/chat/completions", { method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({messages:[]}) });
await httpRec("chat-nomessages", "/v1/chat/completions", { method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({model:"alpha-free"}) });
await httpRec("chat-badjson", "/v1/chat/completions", { method:"POST", headers:{"Content-Type":"application/json"}, body: "{no" });
rec("upstream-calls", [], calls);
rec("counters", [], { protoHits, flakyHits, gateHits });
console.log(out.map((o) => JSON.stringify(o)).join("\n"));
srv.server.close(); mock.close();
process.exit(0);
