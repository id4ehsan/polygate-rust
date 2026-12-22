// JS counterpart under Bun, same inputs, offline env.
process.env.AUTO_UPDATE = "0"; process.env.OPENCODE_CACHE_DIR = "off";
process.env.OPENCODE_CATALOG_URL = "http://127.0.0.1:9/c.json";
const srv = require("../../../original/vendor/bridge/server.js");
const body = {model:"alpha-free",messages:[{role:"system",content:"sys"},{role:"user",content:"hello world"}],tools:[{type:"function",function:{name:"mytool",description:"d",parameters:{type:"object"}}}]};
const n = 20000; let acc = 0;
let t = performance.now();
for (let i=0;i<n;i++) acc += JSON.stringify(srv.buildUpstreamPayload(body,"alpha-free",false).upstreamBody).length;
console.log(`buildUpstreamPayload: ${((performance.now()-t)/n*1000).toFixed(1)}us/call (acc ${acc})`);
