const fs=require("fs"),vm=require("vm"),assert=require("node:assert/strict");
const source=fs.readFileSync(__dirname+"/../apps/web/owner-approval-card.html","utf8").match(/<script>([\s\S]*?)<\/script>/)[1];
const ID="bda4d9b2-4c8e-4483-ab71-cb18d9b3d74a";
const OTHER="bda4d9b2-4c8e-4483-ab71-cb18d9b3d74b";
const origin="https://fixture.invalid";
function env(openai={}) {
 const nodes=new Map(),listeners={},sent=[],timers=[];
 function get(id){if(!nodes.has(id))nodes.set(id,{textContent:"",hidden:true,dataset:id==="card"?{reviewOrigin:origin}:{},getBoundingClientRect:()=>({height:240}),removeAttribute(k){delete this[k]},addEventListener(k,f){this[k]=f}});return nodes.get(id);}
 const document={getElementById:get,documentElement:{dataset:{}}};
 const win={parent:{postMessage:m=>sent.push(m)},addEventListener:(t,f)=>listeners[t]=f,openai,matchMedia:()=>({matches:false,addEventListener(){}})};
 vm.runInNewContext(source,{window:win,document,URL,console,setInterval:cb=>timers.push(cb),Date,Math,Number});
 const message=data=>listeners.message({source:win.parent,data});
 const receive=p=>message({jsonrpc:"2.0",method:"ui/notifications/tool-result",params:{structuredContent:p}});
 message({jsonrpc:"2.0",id:"cc-owner-approval-init-v1",result:{hostContext:{theme:"dark"}}});
 return {get,document,win,sent,timers,receive,message,listeners};
}
function payload(overrides={}){return {approval_receipt_version:1,grants_permission:false,approval_requires_independent_signer:true,execution_confirmed:false,execution_id:ID,status:"pending",proposal_expires_at:Math.floor(Date.now()/1000)+300,review_url:origin+"/owner-approval?execution_id="+ID,device_label:"fixture",command_preview:{command:"id -u"},...overrides}}
{
 const t=env();assert.equal(t.document.documentElement.dataset.theme,"dark");
 t.message({method:"ui/notifications/host-context-changed",params:{theme:"light"}});
 assert.equal(t.document.documentElement.dataset.theme,"light");
 t.receive(payload());assert.equal(t.get("review").hidden,false);
 assert.equal(t.sent.filter(m=>m.method==="tools/call").length,0);
 t.get("review").click({preventDefault(){}});
 assert.equal(t.sent.at(-1).method,"ui/open-link");
 assert.equal(t.sent.at(-1).params.url,payload().review_url);
 t.get("cancel").click();let call=t.sent.at(-1);
 assert.equal(call.method,"tools/call");assert.equal(call.params.name,"owner_jobs.cancel");assert.equal(call.params.arguments.execution_id,ID);
 t.message({id:call.id,result:{structuredContent:payload({status:"cancelled",message:"Cancelled, nothing ran."})}});
 assert.equal(t.get("review").hidden,true);assert.equal(t.get("state").textContent,"Cancelled");
 t.receive(payload());assert.equal(t.get("state").textContent,"Cancelled");
 t.receive(payload({execution_id:OTHER}));assert.equal(t.get("identity").textContent,ID);
}
{
 const t=env();t.receive(payload({review_url:"https://other.invalid/owner-approval?execution_id="+ID}));
 assert.equal(t.get("review").hidden,true);
 t.receive(payload({proposal_expires_at:Math.floor(Date.now()/1000)-1}));assert.equal(t.get("review").hidden,true);
 assert.equal(t.get("cancel").hidden,true);
}
{
 const calls=[];const t=env({theme:"light",openExternal:a=>calls.push(a)});
 t.listeners["openai:set_globals"]({detail:{globals:{theme:"dark",toolOutput:payload()}}});
 assert.equal(t.document.documentElement.dataset.theme,"dark");
 t.get("review").click({preventDefault(){}});assert.equal(calls[0].href,payload().review_url);
 assert.equal(calls[0].redirectUrl,false);
 assert.equal(t.sent.filter(m=>m.method==="tools/call").length,0);
}
console.log("PASS: theme switching, independent review link, cancellation only, foreign origin, expiry and stale result rejection");
{
 const t=env();
 t.receive(payload({approval_requires_independent_signer:false}));
 assert.equal(t.get("review").hidden,true);
 t.receive(payload({approval_requires_independent_signer:false,approval_method:"authenticated_owner_session"}));
 assert.equal(t.get("review").hidden,false);
 t.get("review").click({preventDefault(){}});
 assert.equal(t.sent.at(-1).method,"ui/open-link");
 assert.equal(t.sent.filter(m=>m.method==="tools/call").length,0);
}
