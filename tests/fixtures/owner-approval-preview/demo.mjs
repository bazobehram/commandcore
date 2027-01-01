import {prepareReview,signReviewed} from "./review.mjs";
const byId=id=>document.getElementById(id);
const pins=Object.freeze({device_id:"12345678-1234-4234-8234-123456789abc",audience:"https://fixture.invalid"});
let review,keys,timer;
const now=()=>Math.floor(Date.now()/1000);
function finish(message) {
  clearInterval(timer);byId("status").textContent=message;
  byId("approve").disabled=true;byId("deny").disabled=true;byId("again").hidden=false;
}
async function start() {
  clearInterval(timer);byId("approve").disabled=true;byId("deny").disabled=false;byId("again").hidden=true;
  try {
    keys=await crypto.subtle.generateKey("Ed25519",false,["sign","verify"]);
    review=prepareReview(JSON.stringify({execution_id:crypto.randomUUID(),...pins,tool:"shell.exec",arguments:{command:"id -u",timeout_ms:1000},proposal_expires_at:now()+120}),pins,now());
    byId("payload").textContent=review.text;
    byId("approve").disabled=false;
    const tick=()=>{const left=review.expires_at-now();if(left<=0)finish("Approval expired. No operation was authorized.");else byId("status").textContent="Approval expires in "+left+" seconds.";};
    tick();timer=setInterval(tick,1000);
  } catch {finish("This browser cannot initialize the test signer.");}
}
byId("approve").addEventListener("click",async()=>{
  byId("approve").disabled=true;byId("deny").disabled=true;clearInterval(timer);
  try {await signReviewed(review,keys.privateKey,now());finish("Fixture signature created once. No command was sent.");}
  catch {finish("Approval expired or unavailable. No command was sent.");}
  keys=null;review=null;
});
byId("deny").addEventListener("click",()=>{keys=null;review=null;finish("Denied. No command was signed or sent.");});
byId("again").addEventListener("click",start);
start();
