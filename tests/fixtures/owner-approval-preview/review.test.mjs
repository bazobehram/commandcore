import assert from "node:assert/strict";
import test from "node:test";
import {webcrypto} from "node:crypto";
import {strictJson,prepareReview,signReviewed} from "./review.mjs";
const pins={device_id:"12345678-1234-4234-8234-123456789abc",audience:"https://fixture.invalid"};
const proposal={execution_id:"87654321-4321-4321-8321-cba987654321",...pins,tool:"shell.exec",arguments:{command:"id -u",timeout_ms:1000},proposal_expires_at:1300};
test("exact reviewed bytes verify under independent ephemeral test key",async()=>{
  const keys=await webcrypto.subtle.generateKey("Ed25519",false,["sign","verify"]);
  const review=prepareReview(JSON.stringify(proposal),pins,1000,webcrypto);
  const envelope=await signReviewed(review,keys.privateKey,1001,webcrypto);
  const payload=Buffer.from(envelope.payload_b64,"base64");
  assert.equal(payload.toString("ascii"),review.text);
  assert.equal(JSON.parse(review.text).execution_id,proposal.execution_id);
  assert.equal(await webcrypto.subtle.verify("Ed25519",keys.publicKey,Buffer.from(envelope.signature_b64,"base64"),Buffer.concat([Buffer.from("commandcore-owner-job-v1\0"),payload])),true);
  await assert.rejects(()=>signReviewed(review,keys.privateKey,1002,webcrypto));
  await assert.rejects(()=>signReviewed({...review,text:review.text.replace("id -u","other")},keys.privateKey,1002,webcrypto));
  const next=prepareReview(JSON.stringify(proposal),pins,1000,webcrypto);
  await assert.rejects(()=>signReviewed(next,keys.privateKey,1060,webcrypto));
});
test("mismatch, expiry and unbounded operation do not enter review",()=>{
  for (const p of [
    {...proposal,device_id:"87654321-4321-4321-8321-cba987654321"},
    {...proposal,audience:"https://other.invalid"},
    {...proposal,proposal_expires_at:1000},
    {...proposal,tool:"process.start"},
    {...proposal,arguments:{command:"id",timeout_ms:10001}},
    {...proposal,arguments:{command:"id",timeout_ms:1000,env:{X:"Y"}}}
  ]) assert.throws(()=>prepareReview(JSON.stringify(p),pins,1000,webcrypto));
});
test("duplicate keys, lone surrogates and unsafe numbers are rejected",()=>{
  for(const raw of ['{"x":1,"x":2}','{"x":-0}','{"x":1.7}','{"x":"\\ud800"}','{"x":true} trailing']) assert.throws(()=>strictJson(raw));
});
test("control and bidi characters are escaped in the exact review",()=>{
  const review=prepareReview(JSON.stringify({...proposal,arguments:{command:"echo \u001b\u202e",timeout_ms:1000}}),pins,1000,webcrypto);
  assert.equal(review.text.includes("\u001b"),false);
  assert.equal(review.text.includes("\u202e"),false);
  assert.ok(review.text.includes("\\u001b")&&review.text.includes("\\u202e"));
});
