// Independent signer review prototype. No network or production credentials.
const MAX = 32768;
const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const encoder = new TextEncoder();
const DOMAIN = encoder.encode("commandcore-owner-job-v1\0");
const issuedReviews = new WeakSet();
const consumedReviews = new WeakSet();
export function strictJson(text) {
  if (typeof text !== "string" || encoder.encode(text).length > MAX) throw Error("Proposal too large");
  let i = 0;
  const ws = () => { while (/[ \t\r\n]/.test(text[i] || "x")) i++; };
  const string = () => {
    ws();
    if (text[i] !== '"') throw Error("Expected string");
    const start = i++;
    while (i < text.length) {
      if (text[i] === "\\") { i+=2; continue; }
      if (text[i] === '"') {
        const value = JSON.parse(text.slice(start, ++i));
        for (let k=0; k<value.length; k++) {
          const n=value.charCodeAt(k);
          if (n >= 0xd800 && n <= 0xdbff) {
            const next=value.charCodeAt(++k);
            if (!(next >= 0xdc00 && next <= 0xdfff)) throw Error("Invalid Unicode");
          } else if (n >= 0xdc00 && n <= 0xdfff) throw Error("Invalid Unicode");
        }
        return value;
      }
      i++;
    }
    throw Error("Unterminated string");
  };
  const value = (depth=0) => {
    if (depth > 24) throw Error("Excessive nesting");
    ws(); const ch=text[i];
    if (ch === '"') return string();
    if (ch === "{") {
      i++; ws(); const result=Object.create(null);
      if (text[i] === "}") { i++; return result; }
      while (true) {
        const key=string();
        if (Object.hasOwn(result,key)) throw Error("Duplicate field");
        ws(); if (text[i++] !== ":") throw Error("Expected colon");
        result[key]=value(depth+1); ws();
        const end=text[i++]; if (end === "}") return result;
        if (end !== ",") throw Error("Expected comma");
      }
    }
    if (ch === "[") {
      i++; ws(); const array=[];
      if (text[i] === "]") { i++; return array; }
      while(true) {
        array.push(value(depth+1)); ws();
        const end=text[i++]; if (end === "]") return array;
        if (end !== ",") throw Error("Expected comma");
      }
    }
    for (const [literal,result] of [["true",true],["false",false],["null",null]]) {
      if (text.startsWith(literal,i)) { i+=literal.length; return result; }
    }
    const token=/^-?(?:0|[1-9][0-9]*)/.exec(text.slice(i))?.[0];
    if (!token || token === "-0") throw Error("Invalid number");
    i+=token.length;
    if (!Number.isSafeInteger(Number(token))) throw Error("Unsafe integer");
    return Number(token);
  };
  const result=value(); ws();
  if (i !== text.length) throw Error("Trailing JSON");
  return result;
}
const exact=(object, fields) => object && !Array.isArray(object) && typeof object==="object"
  && Object.keys(object).length===fields.length && fields.every(k=>Object.hasOwn(object,k));
const asciiJson=(value)=>JSON.stringify(value,null,2).replace(/[^\x20-\x7e\n]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));
const b64=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes)));
export function prepareReview(raw, pins, now, crypto=globalThis.crypto) {
  if (!Number.isSafeInteger(now)) throw Error("Invalid clock");
  const p=strictJson(raw);
  if (!exact(p,["execution_id","device_id","audience","tool","arguments","proposal_expires_at"])
      || typeof p.execution_id!=="string" || typeof p.device_id!=="string"
      || !UUID4.test(p.execution_id) || !UUID4.test(p.device_id)
      || p.device_id!==pins.device_id || p.audience!==pins.audience
      || !pins.audience.startsWith("https://") || new URL(pins.audience).origin!==pins.audience
      || p.tool!=="shell.exec" || !Number.isSafeInteger(p.proposal_expires_at)
      || !(now<p.proposal_expires_at&&p.proposal_expires_at<=now+300)) throw Error("Proposal or paired recipient mismatch");
  const a=p.arguments;
  if (!(exact(a,["command","timeout_ms"])||exact(a,["command","timeout_ms","cwd"]))
      || typeof a.command!=="string" || !a.command.trim() || a.command.includes("\0")
      || encoder.encode(a.command).length>8192 || !Number.isSafeInteger(a.timeout_ms)
      || a.timeout_ms<100||a.timeout_ms>10000
      || (Object.hasOwn(a,"cwd")&&(typeof a.cwd!=="string"||!a.cwd.startsWith("/")||a.cwd.includes("\0")||encoder.encode(a.cwd).length>4096))) throw Error("Operation out of pilot scope");
  const nonce=Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,"0")).join("");
  const job={version:1,device_id:p.device_id,audience:p.audience,execution_id:p.execution_id,nonce,issued_at:now,expires_at:Math.min(now+60,p.proposal_expires_at),profile:"FULL_CONTROL",tool:p.tool,arguments:a};
  const review=Object.freeze({text:asciiJson(job),expires_at:job.expires_at,execution_id:job.execution_id});
  issuedReviews.add(review);
  return review;
}
export async function signReviewed(review, testPrivateKey, now, crypto=globalThis.crypto) {
  if (!issuedReviews.has(review)||consumedReviews.has(review)||!Number.isSafeInteger(now)) throw Error("Review unavailable or already consumed");
  const job=strictJson(review.text);
  if (now>=job.expires_at || now<job.issued_at || job.expires_at-job.issued_at>60
      || job.execution_id!==review.execution_id || job.expires_at!==review.expires_at) throw Error("Review expired or changed");
  const body=encoder.encode(review.text);
  const bytes=new Uint8Array(DOMAIN.length+body.length);bytes.set(DOMAIN);bytes.set(body,DOMAIN.length);
  consumedReviews.add(review);
  const signature=await crypto.subtle.sign("Ed25519",testPrivateKey,bytes);
  return {payload_b64:b64(body),signature_b64:b64(signature)};
}
