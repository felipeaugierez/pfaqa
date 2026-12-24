import {test} from "node:test";
import assert from "node:assert/strict";
import {createECDH, randomBytes} from "node:crypto";
import worker from "./worker.js";

test("receiver pairing and four encrypted push notifications; rejects invalid access", async () => {
  const keys = createECDH("prime256v1"); keys.generateKeys();
  const client = createECDH("prime256v1"); client.generateKeys();
  const privateKey = keys.getPrivateKey();
  const kv = new Map();
  const env = {
    SITE_ORIGIN:"https://example.github.io",
    VAPID_SUBJECT:"mailto:owner@example.com",
    VAPID_SERVER_PUBLIC_KEY:keys.getPublicKey().toString("base64url"),
    VAPID_SERVER_PRIVATE_KEY:Buffer.concat([Buffer.alloc(32-privateKey.length),privateKey]).toString("base64url"),
    SENDER_CODE:"sender-test", RECEIVER_CODE:"receiver-test",
    PFAQA_KV:{
      async put(k,v){kv.set(k,v)},
      async get(k){return kv.has(k)?JSON.parse(kv.get(k)):null}
    }
  };
  const calls=[];
  const oldFetch=globalThis.fetch;
  globalThis.fetch=async(url,opts)=>{
    calls.push({url,opts});
    return new Response(null,{status:201});
  };
  try {
    const post=(path,code,body)=>worker.fetch(new Request("https://pfaqa.example.com"+path,{
      method:"POST",headers:{Origin:env.SITE_ORIGIN,Authorization:"Bearer "+code,"Content-Type":"application/json"},body:JSON.stringify(body)
    }),env);
    assert.equal((await post("/send","wrong",{kind:"hugs"})).status,401);
    assert.equal((await post("/send","sender-test",{kind:"hugs"})).status,409);
    const subscription={endpoint:"https://web.push.apple.com/example",expirationTime:null,keys:{
      p256dh:client.getPublicKey().toString("base64url"),auth:randomBytes(16).toString("base64url")
    }};
    assert.equal((await post("/subscribe","sender-test",subscription)).status,401);
    assert.equal((await post("/subscribe","receiver-test",subscription)).status,200);
    for (const kind of ["massage","kisses","hugs","cuddles"]) assert.equal((await post("/send","sender-test",{kind})).status,200);
    assert.equal(calls.length,4);
    for (const {url,opts} of calls) {
      assert.equal(url,subscription.endpoint);
      assert.equal(new Headers(opts.headers).get("content-encoding"),"aes128gcm");
      assert.ok(new Headers(opts.headers).get("authorization")?.startsWith("vapid "));
      assert.ok(opts.body);
    }
    assert.equal((await post("/send","sender-test",{kind:"unknown"})).status,400);
  } finally { globalThis.fetch=oldFetch; }
});
