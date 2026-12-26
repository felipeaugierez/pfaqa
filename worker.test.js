import {test} from "node:test";
import assert from "node:assert/strict";
import {createECDH, randomBytes} from "node:crypto";
import worker from "./worker.js";

test("receiver pairing and eight encrypted push notifications; rejects invalid access", async () => {
  const client = createECDH("prime256v1"); client.generateKeys();

  const kv = new Map();
  const env = {
    SITE_ORIGIN:"https://example.github.io",
    VAPID_SUBJECT:"mailto:owner@example.com",
    PFAQA_KV:{
      async put(k,v){kv.set(k,v)},
      async get(k,type){return kv.has(k)?(type==="json"?JSON.parse(kv.get(k)):kv.get(k)):null}
    }
  };
  const calls=[];
  const oldFetch=globalThis.fetch;
  globalThis.fetch=async(url,opts)=>{
    calls.push({url,opts});
    return new Response(null,{status:201});
  };
  try {
    const start=()=>worker.fetch(new Request("https://pfaqa.example.com/public-key"),env).then(r=>r.json());
    const result=await start();
    assert.deepEqual(Object.keys(result),["publicKey"]);
    assert.equal(result.publicKey.length,87);
    assert.deepEqual(await start(),result);
    assert.notEqual(kv.get("SENDER_CODE"),kv.get("RECEIVER_CODE"));
    const post=(path,code,body)=>worker.fetch(new Request("https://pfaqa.example.com"+path,{
      method:"POST",headers:{Origin:env.SITE_ORIGIN,Authorization:"Bearer "+code,"Content-Type":"application/json"},body:JSON.stringify(body)
    }),env);
    assert.equal((await post("/send","wrong",{kind:"hugs"})).status,401);
    assert.equal((await post("/send",kv.get("SENDER_CODE"),{kind:"hugs"})).status,409);
    const subscription={endpoint:"https://web.push.apple.com/example",expirationTime:null,keys:{
      p256dh:client.getPublicKey().toString("base64url"),auth:randomBytes(16).toString("base64url")
    }};
    assert.equal((await post("/subscribe",kv.get("SENDER_CODE"),subscription)).status,401);
    assert.equal((await post("/subscribe",kv.get("RECEIVER_CODE"),subscription)).status,200);
    for (const kind of ["massage","kisses","hugs","cuddles","hungry","snack","spassi","call"]) assert.equal((await post("/send",kv.get("SENDER_CODE"),{kind})).status,200);
    assert.equal(calls.length,8);
    for (const {url,opts} of calls) {
      assert.equal(url,subscription.endpoint);
      assert.equal(new Headers(opts.headers).get("content-encoding"),"aes128gcm");
      assert.ok(new Headers(opts.headers).get("authorization")?.startsWith("vapid "));
      assert.ok(opts.body);
    }
    assert.equal((await post("/send",kv.get("SENDER_CODE"),{kind:"unknown"})).status,400);
  } finally { globalThis.fetch=oldFetch; }
});
