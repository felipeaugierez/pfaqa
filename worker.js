import { vapidHeaders, encryptNotification } from "@block65/webcrypto-web-push";

const messages = {
  massage: "Your paqa wants a massage! 💆‍♀️",
  kisses: "Tushe wants Pucje! 💋",
  hugs: "Tushe needs Huggies! 🫂",
  cuddles: "Your paqa wants cuddles! 🥰",
  spassi: "Tushe wants Spassi! 🥤",
  hungry: "Tushe is hungry! 🍽️",
  snack: "Tushe wants a snack! 🍪",
  call: "Tushe wants you to call her! 📞"
};
function authorized(request, expected) {
  // Long randomly generated secrets; comparison avoids early exit on mismatching bytes.
  if (!expected) return false;
  const presented = request.headers.get("Authorization") || "";
  const correct = "Bearer " + expected;
  let difference = presented.length ^ correct.length;
  for (let i = 0; i < correct.length; i++) difference |= (presented.charCodeAt(i) || 0) ^ correct.charCodeAt(i);
  return difference === 0;
}
function validSubscription(s) {
  if (!s || typeof s.endpoint !== "string" || s.endpoint.length > 2048) return false;
  try {
    const u = new URL(s.endpoint);
    // The only intended receiver is an Apple device.
    if (u.protocol !== "https:" || u.port || u.username || u.password ||
      !(u.hostname === "web.push.apple.com" || u.hostname.endsWith(".web.push.apple.com"))) return false;
  } catch { return false; }
  return /^[A-Za-z0-9_-]{87}$/.test(s.keys?.p256dh || "") &&
         /^[A-Za-z0-9_-]{22}$/.test(s.keys?.auth || "");
}
// Only expose the public key. Pairing codes stay in the account's KV dashboard.
function encode(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
}
async function initialize(kv) {
  const existing = await kv.get("vapid","json");
  if (existing) return existing.publicKey;
  const pair = await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
  const publicKey = encode(new Uint8Array(await crypto.subtle.exportKey("raw",pair.publicKey)));
  const privateKey = (await crypto.subtle.exportKey("jwk",pair.privateKey)).d;
  for (const key of ["RECEIVER_CODE","SENDER_CODE"]) {
    if (!await kv.get(key)) await kv.put(key,encode(crypto.getRandomValues(new Uint8Array(18))));
  }
  await kv.put("vapid",JSON.stringify({publicKey,privateKey}));
  return publicKey;
}

async function prepare(env, message, state) {
  state.step = "Read iPhone registration";
  const sub = await env.PFAQA_KV.get("iphone","json");
  if (!sub) return {error:"Your faqa has not registered his iPhone yet"};
  if (!validSubscription(sub)) return {error:"Invalid stored subscription; register again"};
  state.step = "Read push configuration";
  const keys = await env.PFAQA_KV.get("vapid","json");
  state.step = "Sign push request";
  const {headers} = await vapidHeaders(sub, {
    subject:env.VAPID_SUBJECT, publicKey:keys.publicKey, privateKey:keys.privateKey
  });
  state.step = "Encrypt notification";
  const bytes = new TextEncoder().encode(JSON.stringify({title:"Team Pfaqa 💕",body:message}));
  const body = await encryptNotification(sub,bytes,{pad:false});
  state.step = "Create Apple request";
  const options = {
    method:"POST", redirect:"manual", body:body.buffer,
    headers:{...headers,TTL:"3600","Content-Encoding":"aes128gcm","Content-Type":"application/octet-stream"}
  };
  new Request(sub.endpoint,options);
  return {url:sub.endpoint,options};
}
function failure(state,err) {
  const name = ["DataError","TypeError","OperationError","InvalidAccessError","NotSupportedError","SyntaxError"].includes(err?.name) ? err.name : "Error";
  return state.step + " failed (" + name + ")";
}
// Account-only diagnostic: build a push locally without ever contacting Apple.
// Keep only a short-lived stage label in KV, never the subscription or request.
async function checkSetup(env) {
  const kv=env.PFAQA_KV;
  if(await kv.get("pushCheck-v1")) return;
  const state={step:"Check configuration"};
  let status;
  try {
    const prepared=await prepare(env,"Setup check",state);
    status=prepared.error ? "No valid subscription" : "Ready";
  } catch(e) { status=failure(state,e); }
  await kv.put("pushCheck-v1",status,{expirationTtl:3600});
}

export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get("Origin");
    const cors = {
      "Access-Control-Allow-Origin": env.SITE_ORIGIN,
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Vary":"Origin",
      "Cache-Control":"no-store"
    };
    const json = (body, status=200) => Response.json(body,{status,headers:cors});
    if (origin && origin !== env.SITE_ORIGIN) return json({error:"Origin not allowed"},403);
    if (request.method === "OPTIONS") return new Response(null,{status:204,headers:cors});
    const path = new URL(request.url).pathname;
    const state={step:"Read configuration"};
    try {
      if (path === "/public-key" && request.method === "GET") {
        const publicKey=await initialize(env.PFAQA_KV);
        if (ctx && new URL(request.url).searchParams.get("check")==="1") ctx.waitUntil(checkSetup(env));
        return json({publicKey});
      }
      if (request.method !== "POST") return json({error:"Not found"},404);
      if (path === "/subscribe") {
        if (!authorized(request, await env.PFAQA_KV.get("RECEIVER_CODE"))) return json({error:"Incorrect receiver setup code"},401);
        const s = await request.json();
        if (!validSubscription(s)) return json({error:"Invalid Apple push subscription"},400);
        await env.PFAQA_KV.put("iphone",JSON.stringify(s));
        return json({ok:true});
      }
      if (path === "/send") {
        if (!authorized(request,await env.PFAQA_KV.get("SENDER_CODE"))) return json({error:"Incorrect sender code"},401);
        const {kind} = await request.json();
        if (typeof kind !== "string" || !Object.hasOwn(messages,kind)) return json({error:"Unknown request"},400);
        const prepared=await prepare(env,messages[kind],state);
        if (prepared.error) return json({error:prepared.error},409);
        state.step="Connect to Apple";
        const result=await fetch(prepared.url,prepared.options);
        if (result.status === 410 || result.status === 404)
          return json({error:"The iPhone must enable notifications again"},409);
        if (!result.ok) return json({error:"Push service rejected the request ("+result.status+")"},502);
        return json({ok:true});
      }
      return json({error:"Not found"},404);
    } catch (error) {
      console.error("Pfaqa request failed",error?.name);
      return json({error:failure(state,error)},500);
    }
  }
};
