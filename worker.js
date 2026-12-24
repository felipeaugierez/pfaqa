import { buildPushPayload } from "@block65/webcrypto-web-push";

const messages = {
  massage: "Your paqa wants a massage! 💆‍♀️",
  kisses: "Your paqa wants kisses! 💋",
  hugs: "Your paqa needs a hug! 🫂",
  cuddles: "Your paqa wants cuddles! 🥰"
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
export default {
  async fetch(request, env) {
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
    if (path === "/public-key" && request.method === "GET") return json({publicKey:env.VAPID_SERVER_PUBLIC_KEY});
    if (request.method !== "POST") return json({error:"Not found"},404);
    try {
      if (path === "/subscribe") {
        if (!authorized(request, env.RECEIVER_CODE)) return json({error:"Incorrect receiver setup code"},401);
        const s = await request.json();
        if (!validSubscription(s)) return json({error:"Invalid Apple push subscription"},400);
        await env.PFAQA_KV.put("iphone",JSON.stringify(s));
        return json({ok:true});
      }
      if (path === "/send") {
        if (!authorized(request,env.SENDER_CODE)) return json({error:"Incorrect sender code"},401);
        const {kind} = await request.json();
        if (typeof kind !== "string" || !Object.hasOwn(messages,kind)) return json({error:"Unknown request"},400);
        const subscription = await env.PFAQA_KV.get("iphone","json");
        if (!subscription) return json({error:"Your faqa has not registered his iPhone yet"},409);
        if (!validSubscription(subscription)) return json({error:"Invalid stored subscription; register again"},409);
        const payload = await buildPushPayload({
          data: JSON.stringify({title:"Team Pfaqa 💕",body:messages[kind]}),
          options:{ttl:3600}
        },subscription,{
          subject:env.VAPID_SUBJECT,
          publicKey:env.VAPID_SERVER_PUBLIC_KEY,
          privateKey:env.VAPID_SERVER_PRIVATE_KEY
        });
        const result = await fetch(subscription.endpoint,{...payload,redirect:"error"});
        if (result.status === 410 || result.status === 404)
          return json({error:"The iPhone must enable notifications again"},409);
        if (!result.ok) return json({error:"Push service rejected the request ("+result.status+")"},502);
        return json({ok:true});
      }
      return json({error:"Not found"},404);
    } catch (error) {
      console.error("Pfaqa request failed",error?.name);
      return json({error:"Request could not be processed"},500);
    }
  }
};
