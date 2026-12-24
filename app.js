"use strict";
const $ = id => document.getElementById(id);
const api = window.PFAQA_API.replace(/\/$/, "");
const buttons = [...document.querySelectorAll("[data-kind]")];
const storageKey = "pfaqa.senderCode.v1";
let senderCode = localStorage.getItem(storageKey) || "";
let registration, publicKey, preparing;
let sending = false;
function setCodePanel() { $("senderLogin").hidden = Boolean(senderCode); }
setCodePanel();
$("saveCode").onclick = () => {
  senderCode = $("senderCode").value.trim();
  if (!senderCode) return;
  localStorage.setItem(storageKey, senderCode);
  $("senderCode").value = "";
  setCodePanel();
  $("sendStatus").textContent = "Ready. Choose a request!";
};
$("changeCode").onclick = () => {
  senderCode = ""; localStorage.removeItem(storageKey);
  setCodePanel(); $("senderCode").focus();
};
async function request(path, {method = "GET", code, body} = {}) {
  const headers = {};
  if (code) headers.Authorization = "Bearer " + code;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(api + path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store"
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Request failed (" + response.status + ")");
  return data;
}
for (const button of buttons) button.onclick = async () => {
  if (sending) return;
  if (!senderCode) { setCodePanel(); $("senderCode").focus(); return; }
  sending = true;
  buttons.forEach(b => b.disabled = true);
  $("sendStatus").textContent = "Sending your request…";
  try {
    await request("/send", {method: "POST", code: senderCode, body: {kind: button.dataset.kind}});
    $("sendStatus").textContent = "Sent to your faqa! 💕";
  } catch (e) {
    $("sendStatus").textContent = "Not sent: " + e.message;
  } finally {
    sending = false;
    buttons.forEach(b => b.disabled = false);
  }
};
function base64ToBytes(value) {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=")), c => c.charCodeAt(0));
}
async function prepareReceiver() {
  const status = $("receiverStatus");
  $("enablePush").disabled = true;
  try {
    if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window))
      throw new Error("Open this app from your iPhone Home Screen (add it through Safari first).");
    const isIOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
    if (isIOS && !navigator.standalone && !matchMedia("(display-mode: standalone)").matches)
      throw new Error("In Safari, tap Share → Add to Home Screen, then open the new icon.");
    await navigator.serviceWorker.register("./sw.js");
    registration = await navigator.serviceWorker.ready;
    const data = await request("/public-key");
    publicKey = base64ToBytes(data.publicKey);
    $("enablePush").disabled = false;
    status.textContent = localStorage.getItem("pfaqa.receiver") === "yes" && Notification.permission === "granted" && await registration.pushManager.getSubscription() ? "Notifications are enabled on this device. You can close the app." : "Enter your receiver code and tap Enable notifications.";
  } catch (e) { status.textContent = e.message; }
}
function showReceiver() {
  $("sender").hidden = true; $("receiver").hidden = false;
  if (!preparing) preparing = prepareReceiver().finally(() => { preparing = null; });
}
$("openReceiver").onclick = showReceiver;
$("back").onclick = () => { $("receiver").hidden = true; $("sender").hidden = false; };
$("enablePush").onclick = async () => {
  const code = $("ownerCode").value.trim();
  const status = $("receiverStatus");
  if (!code) { status.textContent = "Enter your receiver setup code first."; return; }
  $("enablePush").disabled = true;
  try {
    // Request permission directly inside the button click.
    const permission = await Notification.requestPermission();
    if (permission !== "granted") throw new Error("Notification permission was not granted. Check iPhone Settings.");
    let subscription = await registration.pushManager.getSubscription();
    if (!subscription) subscription = await registration.pushManager.subscribe({
      userVisibleOnly: true, applicationServerKey: publicKey
    });
    await request("/subscribe", {method:"POST", code, body: subscription.toJSON()});
    $("ownerCode").value = "";
    localStorage.setItem("pfaqa.receiver","yes");
    status.textContent = "Your iPhone is registered! You can close the app.";
  } catch (e) { status.textContent = "Setup failed: " + e.message; }
  finally { $("enablePush").disabled = false; }
};
if (localStorage.getItem("pfaqa.receiver") === "yes") { showReceiver(); }
if (!api) {
  buttons.forEach(b => b.disabled = true);
  $("senderLogin").hidden = true;
  $("changeCode").hidden = true;
  $("openReceiver").hidden = true;
  $("sendStatus").textContent = "Notifications aren’t connected yet. Come back after setup.";
}
