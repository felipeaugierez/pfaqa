self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));
self.addEventListener("push", event => {
  let data = {title:"Team Pfaqa 💕", body:"Your paqa sent you a request!"};
  try { if (event.data) data = {...data, ...event.data.json()}; } catch {}
  event.waitUntil(self.registration.showNotification(data.title, {
    body: data.body, icon:"./icon-192.png"
  }));
});
self.addEventListener("notificationclick", event => {
  event.notification.close();
  event.waitUntil((async () => {
    const url = self.registration.scope;
    const windows = await self.clients.matchAll({type:"window", includeUncontrolled:true});
    for (const client of windows) if (client.url.startsWith(url) && "focus" in client) return client.focus();
    return self.clients.openWindow(url);
  })());
});
