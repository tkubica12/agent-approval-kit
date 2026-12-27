// No versioned application data: an old, suspended tab need not delay activation.
self.addEventListener("install", event => event.waitUntil(self.skipWaiting()));

self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.mode !== "navigate" || request.method !== "GET" || request.destination !== "document") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || url.search || !["/", "/open"].includes(url.pathname)) return;

  // Only public launch UI. Never fetch, retain or replay a server response.
  const cs = self.navigator.language.startsWith("cs");
  const notification = url.pathname === "/open";
  const title = notification
    ? (cs ? "Otevírám žádost…" : "Opening the request…")
    : (cs ? "Připojuji se…" : "Connecting…");
  const text = cs
    ? "Zkontrolujte připojení. Pokud se žádost neotevře, použijte kód z konverzace."
    : "Check your connection. If the request doesn’t open, use the code from your conversation.";
  const form = notification
    ? '<form action="/open" id="open-request" method="post"><input type="hidden" name="link"></form>'
    : "";
  const html = `<!doctype html><html lang="${cs ? "cs" : "en"}"><head>
    <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#005c52"><title>Agent Approval Kit</title>
    <style>${launch.css}</style></head><body>
    <header><strong>Agent Approval Kit</strong></header>
    <main><h1 id="launch-status" role="status" data-offline="${cs ? "Jste offline" : "You’re offline"}"
      data-invalid="${cs ? "Odkaz není úplný" : "This link is incomplete"}">${title}</h1>
    <div id="launch-help" hidden><p>${text}</p><a href="/">${cs ? "Otevřít aplikaci" : "Open the app"}</a></div>
    ${form}<script>${launch.js}</script></main></body></html>`;
  event.respondWith(new Response(html, {headers: {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Security-Policy": launch.csp,
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY"
  }}));
});

self.addEventListener("push", event => {
  const data = event.data?.json();
  if (!data || !/^[A-Za-z0-9_-]{32}$/.test(data.link) ||
      !Number.isSafeInteger(data.expires) || Date.now() >= data.expires * 1000) return;
  const description = data.lang === "cs" ? "Otevřete aplikaci a zkontrolujte žádost." : "Open the app to review a request.";
  event.waitUntil(self.registration.showNotification("Agent Approval Kit", {
    body: description, icon: "/icon-192.png", data: {link: data.link, expires: data.expires}
  }));
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const data = event.notification.data;
  if (!data || !/^[A-Za-z0-9_-]{32}$/.test(data.link) ||
      !Number.isSafeInteger(data.expires) || Date.now() >= data.expires * 1000) return;
  event.waitUntil(self.clients.openWindow(new URL("/open#" + data.link, self.location.origin).href));
});
