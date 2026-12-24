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
