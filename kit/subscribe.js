(() => {
  const form = document.getElementById("subscribe");
  const button = form.querySelector("button");
  const status = form.querySelector('[role="status"]');
  if (!("serviceWorker" in navigator) || !window.PushManager || !window.Notification) return;
  button.addEventListener("click", async () => {
    button.disabled = true;
    status.textContent = form.dataset.wait;
    try {
      if (await Notification.requestPermission() !== "granted") {
        status.textContent = form.dataset.denied;
        return;
      }
      const key = form.dataset.key.replace(/-/g, "+").replace(/_/g, "/");
      const applicationServerKey = Uint8Array.from(atob(key), char => char.charCodeAt(0));
      await navigator.serviceWorker.register("/sw.js", {scope: "/"});
      const worker = await navigator.serviceWorker.ready;
      const subscription = await worker.pushManager.subscribe({userVisibleOnly: true, applicationServerKey});
      form.elements.subscription.value = JSON.stringify(subscription.toJSON());
      form.requestSubmit();
    } catch {
      status.textContent = form.dataset.error;
      button.disabled = false;
    }
  });
  form.hidden = false;
})();
