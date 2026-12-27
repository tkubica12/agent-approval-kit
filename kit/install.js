(() => {
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js", {scope: "/"}).catch(() => {
      document.getElementById("worker-unavailable").hidden = false;
    });
  }
  const controls = document.getElementById("installation");
  const button = controls.querySelector("button");
  const standalone = window.matchMedia("(display-mode: standalone)");
  let prompt;
  function installed() {
    prompt = null;
    controls.hidden = true;
  }
  if (standalone.matches || navigator.standalone) {
    installed();
    return;
  }
  window.addEventListener("appinstalled", installed);
  window.addEventListener("beforeinstallprompt", event => {
    if (controls.hidden || typeof event.prompt !== "function") return;
    event.preventDefault();
    prompt = event;
    button.hidden = false;
  });
  button.addEventListener("click", async () => {
    if (!prompt) return;
    const pending = prompt;
    prompt = null;
    button.hidden = true;
    try {
      await pending.prompt();
      if ((await pending.userChoice).outcome === "accepted") installed();
    } catch {
      controls.querySelector("details").open = true;
    }
  });
})();
