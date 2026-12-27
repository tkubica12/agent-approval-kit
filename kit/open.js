(() => {
  const status = document.getElementById("launch-status");
  const help = document.getElementById("launch-help");
  const form = document.getElementById("open-request");
  const link = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  const offline = () => {
    status.textContent = status.dataset.offline;
    help.hidden = false;
  };
  if (!navigator.onLine) {
    offline();
    return;
  }
  if (form && !/^[A-Za-z0-9_-]{32}$/.test(link)) {
    status.textContent = status.dataset.invalid;
    help.hidden = false;
    return;
  }
  window.addEventListener("offline", offline, {once: true});
  setTimeout(() => { help.hidden = false; }, 2000);
  // Give the standalone window a frame to paint before the network navigation.
  requestAnimationFrame(() => requestAnimationFrame(() => {
    if (!navigator.onLine) return offline();
    if (!form) return location.replace("/?launch");
    form.elements.link.value = link;
    form.requestSubmit();
  }));
})();
