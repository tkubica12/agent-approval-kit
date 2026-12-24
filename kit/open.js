(() => {
  const link = location.hash.slice(1);
  history.replaceState(null, "", "/open");
  if (!/^[A-Za-z0-9_-]{32}$/.test(link)) return;
  const form = document.getElementById("open-request");
  form.elements.link.value = link;
  form.requestSubmit();
})();
