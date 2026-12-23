const form = document.getElementById("passkey");
const button = form.querySelector("button");
const statusLine = document.getElementById("status");
const enroll = form.getAttribute("action") === "/register";
const api = window.PublicKeyCredential;
const parse = enroll ? api?.parseCreationOptionsFromJSON : api?.parseRequestOptionsFromJSON;

if (!api || !navigator.credentials || !window.isSecureContext) {
  statusLine.textContent = statusLine.dataset.unsupported;
} else if (!parse || !api.prototype.toJSON) {
  statusLine.textContent = statusLine.dataset.update;
} else {
  button.addEventListener("click", async () => {
    button.disabled = true;
    statusLine.textContent = statusLine.dataset.wait;
    try {
      const publicKey = parse.call(api, JSON.parse(form.dataset.options));
      const credential = enroll ? await navigator.credentials.create({publicKey})
                                : await navigator.credentials.get({publicKey});
      form.elements.credential.value = JSON.stringify(credential.toJSON());
      form.requestSubmit();
    } catch {
      statusLine.textContent = statusLine.dataset.error;
      button.disabled = false;
    }
  });
  button.disabled = false;
}
