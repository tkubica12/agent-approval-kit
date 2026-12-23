"""Google authorization code + PKCE; enrollment goes only to a configured consumer."""

import hashlib
import json
import secrets
from urllib.parse import urlencode

from approval_kit.proof import encode, fetch, google_claims, login_nonce, require


class Google:
    def __init__(self, origin, client_id, secret):
        if not client_id.strip() or not secret.strip():
            raise ValueError("Google configuration required")
        self.origin, self.client_id, self.secret = origin, client_id, secret
        self.callback = origin + "/callback"

    def start(self, flow):
        flow.update(verifier=secrets.token_urlsafe(48), state=secrets.token_urlsafe(32))
        if "registration" not in flow:
            flow["challenge"] = secrets.token_urlsafe(32)
            flow["nonce"] = login_nonce(self.origin, flow["challenge"])
        params = dict(client_id=self.client_id, redirect_uri=self.callback, response_type="code",
                      scope="openid email", nonce=flow["nonce"], state=flow["state"],
                      code_challenge_method="S256",
                      code_challenge=encode(hashlib.sha256(flow["verifier"].encode()).digest()))
        return "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)

    def exchange(self, flow, code):
        require(code and len(code) <= 4096)
        form = dict(grant_type="authorization_code", client_id=self.client_id, client_secret=self.secret,
                    code=code, code_verifier=flow["verifier"], redirect_uri=self.callback)
        token = fetch("https://oauth2.googleapis.com/token", data=urlencode(form).encode()).get("id_token")
        return token, google_claims(token, self.client_id, flow["nonce"])


def sync(app, owner, body):
    if "enrollment_resource" in app:
        from azure.identity import ManagedIdentityCredential

        with ManagedIdentityCredential() as identity:
            token = identity.get_token(app["enrollment_resource"] + "/.default").token
    else:
        token = app["enrollment_token"]
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json", "X-Approval-Owner": owner}
    return fetch(app["enrollment_url"], data=json.dumps(body).encode(), headers=headers)
