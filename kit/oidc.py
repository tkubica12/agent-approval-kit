"""Google authorization code + PKCE; enrollment goes only to a configured consumer."""

import hashlib
import json
import os
import secrets
import time
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, build_opener

from flask import g

from approval_kit.proof import SlowDown, Unavailable, _NoRedirect, encode, loads, login_nonce, require
from .diagnostics import record, timing


class RemoteFailure(Unavailable):
    def __init__(self, outcome, status=0):
        self.outcome = outcome
        self.status = status


def fetch(url, *, data, headers=None):
    # The SDK deliberately collapses transport errors. Here we need their category,
    # never the exception text, URL, response body or request headers.
    measure = headers and "X-Approval-Diagnostic-Id" in headers
    stage, started, outcome = "sync_headers", time.monotonic(), "error"
    try:
        with build_opener(_NoRedirect).open(Request(url, data, headers or {}), timeout=10) as response:
            if response.status != 200:
                raise RemoteFailure("http_error", response.status)
            if measure:
                timing("approval.navigation", stage, "ok", started)
                stage, started = "sync_body", time.monotonic()
            raw = response.read(65537)
            require(len(raw) <= 65536)
            result = loads(raw)
            outcome = "ok"
            return result
    except HTTPError as error:
        error.close()
        raise RemoteFailure("http_error", error.code) from None
    except (OSError, HTTPException) as error:
        reason = error.reason if isinstance(error, URLError) else error
        raise RemoteFailure("timeout" if isinstance(reason, TimeoutError) else "transport") from None
    finally:
        if measure:
            timing("approval.navigation", stage, outcome, started)


def exchange_json(stage, url, **kwargs):
    started = time.monotonic()
    g.remote_attempt = True
    try:
        result = fetch(url, **kwargs)
    except RemoteFailure as error:
        record(stage, error.outcome, error.status, started=started)
        if error.status in (400, 401, 403, 413, 429):
            g.uncertain = False
        if error.status == 429:
            raise SlowDown() from None
        raise
    except Unavailable:
        record(stage, "uncertain", 200, started=started)
        raise
    record(stage, "ok", 200, started=started)
    return result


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
        return exchange_json("exchange", "https://oauth2.googleapis.com/token",
                             data=urlencode(form).encode()).get("id_token")


def sync(app, owner, body):
    g.remote_attempt = False
    if "enrollment_resource" in app:
        from azure.identity import ManagedIdentityCredential

        client_id = (os.getenv("AZURE_CLIENT_ID") or "").strip()
        started, outcome = time.monotonic(), "error"
        try:
            credential = ManagedIdentityCredential(client_id=client_id) if client_id else ManagedIdentityCredential()
            with credential as identity:
                token = identity.get_token(app["enrollment_resource"] + "/.default").token
            outcome = "ok"
        finally:
            timing("approval.navigation", "sync_identity", outcome, started)
    else:
        token = app["enrollment_token"]
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
               "X-Approval-Owner": owner, "X-Approval-Diagnostic-Id": g.diagnostic_id}
    g.uncertain = "registration" in body
    return exchange_json("register_sync" if g.uncertain else "login_sync", app["enrollment_url"],
                         data=json.dumps(body).encode(), headers=headers)
