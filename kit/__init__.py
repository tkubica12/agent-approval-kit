"""Application factory shared by container WSGI and Azure Functions."""

import logging
import os

from flask import Flask, request
from werkzeug.exceptions import HTTPException

from approval_kit.proof import Busy, SlowDown, Unavailable, loads
from .api import routes
from .oidc import Google
from .policy import Policy
from .push import configured
from .store import BlobStore, SQLiteStore, State
from .vault import KeyVault
from .web import website


def _resolve_required(vault, env_name, secret_name_env):
    direct = os.getenv(env_name, "")
    if direct:
        return direct
    if vault is not None:
        secret_name = os.getenv(secret_name_env, "")
        if secret_name:
            return vault.secret(secret_name)
    return os.environ[env_name]


def _resolve_vapid_key(vault):
    if (
        vault is not None
        and not os.getenv("KIT_VAPID_PRIVATE_KEY", "")
        and os.getenv("KIT_VAPID_SUBJECT", "").strip()
        and os.getenv("KIT_PUSH_ORIGINS", "").strip()
    ):
        secret_name = os.getenv("KIT_VAPID_PRIVATE_KEY_SECRET_NAME", "")
        if secret_name:
            return vault.secret(secret_name)
    return None


def create_app():
    blob, db = os.getenv("KIT_BLOB_URL"), os.getenv("KIT_DB")
    if bool(blob) == bool(db) or ((os.getenv("WEBSITE_INSTANCE_ID") or os.getenv("CONTAINER_APP_NAME")) and not blob):
        raise ValueError("Configure one storage backend; Azure requires Blob storage")
    vault = KeyVault.from_env(azure=bool(blob))
    policy = Policy(os.environ["KIT_ORIGIN"], loads(os.environ["KIT_CONFIG"]), azure=bool(blob))
    client_id = _resolve_required(vault, "KIT_GOOGLE_CLIENT_ID", "KIT_GOOGLE_CLIENT_ID_SECRET_NAME")
    client_secret = _resolve_required(vault, "KIT_GOOGLE_CLIENT_SECRET", "KIT_GOOGLE_CLIENT_SECRET_NAME")
    google = Google(policy.origin, client_id, client_secret)
    state = State(BlobStore(blob) if blob else SQLiteStore(db))
    app = Flask(__name__, static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=32768, MAX_FORM_MEMORY_SIZE=32768)
    app.extensions["approval_state"] = state
    push = configured(_resolve_vapid_key(vault))
    app.register_blueprint(routes(policy, state, push))
    app.register_blueprint(website(policy, state, google, push))

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.after_request
    def protect(response):
        response.headers.update({
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer" if request.path == "/callback" else "same-origin",
            "X-Frame-Options": "DENY",
            "Strict-Transport-Security": "max-age=31536000",
            "Permissions-Policy": "publickey-credentials-get=(self), publickey-credentials-create=(self)",
        })
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        return response

    @app.errorhandler(Exception)
    def failure(error):
        if isinstance(error, (Unavailable, Busy, SlowDown)):
            status = 429 if isinstance(error, SlowDown) else 409 if isinstance(error, Busy) else 403
        elif isinstance(error, HTTPException):
            status = error.code
        else:
            logging.error("Approval service failure")
            status = 503
        if request.blueprint == "web":
            return app.extensions["approval_error"](status)
        return {"error": "request_rejected"}, status

    return app
