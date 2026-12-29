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
from .web import website


def create_app():
    blob, db = os.getenv("KIT_BLOB_URL"), os.getenv("KIT_DB")
    if bool(blob) == bool(db) or ((os.getenv("WEBSITE_INSTANCE_ID") or os.getenv("CONTAINER_APP_NAME")) and not blob):
        raise ValueError("Configure one storage backend; Azure requires Blob storage")
    policy = Policy(os.environ["KIT_ORIGIN"], loads(os.environ["KIT_CONFIG"]), azure=bool(blob))
    google = Google(policy.origin, os.environ["KIT_GOOGLE_CLIENT_ID"], os.environ["KIT_GOOGLE_CLIENT_SECRET"])
    state = State(BlobStore(blob) if blob else SQLiteStore(db))
    app = Flask(__name__, static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=32768, MAX_FORM_MEMORY_SIZE=32768)
    app.extensions["approval_state"] = state
    push = configured()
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
