"""Fixed-schema events. No request, exception or identity fields."""

import json
import logging
import re
import secrets
import time

from flask import g

LOG = logging.getLogger("approval")
STAGES = frozenset({
    "login_start", "login_callback", "register", "register_callback", "return", "expired", "session",
    "exchange", "identity", "account", "login_sync", "register_sync", "response", "save", "page",
})
OUTCOMES = frozenset({"ok", "rejected", "error", "timeout", "transport", "http_error", "uncertain"})


def valid_id(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{32}", value) is not None


def begin(stage):
    g.started = time.monotonic()
    g.event = stage
    g.diagnostic_id = secrets.token_hex(16)


def restore(record):
    if valid_id(record.get("diagnostic_id")):
        g.diagnostic_id = record["diagnostic_id"]


def record(stage, outcome, status=0, *, started=None):
    if not (stage in STAGES and outcome in OUTCOMES and valid_id(g.diagnostic_id)
            and type(status) is int and (status == 0 or 100 <= status <= 599)):
        return
    elapsed = time.monotonic() - (g.started if started is None else started)
    data = dict(event="approval.enrollment", component="kit", diagnostic_id=g.diagnostic_id,
                stage=stage, outcome=outcome, http_status=status, duration_ms=max(0, int(elapsed * 1000)))
    _emit(data)


def poll(stage, outcome, started, status=0):
    if (stage not in ("auth", "read", "total", "handler")
            or outcome not in ("ok", "pending", "approved", "denied", "unavailable", "rejected",
                               "keys_unavailable", "error")
            or type(status) is not int or status not in (0, 200, 401, 403, 404, 429, 503)):
        return
    _emit(dict(event="approval.poll", component="kit", stage=stage, outcome=outcome, http_status=status,
               duration_ms=max(0, int((time.monotonic() - started) * 1000))))


def _emit(data):
    try:
        LOG.warning(json.dumps(data, separators=(",", ":")))
    except (OSError, RuntimeError):
        # The log sink is not part of the authorization or persistence transaction.
        pass
