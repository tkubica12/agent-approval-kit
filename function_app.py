"""HTTP and cleanup triggers for Azure Functions Flex Consumption."""

import logging
import time
from io import BytesIO, StringIO
from urllib.parse import unquote_to_bytes, urlsplit

import azure.functions as func

from approval_kit import Unavailable
from approval_kit.client import EVALUATE, REQUESTS
from kit import create_app, diagnostics


def bridge(site, req):
    # WsgiMiddleware raises on 5xx. Preserve the site's sanitized response and CSP.
    url = urlsplit(req.url)
    body = req.get_body() or b""
    environ = {
        "REQUEST_METHOD": req.method, "SCRIPT_NAME": "", "PATH_INFO": unquote_to_bytes(url.path).decode("latin-1"),
        "QUERY_STRING": url.query.encode().decode("latin-1"), "SERVER_NAME": url.hostname or "",
        "SERVER_PROTOCOL": "HTTP/1.1", "SERVER_PORT": str(url.port or 443), "CONTENT_LENGTH": str(len(body)),
        "wsgi.version": (1, 0), "wsgi.url_scheme": url.scheme, "wsgi.input": BytesIO(body),
        "wsgi.errors": StringIO(), "wsgi.multithread": True, "wsgi.multiprocess": True, "wsgi.run_once": False,
    }
    for name, value in req.headers.items():
        key = name.upper().replace("-", "_")
        if key != "CONTENT_LENGTH":
            environ[key if key == "CONTENT_TYPE" else "HTTP_" + key] = value.encode().decode("latin-1")
    started = []

    def start_response(status, headers, exc_info=None):
        started[:] = [int(status.split(" ", 1)[0]), dict(headers)]

    result = site(environ, start_response)
    try:
        content = b"".join(result)
    finally:
        if hasattr(result, "close"):
            result.close()
    status, headers = started
    return func.HttpResponse(content, status_code=status, headers=headers, mimetype=headers.get("Content-Type"))


app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)
try:
    site = create_app()
except (KeyError, TypeError, ValueError, AttributeError, Unavailable):
    logging.error("Approval service configuration invalid")
    site = None


@app.route(route="{*path}", methods=["GET", "POST"])
def approval_http(req: func.HttpRequest) -> func.HttpResponse:
    started = time.monotonic()
    path = urlsplit(req.url).path
    timing = {
        ("GET", "/"): ("approval.navigation", "home"),
        ("GET", "/open"): ("approval.navigation", "open"),
        ("POST", "/open"): ("approval.navigation", "resolve"),
        ("POST", EVALUATE): ("approval.evaluate", "handler"),
    }.get((req.method, path))
    if req.method == "GET" and path.startswith(REQUESTS + "/"):
        diagnostics.timing("approval.poll", "entry", "ok", started)
        timing = "approval.poll", "handler"
    status = 0
    try:
        if site is None:
            status = 503
            return func.HttpResponse("Service unavailable. / Služba není dostupná.", status_code=status,
                                     headers={"Cache-Control": "no-store"}, mimetype="text/plain")
        response = bridge(site, req)
        status = response.status_code
        return response
    finally:
        if timing:
            outcome = "ok" if status in (200, 303) else "rejected" if 400 <= status < 500 else "error"
            diagnostics.timing(*timing, outcome, started, status)


@app.timer_trigger(schedule="0 */2 * * * *", arg_name="timer", use_monitor=False)
def cleanup(timer: func.TimerRequest) -> None:
    if site is not None:
        site.extensions["approval_state"].cleanup()
