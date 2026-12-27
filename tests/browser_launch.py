"""Optional loopback-only Chromium smoke test: python -m tests.browser_launch."""

import json
import os
import secrets
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import sync_playwright
from waitress import create_server

from kit import create_app
from tests.fixtures import CLIENT, registry


def main(directory, chromium):
    gate = threading.Event()
    gate.set()
    posts = []
    paths = []
    arrived = threading.Event()
    link = secrets.token_urlsafe(24)

    def serve(env, start):
        path = env["PATH_INFO"]
        paths.append((env["REQUEST_METHOD"], path, env["QUERY_STRING"]))
        if path == "/callback":
            start("303 See Other", [("Location", "/"), ("Cache-Control", "no-store")])
            return [b""]
        if path in ("/", "/open"):
            arrived.set()
            gate.wait(6)
        if env["REQUEST_METHOD"] == "POST" and path == "/open":
            raw = env["wsgi.input"].read(int(env["CONTENT_LENGTH"]))
            posts.append((env.get("HTTP_ORIGIN"), parse_qs(raw.decode())))
            start("200 OK", [("Content-Type", "text/plain"), ("Cache-Control", "no-store")])
            return [b"Received once"]
        if path not in ("/", "/open", "/sw.js", "/manifest.webmanifest", "/icon-192.png", "/icon-512.png"):
            start("404 Not Found", [])
            return [b""]
        return app(env, start)

    server = create_server(serve, host="127.0.0.1", port=0)
    origin = "http://localhost:" + str(server.effective_port)
    settings = dict(KIT_ORIGIN=origin, KIT_DB=str(Path(directory, "local.db")), KIT_CONFIG=json.dumps(registry()[1]),
                    KIT_GOOGLE_CLIENT_ID=CLIENT, KIT_GOOGLE_CLIENT_SECRET=secrets.token_urlsafe())
    with patch.dict(os.environ, settings, clear=True):
        app = create_app()
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        context = chromium.new_context(viewport={"width": 390, "height": 820}, is_mobile=True, locale="en-US")
        context.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort())
        page = context.new_page()
        page.set_default_timeout(5000)
        # Ordinary locator actions wait for the pending navigation to finish.
        # Observe the visible frame while the next response is still withheld.
        signals = []
        page.on("console", lambda message: signals.append(message.text) if message.type == "debug" else None)
        page.add_init_script("""
          document.addEventListener("DOMContentLoaded", () => {
            const status = document.getElementById("launch-status");
            if (!status) return;
            new PerformanceObserver(list => {
              for (const entry of list.getEntries()) {
                if (entry.name === "first-contentful-paint" && status.offsetHeight && !location.hash)
                  console.debug("paint:" + Math.round(entry.startTime));
              }
            }).observe({type: "paint", buffered: true});
            new MutationObserver(() => {
              if (document.getElementById("launch-help").offsetHeight) console.debug("help");
            }).observe(document.getElementById("launch-help"), {attributes: true});
          });
        """)
        errors = []
        page.on("pageerror", lambda error: errors.append(type(error).__name__))
        page.goto(origin)
        page.wait_for_function("navigator.serviceWorker.getRegistration().then(r => r?.active?.state === 'activated')")
        for path in ("/", "/open#" + link):
            gate.clear()
            arrived.clear()
            signals.clear()
            try:
                response = page.goto(origin + path, wait_until="commit")
                assert response.from_service_worker and response.headers["cache-control"] == "no-store"
                deadline = time.monotonic() + 4
                while "help" not in signals and time.monotonic() < deadline:
                    page.wait_for_timeout(50)
                assert arrived.is_set() and "help" in signals
                paint = next(int(s[6:]) for s in signals if s.startswith("paint:"))
                assert paint < 2000
                print("First contentful paint:", paint, "ms, then slow-connection guidance")
            finally:
                gate.set()
            if path == "/":
                page.locator("a.primary").wait_for()
            else:
                page.get_by_text("Received once").wait_for()
        assert posts == [(origin, {"link": [link]})]
        assert all(link not in str(path) for path in paths)
        assert not errors
        assert not page.evaluate("caches.keys()")
        context.set_offline(True)
        for path in ("/", "/open#" + link):
            page.goto(origin + path, wait_until="commit")
            page.get_by_text("You’re offline", exact=True).wait_for()
            assert not urlsplit(page.url).fragment
            assert not page.locator('input[name="credential"]').count()
        context.set_offline(False)
        page.wait_for_timeout(250)
        assert len(posts) == 1 and not errors
        assert not any(method == "GET" and path == "/open" for method, path, _ in paths)
        assert paths.count(("GET", "/", "launch")) == 1
        page.goto(origin + "/callback", wait_until="commit")
        page.locator("a.primary").wait_for()
        assert paths.count(("GET", "/callback", "")) == 1
        assert len(posts) == 1 and not errors
        print("Offline feedback, no cached responses and no automatic replay")
        context.close()
    finally:
        gate.set()
        server.task_dispatcher.shutdown()
        server.close()
        thread.join(3)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory, sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            main(directory, browser)
        finally:
            browser.close()
