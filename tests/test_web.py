import base64
import hashlib
import html
import json
import os
import re
import secrets
import struct
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError, URLError
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from flask import Flask, request
from waitress import create_server

from approval_kit import Client, Trust, Unavailable
from approval_kit.proof import fetch
from kit import create_app
from kit.oidc import fetch as remote_fetch
from kit.store import SQLiteStore
from tests.fixtures import CLIENT, EMAIL, Authenticator, Identity, registry
from tests.test_sdk import OPTIONS, SCOPE

ORIGIN = "http://localhost:8080"


def hidden(response, name):
    return html.unescape(re.search(f'name="{name}" value="([^"]+)"', response.text)[1])


def options(response):
    return json.loads(html.unescape(re.search("data-options='([^']+)'", response.text)[1]))


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.google = Identity()

    def server(self, app):
        http = create_server(app, host="127.0.0.1", port=0, threads=4)
        thread = threading.Thread(target=http.run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(http.close)
        return "http://127.0.0.1:" + str(http.effective_port)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.token, self.config = registry()
        self.auth = Authenticator(ORIGIN)
        self.identity = {"email": EMAIL}
        self.trusts = {}
        self.enterContext(patch("approval_kit.proof.fetch", return_value=self.google.keys))
        self.enterContext(patch("kit.oidc.fetch", side_effect=self.exchange))

    def configure(self, **settings):
        for name, app in self.config["apps"].items():
            for resource in app["resources"]:
                owner = resource["owner"]
                self.trusts[name, owner] = Trust(SQLiteStore(str(self.directory / "consumer.db")), origin=ORIGIN,
                                                  audience=app["audience"], app_id=name, owner=owner,
                                                  client_id=CLIENT, email=self.config["users"][owner]["email"])
        backend = Flask("consumer")

        @backend.post("/enroll/<name>")
        def enroll(name):
            token = self.config["apps"][name]["enrollment_token"]
            if request.headers.get("Authorization") != "Bearer " + token:
                return {}, 401
            try:
                return self.trusts[name, request.headers["X-Approval-Owner"]].sync(**request.json)
            except Unavailable:
                return {}, 403

        endpoint = self.server(backend)
        for name, app in self.config["apps"].items():
            app["enrollment_url"] = endpoint + "/enroll/" + name
        env = dict(KIT_ORIGIN=ORIGIN, KIT_DB=str(self.directory / "kit.db"), KIT_GOOGLE_CLIENT_ID=CLIENT,
                   KIT_GOOGLE_CLIENT_SECRET=secrets.token_urlsafe(32), KIT_CONFIG=json.dumps(self.config), **settings)
        with patch.dict(os.environ, env, clear=True):
            self.app = create_app()
        self.http = self.app.test_client()
        self.base = self.server(self.app)
        self.client = Client(self.trusts["warehouse", "owner"], token=self.token, resource_type="warehouse",
                             resource_id="east", base_url=self.base)

    def exchange(self, url, **kwargs):
        if url != "https://oauth2.googleapis.com/token":
            self.assertTrue(url.startswith("http://127.0.0.1:"))
            return fetch(url, **kwargs)
        body = parse_qs(kwargs["data"].decode())
        pkce = base64.urlsafe_b64encode(hashlib.sha256(body["code_verifier"][0].encode()).digest()).decode().rstrip("=")
        self.assertEqual(pkce, self.query["code_challenge"][0])
        return {"id_token": self.google.token(self.query["nonce"][0], **self.identity)}

    def callback(self, response, expected=303):
        self.query = parse_qs(urlsplit(response.location).query)
        self.assertEqual(self.query["scope"], ["openid email"])
        self.callback_path = "/callback?state=" + self.query["state"][0] + "&code=synthetic"
        result = self.http.get(self.callback_path)
        self.assertEqual(result.status_code, expected)
        self.assertEqual(result.headers["Referrer-Policy"], "no-referrer")
        return self.http.get("/") if expected == 303 else result

    def post(self, path, page, **data):
        return self.http.post(path, data=dict(csrf=hidden(page, "csrf"), **data), headers={"Origin": ORIGIN})

    def login(self, name=None):
        page = self.callback(self.http.get("/login"))
        if name:
            page = self.callback(self.post("/choose", page, app=name))
        self.assertIn("Create your passkey", page.text)
        self.check_csp(page)
        registration = self.auth.credential(options(page)["challenge"], register=True)
        code = self.callback(self.post("/register", page, credential=json.dumps(registration)))
        self.assertIn("Enter the request code", code.text)
        self.assertNotIn("parseCreationOptionsFromJSON", code.text)
        return code

    def check_csp(self, page):
        self.assertEqual(page.headers["Referrer-Policy"], "same-origin")
        for tag in ("style", "script"):
            text = re.search(f"<{tag}>(.*?)</{tag}>", page.text, re.S)[1]
            checksum = base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
            self.assertIn("'sha256-" + checksum + "'", page.headers["Content-Security-Policy"])
        self.assertIn("<noscript>", page.text)
        self.assertNotIn("unsafe-inline", page.headers["Content-Security-Policy"])

    def test_http_round_trip_and_replay(self):
        self.configure()
        code = self.login()
        self.assertEqual(self.http.get(self.callback_path).status_code, 403)
        scope = dict(SCOPE, sku="<script>test</script>")
        pending = self.client.prepare("worker", scope, **OPTIONS)
        review = self.post("/review", code, code=pending["user_code"])
        self.check_csp(review)
        self.assertNotIn(scope["sku"], review.text)
        self.assertIn("&lt;script&gt;", review.text)
        challenge = options(review)["challenge"]
        fields = dict(challenge=challenge, credential=json.dumps(self.auth.credential(challenge)))
        self.assertEqual(self.post("/approve", review, **fields).status_code, 200)
        self.assertEqual(self.post("/approve", review, **fields).status_code, 403)
        self.assertEqual(self.client.claim("worker", pending["request_id"], **OPTIONS)[0], scope)
        self.assertEqual(self.client.claim("worker", pending["request_id"], **OPTIONS), ("consumed", None))
        self.identity["sub"] = "replacement"
        self.callback(self.http.get("/login"), 403)

    def test_deny_and_browser_boundaries(self):
        self.configure()
        self.assertIn("Kontrola žádosti", self.http.get("/?lang=cs").text)
        self.http.get("/?lang=en")
        code = self.login()
        pending = self.client.prepare("worker", SCOPE, **OPTIONS)
        data = dict(csrf=hidden(code, "csrf"), code=pending["user_code"])
        for origin in ("null", "https://unrelated.example.org"):
            self.assertEqual(self.http.post("/review", data=data, headers={"Origin": origin}).status_code, 403)
        review = self.post("/review", code, code=pending["user_code"])
        second = self.post("/review", code, code=pending["user_code"])
        self.assertEqual(self.post("/deny", review, challenge=options(review)["challenge"]).status_code, 403)
        self.assertEqual(self.post("/deny", second, challenge=options(second)["challenge"]).status_code, 200)
        self.assertEqual(self.client.claim("worker", pending["request_id"], **OPTIONS), ("denied", None))
        self.assertEqual(self.post("/logout", code).status_code, 303)
        self.assertEqual(self.post("/review", code, code=data["code"]).status_code, 403)

    def test_multiple_owners_apps_and_atomic_attempts(self):
        other_token, config = registry()
        self.config["apps"]["other"] = config["apps"]["warehouse"]
        second = "second@example.org"
        self.config["users"]["second"] = {"email": second}
        self.config["apps"]["warehouse"]["resources"].append(dict(
            self.config["apps"]["warehouse"]["resources"][0], owner="second", id="west"))
        self.configure()
        page = self.login("other")
        pending = self.client.prepare("worker", SCOPE, **OPTIONS)
        self.assertEqual(self.post("/review", page, code=pending["user_code"]).status_code, 404)
        other = Client(self.trusts["other", "owner"], token=other_token, resource_type="warehouse", resource_id="east",
                       base_url=self.base)
        separate = other.prepare("worker", SCOPE, **OPTIONS)
        self.assertEqual(self.post("/review", page, code=separate["user_code"]).status_code, 200)
        self.identity.update(email=second, sub="second-user")
        self.auth = Authenticator(ORIGIN)
        code = self.login()
        self.assertEqual(self.post("/review", code, code=pending["user_code"]).status_code, 404)
        cookie = self.http.get_cookie("approval")

        def guess(_):
            http = self.app.test_client()
            http.set_cookie("approval", cookie.value)
            return http.post("/review", data=dict(code="AAAA2222", csrf=hidden(code, "csrf")),
                             headers={"Origin": ORIGIN}).status_code

        with ThreadPoolExecutor(8) as pool:
            statuses = list(pool.map(guess, range(8)))
        self.assertEqual(statuses.count(404), 4)
        self.assertEqual(statuses.count(429), 4)

    def test_enrollment_only(self):
        self.config["apps"]["warehouse"]["resources"][0]["operations"] = {}
        self.configure()
        self.login()
        with self.assertRaises(Unavailable):
            self.client.prepare("worker", SCOPE, **OPTIONS)

    def test_installation_assets_are_public_and_origin_relative(self):
        self.configure()
        login = self.http.get("/")
        self.assertIn('rel="manifest" href="/manifest.webmanifest"', login.text)
        self.assertIn("manifest-src 'self'", login.headers["Content-Security-Policy"])
        self.assertIn("img-src 'self'", login.headers["Content-Security-Policy"])
        self.assertIn('<button type="button" hidden>Install app', login.text)
        self.assertIn("Přidat na plochu", self.http.get("/?lang=cs").text)
        manifest = self.http.get("/manifest.webmanifest")
        self.assertEqual(manifest.mimetype, "application/manifest+json")
        self.assertFalse(manifest.headers.get("Set-Cookie"))
        self.assertEqual([manifest.json[k] for k in ("id", "scope", "start_url", "display")], ["/", "/", "/", "standalone"])
        sizes = set()
        for icon in manifest.json["icons"]:
            self.assertTrue(icon["src"].startswith("/icon-"))
            response = self.http.get(icon["src"])
            self.assertEqual(response.mimetype, "image/png")
            self.assertEqual(response.data[:8], b"\x89PNG\r\n\x1a\n")
            width, height = struct.unpack(">II", response.data[16:24])
            self.assertEqual(icon["sizes"], f"{width}x{height}")
            sizes.add((width, height))
        self.assertEqual(sizes, {(192, 192), (512, 512)})
        self.assertEqual(self.http.get("/icon-256.png").status_code, 404)

    def test_launch_worker_is_public_even_with_a_signed_in_owner(self):
        self.configure()
        before = self.http.get("/sw.js")
        code = self.login()
        with patch.object(self.app.extensions["approval_state"].store, "read", side_effect=AssertionError):
            after = self.http.get("/sw.js?lang=cs")
            landing = self.http.get("/open")
        self.assertEqual(before.data, after.data)
        self.assertEqual(after.mimetype, "text/javascript")
        self.assertNotIn("Set-Cookie", after.headers)
        for response in (after, landing):
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            for marker in (EMAIL, hidden(code, "csrf"), self.http.get_cookie("approval").value):
                self.assertNotIn(marker, response.text)

    def test_sync_wait_is_separated_from_body_read_without_retries(self):
        self.configure()
        for fail_body in (False, True):
            with patch("kit.oidc.build_opener") as opener, self.assertLogs("approval", "WARNING") as records:
                response = opener.return_value.open.return_value.__enter__.return_value
                response.status = 200
                if fail_body:
                    response.read.side_effect = TimeoutError("private-error")
                else:
                    response.read.return_value = b'{"result":"private-result"}'
                with self.assertRaises(Unavailable) if fail_body else nullcontext():
                    remote_fetch("https://private.example.org/enroll", data=b"private-request",
                                 headers={"X-Approval-Diagnostic-Id": "a" * 32, "Authorization": "Bearer private-token"})
            opener.return_value.open.assert_called_once()
            events = [json.loads(record.getMessage()) for record in records.records]
            self.assertEqual([(e["stage"], e["outcome"]) for e in events],
                             [("sync_headers", "ok"), ("sync_body", "error" if fail_body else "ok")])
            self.assertNotIn("private", str(records.output))
            self.assertNotIn("a" * 32, str(records.output))

    def registration(self, **extra):
        page = self.callback(self.http.get("/login"))
        registration = self.auth.credential(options(page)["challenge"], register=True)
        return self.post("/register", page, credential=json.dumps(dict(registration, **extra)))

    def test_registration_forwards_only_verified_fields(self):
        self.configure()
        start = self.registration(clientExtensionResults={"unused": "x" * 15100})
        self.assertEqual(start.status_code, 303)
        flow = next(iter(self.app.extensions["approval_state"].store.read("installation")["flows"].values()))
        self.assertNotIn("clientExtensionResults", flow["registration"])
        self.identity.update(iss="accounts.google.com", email=EMAIL.upper(), azp=CLIENT)
        with patch("kit.oidc.fetch", side_effect=self.exchange) as exchange:
            page = self.callback(start)
        self.assertIn("Enter the request code", page.text)
        self.assertLess(len(exchange.call_args.kwargs["data"]), 16384)

    def test_one_diagnostic_id_across_both_sign_ins_only(self):
        self.configure()
        with self.assertLogs("approval", "WARNING") as events, patch("kit.oidc.fetch", side_effect=self.exchange) as calls:
            self.http.get("/", headers={"X-Approval-Diagnostic-Id": "a" * 32})
            self.login()
        records = [data for r in events.records if (data := json.loads(r.getMessage()))["event"] == "approval.enrollment"]
        ids = {r["diagnostic_id"] for r in records}
        self.assertEqual(len(ids), 1)
        diagnostic_id = ids.pop()
        self.assertRegex(diagnostic_id, r"^[a-f0-9]{32}$")
        self.assertNotEqual(diagnostic_id, "a" * 32)
        self.assertTrue({"register", "register_callback", "login_callback", "login_sync", "register_sync",
                         "save", "page"}.issubset({r["stage"] for r in records}))
        for record in records:
            self.assertEqual(record.keys(), {"event", "component", "diagnostic_id", "stage", "outcome",
                                             "duration_ms", "http_status"})
            self.assertEqual(record["outcome"], "ok")
        for call in calls.call_args_list:
            if call.args[0].startswith("https://oauth2"):
                self.assertNotIn(diagnostic_id, str(call))
            else:
                self.assertEqual(call.kwargs["headers"]["X-Approval-Diagnostic-Id"], diagnostic_id)
        for marker in (EMAIL, "synthetic", "http:", "https:", self.query["nonce"][0], self.query["state"][0],
                       self.http.get_cookie("approval").value, self.trusts["warehouse", "owner"].anchor()["public_key"]):
            self.assertNotIn(marker, str(events.output))

    def test_remote_failures_do_not_expose_provider_data(self):
        self.configure()
        for error, category, status in (
            (URLError(TimeoutError("private-timeout")), "timeout", 0),
            (URLError("private-network"), "transport", 0),
            (HTTPError("private-url", 403, "private-error", {}, None), "http_error", 403),
            (HTTPError("private-url", 503, "private-error", {}, None), "http_error", 503),
        ):
            start = self.registration()

            def fail_sync(url, **kwargs):
                if url.startswith("https://oauth2"):
                    return self.exchange(url, **kwargs)
                return remote_fetch(url, **kwargs)

            with self.assertLogs("approval", "WARNING") as events, patch("kit.oidc.fetch", side_effect=fail_sync), \
                    patch("kit.oidc.build_opener") as opener:
                opener.return_value.open.side_effect = error
                page = self.callback(start, 403)
            records = [json.loads(r.getMessage()) for r in events.records]
            sync = next(r for r in records if r["stage"] == "register_sync")
            self.assertEqual((sync["outcome"], sync["http_status"]), (category, status))
            self.assertIn(sync["diagnostic_id"], page.text)
            self.assertEqual("may already be saved" in page.text, status != 403)
            self.assertNotIn("private-", page.text + str(events.output))
            self.assertEqual(opener.return_value.open.call_count, 1)

    def test_lost_confirmation_recovers_same_pin_on_login(self):
        self.configure()
        start = self.registration()

        def lost_reply(url, **kwargs):
            result = self.exchange(url, **kwargs)
            if "credential_id" in result:
                raise Unavailable("private response")
            return result

        with patch("kit.oidc.fetch", side_effect=lost_reply):
            error = self.callback(start, 403)
        self.assertIn("Confirming the passkey with the application", error.text)
        self.assertNotIn("private response", error.text)
        self.assertNotIn(EMAIL, error.text)
        anchor = self.trusts["warehouse", "owner"].anchor()
        self.assertTrue(anchor)
        self.assertEqual(self.http.get(self.callback_path).status_code, 403)
        self.assertIn("Enter the request code", self.callback(self.http.get("/login")).text)
        self.assertEqual(self.trusts["warehouse", "owner"].anchor(), anchor)

    def test_storage_failure_after_pin_does_not_require_a_new_key(self):
        self.configure()
        start = self.registration()
        store = self.app.extensions["approval_state"].store
        update = store.update

        def fail_final_write(key, change, initial):
            def before_commit(data):
                updated = change(data)
                if any("credential" in pin for pin in updated["pins"].values()):
                    raise RuntimeError("private storage detail")
                return updated

            return update(key, before_commit, initial)

        with patch.object(store, "update", side_effect=fail_final_write), self.assertLogs(level="ERROR") as logs:
            error = self.callback(start, 503)
        self.assertIn("Saving the sign-in session", error.text)
        self.assertNotIn("private storage detail", error.text + str(logs.output))
        self.assertFalse(store.read("installation")["sessions"])
        self.assertTrue(self.trusts["warehouse", "owner"].anchor())
        self.assertIn("Enter the request code", self.callback(self.http.get("/login")).text)

    def test_pending_enrollment_expires_before_second_sign_in(self):
        self.configure()
        now = int(time.time())
        with patch("time.time", return_value=now):
            page = self.callback(self.http.get("/login"))
        with patch("time.time", return_value=now + 250):
            registration = self.auth.credential(options(page)["challenge"], register=True)
            start = self.post("/register", page, credential=json.dumps(registration))
        self.http.get("/?lang=cs")
        with patch("time.time", return_value=now + 301), patch("kit.oidc.fetch") as exchange:
            error = self.callback(start, 403)
            exchange.assert_not_called()
        self.assertIn("Platnost registrace klíče vypršela", error.text)
        self.assertIsNone(self.trusts["warehouse", "owner"].anchor())
        self.http.get("/?lang=en")
        self.assertIn("Create your passkey", self.callback(self.http.get("/login")).text)

    def test_account_switch_and_invalid_callback_are_distinct(self):
        self.configure()
        start = self.registration()
        self.identity["sub"] = "another-subject"
        error = self.callback(start, 403)
        self.assertIn("Checking the selected account", error.text)
        self.assertNotIn("another-subject", error.text)
        self.assertIn("Checking the return from Google", self.http.get(self.callback_path).text)
        self.assertIsNone(self.trusts["warehouse", "owner"].anchor())

    def enroll_app(self, page, name, auth=None):
        auth = auth or self.auth
        page = self.callback(self.post("/choose", page, app=name))
        self.assertIn("Create your passkey", page.text)
        self.check_csp(page)
        registration = auth.credential(options(page)["challenge"], register=True)
        code = self.callback(self.post("/register", page, credential=json.dumps(registration)))
        self.assertIn("Enter the request code", code.text)
        self.assertNotIn("parseCreationOptionsFromJSON", code.text)
        return code

    def test_unified_owner_session_direct_codes_and_passkey_isolation(self):
        token_b, config_b = registry()
        config_b["apps"]["warehouse"]["audience"] = "github"
        self.config["apps"]["github-guard"] = config_b["apps"]["warehouse"]
        self.configure()
        auth_a = self.auth
        auth_b = Authenticator(ORIGIN)
        client_a = self.client
        client_b = Client(self.trusts["github-guard", "owner"], token=token_b, resource_type="warehouse",
                          resource_id="east", base_url=self.base)

        # 0 registered apps + 2 configured apps -> choose screen for first registration.
        choose = self.callback(self.http.get("/login"))
        self.assertIn("Choose an application", choose.text)
        code = self.enroll_app(choose, "warehouse", auth_a)
        self.assertIn("github-guard", code.text)
        self.assertIn('<details class="apps" open>', code.text)
        self.assertIn("Vyžaduje nastavení klíče", self.http.get("/?lang=cs").text)
        self.http.get("/?lang=en")

        # Manual code for unregistered app is rejected.
        req_b = client_b.prepare("worker", dict(SCOPE, sku="GH-7"), **OPTIONS)
        self.assertEqual(self.post("/review", code, code=req_b["user_code"]).status_code, 404)

        # One-click enrollment of second app from the code screen while already signed in.
        code = self.enroll_app(code, "github-guard", auth_b)
        self.assertIn("Your passkey for <strong>github-guard</strong> is ready", code.text)
        self.assertIn('<details class="apps">', code.text)
        self.assertNotIn('<details class="apps" open>', code.text)

        # Sign out -> 1x Google login goes straight to code screen without calling oidc.sync.
        self.assertEqual(self.post("/logout", code).status_code, 303)
        with patch("kit.oidc.sync", side_effect=AssertionError("unexpected sync on normal login")), \
                patch("kit.oidc.fetch", side_effect=self.exchange) as calls:
            code = self.callback(self.http.get("/login"))
        self.assertEqual(calls.call_count, 1)
        self.assertIn("Enter the request code", code.text)
        self.assertNotIn("Choose an application", code.text)

        # Enter code for App A and App B directly in the same owner session, with strict passkey isolation.
        req_a = client_a.prepare("worker", SCOPE, **OPTIONS)

        review_a = self.post("/review", code, code=req_a["user_code"])
        self.assertEqual(review_a.status_code, 200)
        self.assertIn("<dd>warehouse</dd>", review_a.text)
        opts_a = options(review_a)
        self.assertEqual([c["id"] for c in opts_a["allowCredentials"]], [self.trusts["warehouse", "owner"].anchor()["credential_id"]])
        self.assertEqual(self.post("/approve", review_a, challenge=opts_a["challenge"],
                                   credential=json.dumps(auth_b.credential(opts_a["challenge"]))).status_code, 403)
        spoofed = Authenticator(ORIGIN)
        spoofed.id = auth_a.id
        self.assertEqual(self.post("/approve", review_a, challenge=opts_a["challenge"],
                                   credential=json.dumps(spoofed.credential(opts_a["challenge"]))).status_code, 403)
        self.assertEqual(self.post("/approve", review_a, challenge=opts_a["challenge"],
                                   credential=json.dumps(auth_a.credential(opts_a["challenge"]))).status_code, 200)
        self.assertEqual(client_a.claim("worker", req_a["request_id"], **OPTIONS)[0], SCOPE)

        review_b = self.post("/review", code, code=req_b["user_code"])
        self.assertEqual(review_b.status_code, 200)
        self.assertIn("<dd>github-guard</dd>", review_b.text)
        self.assertIn("GH-7", review_b.text)
        opts_b = options(review_b)
        self.assertEqual([c["id"] for c in opts_b["allowCredentials"]],
                         [self.trusts["github-guard", "owner"].anchor()["credential_id"]])
        self.assertEqual(self.post("/approve", review_b, challenge=opts_b["challenge"],
                                   credential=json.dumps(auth_a.credential(opts_b["challenge"]))).status_code, 403)
        self.assertEqual(self.post("/approve", review_b, challenge=opts_b["challenge"],
                                   credential=json.dumps(auth_b.credential(opts_b["challenge"]))).status_code, 200)
        self.assertEqual(client_b.claim("worker", req_b["request_id"], **OPTIONS)[0], dict(SCOPE, sku="GH-7"))

    def test_resync_existing_consumer_pin_from_code_screen_after_kit_reset(self):
        token_b, config_b = registry()
        self.config["apps"]["other"] = config_b["apps"]["warehouse"]
        self.configure()
        auth_a = self.auth
        auth_b = Authenticator(ORIGIN)
        client_b = Client(self.trusts["other", "owner"], token=token_b, resource_type="warehouse",
                          resource_id="east", base_url=self.base)
        code = self.enroll_app(self.callback(self.http.get("/login")), "warehouse", auth_a)
        code = self.enroll_app(code, "other", auth_b)

        # Simulate Kit storage restore missing the second app's pin while the consumer still holds it.
        state = self.app.extensions["approval_state"]
        state.run(lambda data, now: data["pins"].pop(
            next(k for k, v in data["pins"].items()
                 if isinstance(v, dict) and v.get("credential") == self.trusts["other", "owner"].anchor())))
        code = self.http.get("/")
        self.assertIn('<details class="apps" open>', code.text)
        self.assertIn('value="other"', code.text)
        synced = self.callback(self.post("/choose", code, app="other"))
        self.assertIn("Enter the request code", synced.text)
        self.assertNotIn("Create your passkey", synced.text)
        self.assertNotIn('<details class="apps" open>', synced.text)

        pending = client_b.prepare("worker", SCOPE, **OPTIONS)
        review = self.post("/review", synced, code=pending["user_code"])
        challenge = options(review)["challenge"]
        self.assertEqual(self.post("/approve", review, challenge=challenge,
                                   credential=json.dumps(auth_b.credential(challenge))).status_code, 200)
        self.assertEqual(client_b.claim("worker", pending["request_id"], **OPTIONS)[0], SCOPE)

    def test_concurrent_final_decisions(self):
        self.configure()
        code = self.login()
        pending = self.client.prepare("worker", SCOPE, **OPTIONS)
        review = self.post("/review", code, code=pending["user_code"])
        cookie = self.http.get_cookie("approval")
        challenge = options(review)["challenge"]
        body = dict(challenge=challenge, credential=json.dumps(self.auth.credential(challenge)),
                    csrf=hidden(review, "csrf"))
        barrier = threading.Barrier(2)

        def decide(path):
            http = self.app.test_client()
            http.set_cookie("approval", cookie.value)
            barrier.wait(timeout=10)
            return http.post(path, data=body, headers={"Origin": ORIGIN}).status_code

        with ThreadPoolExecutor(2) as pool:
            statuses = list(pool.map(decide, ["/approve", "/deny"]))
        self.assertEqual(sorted(statuses), [200, 403])
        scope, _ = self.client.claim("worker", pending["request_id"], **OPTIONS)
        self.assertEqual(scope, SCOPE if statuses[0] == 200 else "denied")
