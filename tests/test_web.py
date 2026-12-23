import base64
import hashlib
import html
import json
import os
import re
import secrets
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from flask import Flask, request
from waitress import create_server

from approval_kit import Client, Trust, Unavailable
from approval_kit.proof import fetch
from kit import create_app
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

    def configure(self):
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
                   KIT_GOOGLE_CLIENT_SECRET=secrets.token_urlsafe(32), KIT_CONFIG=json.dumps(self.config))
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
        self.assertNotIn("<script>", code.text)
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
