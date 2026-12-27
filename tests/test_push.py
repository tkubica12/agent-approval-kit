import copy
import json
import secrets
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch

import http_ece
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from approval_kit import Client
from approval_kit.proof import decode, encode
from kit import api
from kit.push import Push
from tests import test_web
from tests.fixtures import EMAIL, Identity
from tests.test_sdk import OPTIONS, SCOPE
from tests.test_web import ORIGIN, hidden, options

PROVIDER = "https://fcm.googleapis.com"
SUBJECT = "mailto:security@example.org"


class PushFlow(unittest.TestCase):
    def setUp(self):
        self.web = test_web.Web()
        self.web.google = Identity()
        self.web.setUp()
        self.addCleanup(self.web.doCleanups)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.device = ec.generate_private_key(ec.SECP256R1())
        public = self.device.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        self.subscription = dict(endpoint=PROVIDER + "/fcm/send/" + secrets.token_urlsafe(32),
                                 keys=dict(p256dh=encode(public), auth=secrets.token_urlsafe(16)))
        self.settings = dict(KIT_VAPID_PRIVATE_KEY=encode(self.key.private_numbers().private_value.to_bytes(32, "big")),
                             KIT_VAPID_SUBJECT=SUBJECT, KIT_PUSH_ORIGINS=PROVIDER)
        self.outbound = self.enterContext(patch("kit.push.build_opener"))
        self.transport = self.outbound.return_value.open
        self.transport.return_value = nullcontext(SimpleNamespace(status=201))
        self.enterContext(patch("kit.oidc.build_opener", side_effect=AssertionError("no real provider calls")))

    def configure(self):
        self.web.configure(**self.settings)
        self.page = self.web.login()
        self.assertIn('id="subscribe"', self.page.text)
        self.assertEqual(self.web.http.post("/push/pair", base_url=ORIGIN, headers={"Origin": ORIGIN},
                                           data={"subscription": json.dumps(self.subscription)}).status_code, 403)

    def pair(self):
        page = self.web.post("/push/pair", self.page, subscription=json.dumps(self.subscription))
        self.assertEqual(page.status_code, 200)
        challenge = options(page)["challenge"]
        self.assertEqual(self.web.post("/push/confirm", page, credential=json.dumps(
            self.web.auth.credential(challenge, uv=False))).status_code, 403)
        self.assertEqual(self.web.post("/push/confirm", page, credential=json.dumps(
            self.web.auth.credential(challenge))).status_code, 303)
        self.page = self.web.http.get("/")
        self.assertIn("/push/revoke", self.page.text)
        self.transport.assert_not_called()

    def prepare(self):
        return self.web.client.prepare("worker", SCOPE, **OPTIONS)

    def open(self, link, browser=None):
        return (browser or self.web.http).post("/open", data=dict(link=link), headers={"Origin": ORIGIN})

    def test_signed_in_review_requires_code_match_and_uv(self):
        self.configure()
        self.pair()
        pending = self.prepare()
        link = self.payload()["link"]
        store = self.web.app.extensions["approval_state"].store
        with patch.object(store, "update", wraps=store.update) as writes:
            self.assertIn("/push/revoke", self.web.http.get("/").text)
            writes.assert_not_called()
            page = self.open(link)
            self.assertEqual(writes.call_count, 1)
        self.assertEqual(page.status_code, 200)
        self.assertIn(pending["user_code"], page.text)
        self.assertIn("BOX-42", page.text)
        self.assertNotIn(link, page.text)
        self.assertEqual(self.open(link).status_code, 403)
        challenge = options(page)["challenge"]
        fields = dict(challenge=challenge, credential=json.dumps(self.web.auth.credential(challenge)))
        self.assertEqual(self.web.post("/approve", page, **fields).status_code, 403)
        bad = dict(fields, match="yes", credential=json.dumps(self.web.auth.credential(challenge, uv=False)))
        self.assertEqual(self.web.post("/approve", page, **bad).status_code, 403)
        self.assertEqual(self.web.post("/approve", page, match="yes", **fields).status_code, 200)
        with patch.object(store, "update", side_effect=AssertionError):
            self.assertEqual(self.web.client.claim("worker", pending["request_id"], **OPTIONS)[0], SCOPE)
        self.transport.assert_called_once()
        self.assertEqual(self.web.client.claim("worker", pending["request_id"], **OPTIONS), ("consumed", None))

    def test_repeated_pending_during_notification_review_then_one_claim(self):
        self.configure()
        self.pair()
        request_id = self.prepare()["request_id"]
        link = self.payload()["link"]
        opened, release = threading.Event(), threading.Event()
        review = api.review

        def pause_before_commit(*args, **kwargs):
            result = review(*args, **kwargs)
            opened.set()
            self.assertTrue(release.wait(10))
            return result

        with patch("approval_kit.client.time") as clock, ThreadPoolExecutor(1) as pool:
            clock.time.return_value = int(time.time())

            def claim():
                clock.time.return_value += 6
                return self.web.client.claim("worker", request_id, **OPTIONS)

            self.assertEqual(claim(), ("pending", None))
            with patch("kit.api.review", side_effect=pause_before_commit):
                opening = pool.submit(self.open, link)
                try:
                    self.assertTrue(opened.wait(5))
                    for _ in range(11):
                        self.assertEqual(claim(), ("pending", None))
                finally:
                    release.set()
                page = opening.result()
            self.assertEqual(page.status_code, 200)
            self.assertEqual(claim(), ("pending", None))
            challenge = options(page)["challenge"]
            assertion = json.dumps(self.web.auth.credential(challenge))
            self.assertEqual(self.web.post("/approve", page, challenge=challenge, credential=assertion,
                                           match="yes").status_code, 200)
            self.assertEqual(claim()[0], SCOPE)
            self.assertEqual(claim(), ("consumed", None))

    def test_signed_out_link_survives_oidc_but_not_an_account_switch(self):
        self.configure()
        self.pair()
        pending = self.prepare()
        link = self.payload()["link"]
        self.web.post("/logout", self.page)
        start = self.open(link)
        self.assertNotIn(link, start.location)
        self.assertNotIn(pending["user_code"], start.location)
        self.web.identity.update(sub="wrong-account")
        self.web.callback(start, expected=403)
        self.web.identity.clear()
        page = self.web.callback(self.open(link))
        self.assertIn(pending["user_code"], page.text)
        self.assertEqual(self.web.post("/deny", page, challenge=options(page)["challenge"]).status_code, 200)
        self.assertEqual(self.web.client.claim("worker", pending["request_id"], **OPTIONS), ("denied", None))
        self.assertNotIn(pending["user_code"], self.web.http.get("/").text)

    def test_overlapping_tasks_are_not_interchangeable(self):
        resources = self.web.config["apps"]["warehouse"]["resources"]
        resources.append(dict(copy.deepcopy(resources[0]), id="west"))
        self.configure()
        self.pair()
        first = self.prepare()
        second = Client(self.web.trusts["warehouse", "owner"], token=self.web.token, resource_type="warehouse",
                        resource_id="west", base_url=self.web.base)
        other = second.prepare("worker", dict(SCOPE, sku="OTHER"), **OPTIONS)
        first_page = self.open(self.payload(0)["link"])
        self.assertIn(first["user_code"], first_page.text)
        self.assertNotIn("OTHER", first_page.text)
        second_page = self.open(self.payload(1)["link"])
        self.assertIn(other["user_code"], second_page.text)
        self.assertNotIn("BOX-42", second_page.text)
        challenge = options(first_page)["challenge"]
        self.assertEqual(self.web.post("/approve", first_page, challenge=challenge, match="yes",
                                       credential=json.dumps(self.web.auth.credential(challenge))).status_code, 403)
        self.assertEqual(self.web.post("/push/revoke", self.page, device=hidden(self.page, "device")).status_code, 303)
        current = options(second_page)["challenge"]
        self.assertEqual(self.web.post("/approve", second_page, challenge=current, match="yes",
                                       credential=json.dumps(self.web.auth.credential(current))).status_code, 403)
        self.assertEqual(self.web.post("/review", self.page, code=first["user_code"]).status_code, 200)

    def test_other_users_do_not_receive_or_open_alerts_and_links_expire(self):
        app = self.web.config["apps"]["warehouse"]
        app["resources"].append(dict(app["resources"][0], owner="other", id="west"))
        self.web.config["users"]["other"] = {"email": "other@example.org"}
        self.configure()
        self.pair()
        self.prepare()
        link = self.payload()["link"]
        second = Client(self.web.trusts["warehouse", "other"], token=self.web.token, resource_type="warehouse",
                        resource_id="west", base_url=self.web.base)
        second.prepare("another", SCOPE, **OPTIONS)
        self.assertEqual(self.transport.call_count, 1)
        self.web.identity.update(email="other@example.org", sub="other")
        self.web.login()
        self.assertEqual(self.open(link).status_code, 403)
        with patch("time.time", return_value=time.time() + 301):
            self.assertEqual(self.open(link, self.web.app.test_client()).status_code, 403)

    def payload(self, index=-1):
        call = self.transport.call_args_list[index].args[0]
        self.assertEqual(call.full_url, self.subscription["endpoint"])
        self.assertEqual(call.get_header("Content-encoding"), "aes128gcm")
        self.assertTrue(0 < int(call.get_header("Ttl")) <= 300)
        signature, public = call.get_header("Authorization").removeprefix("vapid t=").split(",k=")
        self.assertEqual(decode(public), self.key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
        claims = jwt.decode(signature, self.key.public_key(), algorithms=["ES256"], audience=PROVIDER)
        self.assertEqual(claims["sub"], SUBJECT)
        payload = json.loads(http_ece.decrypt(call.data, private_key=self.device,
                                              auth_secret=decode(self.subscription["keys"]["auth"])))
        self.assertEqual(payload.keys(), {"link", "lang", "expires"})
        self.assertRegex(payload["link"], "^[A-Za-z0-9_-]{32}$")
        return payload

    def test_only_one_encrypted_delivery_and_revocation(self):
        self.configure()
        self.pair()
        with ThreadPoolExecutor(4) as pool:
            requests = list(pool.map(lambda _: self.prepare(), range(4)))
        self.assertEqual(self.transport.call_count, 1)
        self.assertEqual(len({r["request_id"] for r in requests}), 1)
        payload = self.payload()
        for value in (EMAIL, "BOX-42", requests[0]["user_code"], requests[0]["request_id"]):
            self.assertNotIn(value, str(payload))
        self.assertEqual(self.web.post("/push/revoke", self.page, device=hidden(self.page, "device")).status_code, 303)
        self.assertIn('id="subscribe"', self.web.http.get("/").text)
        with patch("time.time", return_value=time.time() + 301):
            self.prepare()
        self.assertEqual(self.transport.call_count, 1)

    def test_no_unsafe_endpoint_or_delivery_on_policy_denial(self):
        self.configure()
        for host in ("http://fcm.googleapis.com", PROVIDER + ":444", PROVIDER + ".example.org",
                     "https://user@fcm.googleapis.com", "https://127.0.0.1"):
            bad = dict(self.subscription, endpoint=self.subscription["endpoint"].replace(PROVIDER, host))
            self.assertEqual(self.web.post("/push/pair", self.page, subscription=json.dumps(bad)).status_code, 403)
        self.pair()
        response = self.web.http.post("/access/v1/evaluation", json={"context": {}},
                                      headers={"Authorization": "Bearer " + self.web.token})
        self.assertFalse(response.json["decision"])
        self.transport.assert_not_called()

    def test_unavailable_delivery_falls_back_and_gone_removes_subscription(self):
        self.configure()
        self.pair()
        with patch.object(Push, "send", side_effect=TimeoutError(self.subscription["endpoint"])) as send, \
                self.assertLogs(level="WARNING") as logs:
            pending = self.prepare()
            self.assertEqual(pending, self.prepare())
            send.assert_called_once()
        self.assertNotIn(self.subscription["endpoint"], str(logs.output))
        self.assertEqual(self.web.post("/review", self.page, code=pending["user_code"]).status_code, 200)
        self.transport.return_value = nullcontext(SimpleNamespace(status=410))
        with patch("time.time", return_value=time.time() + 301):
            self.prepare()
        self.assertIn('id="subscribe"', self.web.http.get("/").text)

    def test_disabled_notifications_and_untrusted_endpoints_never_send(self):
        self.web.configure()
        code = self.web.login()
        self.assertNotIn('id="subscribe"', code.text)
        self.assertEqual(self.web.post("/push/pair", code, subscription=json.dumps(self.subscription)).status_code, 403)
        pending = self.prepare()
        self.assertEqual(self.web.post("/review", code, code=pending["user_code"]).status_code, 200)
        self.transport.assert_not_called()

    def test_push_limit_does_not_prevent_new_manual_codes(self):
        resources = self.web.config["apps"]["warehouse"]["resources"]
        for i in range(6):
            resources.append(dict(resources[0], id=f"warehouse-{i}"))
        self.configure()
        self.pair()
        for i in range(6):
            client = Client(self.web.trusts["warehouse", "owner"], token=self.web.token, resource_type="warehouse",
                            resource_id=f"warehouse-{i}", base_url=self.web.base)
            pending = client.prepare("worker", SCOPE, **OPTIONS)
        self.assertEqual(self.transport.call_count, 5)
        self.assertEqual(self.web.post("/review", self.page, code=pending["user_code"]).status_code, 200)
