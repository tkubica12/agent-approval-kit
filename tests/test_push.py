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
from tests.fixtures import EMAIL, Authenticator, Identity, registry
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

    def test_one_owner_pairing_covers_multiple_apps_and_opens_without_extra_logins(self):
        token_b, config_b = registry()
        token_c, config_c = registry()
        config_b["apps"]["warehouse"]["audience"] = "github"
        config_c["apps"]["warehouse"]["audience"] = "calendar"
        self.web.config["apps"]["github-guard"] = config_b["apps"]["warehouse"]
        self.web.config["apps"]["unregistered-app"] = config_c["apps"]["warehouse"]
        self.web.configure(**self.settings)

        auth_a = self.web.auth
        auth_b = Authenticator(ORIGIN)
        client_a = self.web.client
        client_b = Client(self.web.trusts["github-guard", "owner"], token=token_b, resource_type="warehouse",
                          resource_id="east", base_url=self.web.base)
        client_c = Client(self.web.trusts["unregistered-app", "owner"], token=token_c, resource_type="warehouse",
                          resource_id="east", base_url=self.web.base)

        page = self.web.enroll_app(self.web.callback(self.web.http.get("/login")), "warehouse", auth_a)
        page = self.web.enroll_app(page, "github-guard", auth_b)

        # Pair once using the second app's passkey; allowCredentials includes both registered passkeys.
        pair_page = self.web.post("/push/pair", page, subscription=json.dumps(self.subscription))
        self.assertEqual(pair_page.status_code, 200)
        pair_opts = options(pair_page)
        self.assertEqual(set(c["id"] for c in pair_opts["allowCredentials"]), {
            self.web.trusts["warehouse", "owner"].anchor()["credential_id"],
            self.web.trusts["github-guard", "owner"].anchor()["credential_id"],
        })
        self.assertEqual(self.web.post("/push/confirm", pair_page, credential=json.dumps(
            auth_b.credential(pair_opts["challenge"]))).status_code, 303)
        page = self.web.http.get("/")
        self.assertIn("/push/revoke", page.text)
        devices = self.web.app.extensions["approval_state"].store.read("installation")["devices"]
        self.assertEqual(list(devices.keys()), ["owner:owner"])

        # Unregistered app gets no push notification.
        client_c.prepare("worker", SCOPE, **OPTIONS)
        self.transport.assert_not_called()

        # Both registered apps deliver to the same paired browser endpoint.
        req_a = client_a.prepare("worker", SCOPE, **OPTIONS)
        req_b = client_b.prepare("worker", dict(SCOPE, sku="GH-1"), **OPTIONS)
        self.assertEqual(self.transport.call_count, 2)
        link_a = self.payload(0)["link"]
        link_b = self.payload(1)["link"]

        # Active owner session opens App A then App B directly with 0 Google logins and 0 oidc.sync calls.
        with patch("kit.oidc.sync", side_effect=AssertionError("unexpected sync")), \
                patch("kit.oidc.fetch", side_effect=AssertionError("unexpected google login")):
            rev_a = self.open(link_a)
            self.assertEqual(rev_a.status_code, 200)
            self.assertIn("<dd>warehouse</dd>", rev_a.text)
            self.assertIn(req_a["user_code"], rev_a.text)
            ch_a = options(rev_a)["challenge"]
            self.assertEqual(self.web.post("/approve", rev_a, challenge=ch_a, match="yes",
                                           credential=json.dumps(auth_b.credential(ch_a))).status_code, 403)
            self.assertEqual(self.web.post("/approve", rev_a, challenge=ch_a, match="yes",
                                           credential=json.dumps(auth_a.credential(ch_a))).status_code, 200)

            rev_b = self.open(link_b)
            self.assertEqual(rev_b.status_code, 200)
            self.assertIn("<dd>github-guard</dd>", rev_b.text)
            self.assertIn(req_b["user_code"], rev_b.text)
            ch_b = options(rev_b)["challenge"]
            self.assertEqual([c["id"] for c in options(rev_b)["allowCredentials"]],
                             [self.web.trusts["github-guard", "owner"].anchor()["credential_id"]])
            self.assertEqual(self.web.post("/approve", rev_b, challenge=ch_b, match="yes",
                                           credential=json.dumps(auth_a.credential(ch_b))).status_code, 403)
            self.assertEqual(self.web.post("/approve", rev_b, challenge=ch_b, match="yes",
                                           credential=json.dumps(auth_b.credential(ch_b))).status_code, 200)
        self.assertEqual(client_a.claim("worker", req_a["request_id"], **OPTIONS)[0], SCOPE)
        self.assertEqual(client_b.claim("worker", req_b["request_id"], **OPTIONS)[0], dict(SCOPE, sku="GH-1"))

        # Signed-out open of App B uses 1x Google login and 0 oidc.sync calls.
        self.assertEqual(self.web.post("/logout", page).status_code, 303)
        req_b2 = client_b.prepare("worker", dict(SCOPE, sku="GH-2"), **OPTIONS)
        link_b2 = self.payload(2)["link"]
        with patch("kit.oidc.sync", side_effect=AssertionError("unexpected sync")), \
                patch("kit.oidc.fetch", side_effect=self.web.exchange) as calls:
            rev_b2 = self.web.callback(self.open(link_b2))
        self.assertEqual(calls.call_count, 1)
        self.assertEqual(rev_b2.status_code, 200)
        self.assertIn("<dd>github-guard</dd>", rev_b2.text)
        self.assertIn(req_b2["user_code"], rev_b2.text)
        ch_b2 = options(rev_b2)["challenge"]
        self.assertEqual(self.web.post("/approve", rev_b2, challenge=ch_b2, match="yes",
                                       credential=json.dumps(auth_b.credential(ch_b2))).status_code, 200)
        self.assertEqual(client_b.claim("worker", req_b2["request_id"], **OPTIONS)[0], dict(SCOPE, sku="GH-2"))

    def test_endpoint_unique_across_owners_and_per_app_push_rate_limit(self):
        token_b, config_b = registry()
        self.web.config["apps"]["github-guard"] = config_b["apps"]["warehouse"]
        resources = self.web.config["apps"]["warehouse"]["resources"]
        for i in range(6):
            resources.append(dict(resources[0], id=f"warehouse-{i}"))
        self.web.config["users"]["second"] = {"email": "second@example.org"}
        resources.append(dict(resources[0], owner="second", id="west"))
        self.web.configure(**self.settings)

        auth_a = self.web.auth
        auth_b = Authenticator(ORIGIN)
        page = self.web.enroll_app(self.web.callback(self.web.http.get("/login")), "warehouse", auth_a)
        page = self.web.enroll_app(page, "github-guard", auth_b)
        self.page = page
        self.pair()

        # Exhaust warehouse's 5-per-5-minute push limit -> github-guard still gets notified.
        for i in range(6):
            client = Client(self.web.trusts["warehouse", "owner"], token=self.web.token, resource_type="warehouse",
                            resource_id=f"warehouse-{i}", base_url=self.web.base)
            client.prepare("worker", SCOPE, **OPTIONS)
        self.assertEqual(self.transport.call_count, 5)
        client_b = Client(self.web.trusts["github-guard", "owner"], token=token_b, resource_type="warehouse",
                          resource_id="east", base_url=self.web.base)
        client_b.prepare("worker", SCOPE, **OPTIONS)
        self.assertEqual(self.transport.call_count, 6)

        # A different owner cannot pair the same browser endpoint.
        self.web.identity.update(email="second@example.org", sub="second-user")
        self.web.auth = Authenticator(ORIGIN)
        second_page = self.web.login()
        pair_page = self.web.post("/push/pair", second_page, subscription=json.dumps(self.subscription))
        self.assertEqual(pair_page.status_code, 200)
        ch = options(pair_page)["challenge"]
        self.assertEqual(self.web.post("/push/confirm", pair_page, credential=json.dumps(
            self.web.auth.credential(ch))).status_code, 403)

    def test_invalid_device_records_are_ignored_and_cleaned_up(self):
        self.configure()
        state = self.web.app.extensions["approval_state"]

        def inject_invalid(data):
            data.setdefault("devices", {})["a" * 64] = dict(
                id="invalid-id", subscription=self.subscription, lang="en",
                binding="b" * 64, vapid="v", expires=int(time.time()) + 3600)
            return data

        state.store.update("installation", inject_invalid, state._empty())
        self.assertIn('id="subscribe"', self.web.http.get("/").text)
        self.prepare()
        self.transport.assert_not_called()
        state.cleanup()
        self.assertEqual(state.store.read("installation")["devices"], {})

    def test_device_invalidated_when_confirming_pin_removed(self):
        token_b, config_b = registry()
        self.web.config["apps"]["github-guard"] = config_b["apps"]["warehouse"]
        self.web.configure(**self.settings)
        auth_a = self.web.auth
        auth_b = Authenticator(ORIGIN)
        client_b = Client(self.web.trusts["github-guard", "owner"], token=token_b, resource_type="warehouse",
                          resource_id="east", base_url=self.web.base)
        page = self.web.enroll_app(self.web.callback(self.web.http.get("/login")), "warehouse", auth_a)
        page = self.web.enroll_app(page, "github-guard", auth_b)
        self.page = page
        self.pair()

        # Remove warehouse pin (which confirmed the pairing); notifications stop and owner can re-pair with github-guard.
        state = self.web.app.extensions["approval_state"]
        state.run(lambda data, now: data["pins"].pop(data["devices"]["owner:owner"]["pin"]))
        client_b.prepare("worker", SCOPE, **OPTIONS)
        self.transport.assert_not_called()
        refreshed = self.web.http.get("/")
        self.assertIn('id="subscribe"', refreshed.text)
        pair_page = self.web.post("/push/pair", refreshed, subscription=json.dumps(self.subscription))
        self.assertEqual(pair_page.status_code, 200)
        ch = options(pair_page)["challenge"]
        self.assertEqual(self.web.post("/push/confirm", pair_page, credential=json.dumps(
            auth_b.credential(ch))).status_code, 303)
        self.assertIn("/push/revoke", self.web.http.get("/").text)
