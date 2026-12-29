import copy
import json
import secrets
import sqlite3
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from flask import Flask

from approval_kit import Busy, Client, SlowDown, Trust, Unavailable
from approval_kit.client import EVALUATE
from approval_kit.proof import (
    challenge_for, encode, enrollment_nonce, login_nonce, registered, verify_proof,
)
from kit.api import decide, review, routes
from kit.policy import Policy
from kit.store import SQLiteStore, State
from tests.fixtures import CLIENT, EMAIL, ORIGIN, Authenticator, Identity, registry

OPTIONS = dict(operation="reserve", purpose="stock")
SCOPE = dict(sku="BOX-42", count=3)


class Standalone(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.google = Identity()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.private = str(Path(temp.name, "consumer.db"))
        self.shared = str(Path(temp.name, "kit.db"))
        self.token, self.config = registry()
        self.auth = Authenticator()
        self.restart()
        self.enterContext(patch("approval_kit.proof.fetch", return_value=self.google.keys))
        self.enterContext(patch("approval_kit.client.fetch", side_effect=self.call))
        self.session = {"owner": "owner"}

    def restart(self):
        self.policy = Policy(ORIGIN, self.config, azure=False)
        self.state = State(SQLiteStore(self.shared))
        self.trust = Trust(SQLiteStore(self.private), origin=ORIGIN, audience="inventory", app_id="warehouse",
                           owner="owner", client_id=CLIENT, email=EMAIL)
        self.client = Client(self.trust, token=self.token, resource_type="warehouse", resource_id="east")
        self.app = Flask(__name__)
        self.app.register_blueprint(routes(self.policy, self.state))
        self.app.register_error_handler(Unavailable, lambda error: ({"error": "invalid"}, 403))

    def call(self, url, *, data, headers, status):
        response = self.app.test_client().open(url, method="GET" if data is None else "POST", data=data, headers=headers)
        self.assertEqual(response.status_code, status)
        return response.json

    def begin(self):
        challenge = secrets.token_urlsafe(32)
        return self.trust.sync(challenge, self.google.token(login_nonce(ORIGIN, challenge)))

    def enroll(self):
        pending = self.begin()
        challenge = pending["challenge"]
        registration = self.auth.credential(challenge, register=True)
        credential = registered(registration, challenge, ORIGIN)
        nonce = enrollment_nonce(self.trust.binding, pending["issuer"], credential, challenge)
        response = self.trust.sync(challenge, self.google.token(nonce), registration)
        self.assertEqual(response["credential_id"], credential["credential_id"])
        self.state.run(lambda data, now: data["pins"].update({
            self.policy.pin_key("warehouse", "owner"): {"email": EMAIL, "credential": credential}}))

    def prepare(self):
        return self.client.prepare("worker", SCOPE, **OPTIONS)

    def approve(self, request):
        _, _, challenge = self.state.run(lambda data, now: review(
            self.policy, data, now, self.session, "sid", request["user_code"]))
        assertion = self.auth.credential(challenge)
        self.state.run(lambda data, now: decide(self.policy, data, now, self.session, "sid", challenge, assertion, True))

    def claim(self, request):
        return self.client.claim("worker", request["request_id"], **OPTIONS)

    def test_prepare_waits_out_one_second_boundary_without_extending_expiry(self):
        server = Mock(wraps=time)
        server.time.return_value = 1900000000.25

        def advance(seconds):
            self.assertIsNone(self.state.store.read("installation"))
            server.time.return_value += seconds

        server.sleep.side_effect = advance
        with patch("kit.api.time", server), patch("kit.store.time", server), patch("approval_kit.client.time") as sdk:
            sdk.time.side_effect = lambda: server.time() + 1
            pending = self.prepare()
            self.assertEqual(self.prepare(), pending)
            server.sleep.assert_called_once_with(0.75)
            saved = self.trust.store.read(self.client.key)
            task = self.state.request(pending["request_id"])
            self.assertEqual(task["expires"], saved["expires"])
            self.assertEqual(task["expires"] - server.time(), 300)
            server.time.return_value = task["expires"]
            self.assertIsNone(self.state.request(pending["request_id"]))
            self.assertEqual(self.claim(pending), ("expired", None))

    def test_prepare_rejects_if_clock_stays_early_or_gap_is_larger(self):
        server = Mock(wraps=time)
        server.time.return_value = 1900000000
        server.sleep.return_value = None
        with patch("kit.api.time", server), patch("kit.store.time", server), patch("approval_kit.client.time") as sdk:
            sdk.time.return_value = server.time() + 1
            with self.assertRaises(Unavailable):
                self.prepare()
            server.sleep.assert_called_once_with(1)
            server.time.return_value -= 1
            with self.assertRaises(Unavailable):
                self.prepare()
            self.assertEqual(server.sleep.call_count, 1)
            self.assertIsNone(self.state.store.read("installation"))

    def test_restart_idempotence_and_racing_consumers(self):
        self.enroll()
        with ThreadPoolExecutor(4) as pool:
            requests = list(pool.map(lambda _: self.prepare(), range(4)))
        self.assertEqual(len({r["request_id"] for r in requests}), 1)
        self.assertEqual(len({r["user_code"] for r in requests}), 1)
        request = requests[0]
        with self.assertRaises(Busy):
            self.client.prepare("worker", dict(SCOPE, count=5), **OPTIONS)
        self.restart()
        self.approve(request)
        self.restart()

        def claim(_):
            try:
                return self.claim(request)[0]
            except (SlowDown, Unavailable):
                return None

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(list(pool.map(claim, range(8))).count(SCOPE), 1)
        self.restart()
        self.assertEqual(self.claim(request), ("consumed", None))
        self.assertNotIn("BOX-42", json.dumps(self.state.store.read("installation")))
        self.assertNotIn("BOX-42", json.dumps(self.trust.store.read(self.client.key)))

    def test_pending_snapshot_during_writer_then_approval_and_expiry(self):
        self.enroll()
        request = self.prepare()
        key = request["request_id"]
        store = self.state.store
        with closing(sqlite3.connect(self.shared)) as writer, patch.object(store, "update", wraps=store.update) as writes:
            writer.execute("BEGIN IMMEDIATE")
            writer.execute("UPDATE records SET value='{}' WHERE key='installation'")
            for _ in range(12):
                self.assertEqual(self._call_task(key)["task"]["status"], "pending")
            writes.assert_not_called()
            writer.rollback()
        self.approve(request)
        self.assertEqual(self._call_task(key)["task"]["status"], "approved")
        self.assertEqual(self.claim(request)[0], SCOPE)
        self.assertEqual(self.claim(request), ("consumed", None))
        with patch("time.time", return_value=time.time() + 301):
            response = self.app.test_client().get("/access/v1/requests/" + key,
                                                  headers={"Authorization": "Bearer " + self.token})
            self.assertEqual(response.status_code, 403)
            self.assertIn(key, store.read("installation")["requests"])
            self.state.cleanup()
            self.assertNotIn(key, store.read("installation")["requests"])

    def test_repeated_proof_during_writer_never_spends_the_consumer_record(self):
        self.enroll()
        request = self.prepare()
        self.approve(request)
        evaluation = self.trust.store.read(self.client.key)["evaluation"]
        evaluation["context"]["approval"] = self._call_task(request["request_id"])["result"]["approval"]
        store = self.state.store
        with closing(sqlite3.connect(self.shared)) as writer, patch.object(store, "update", side_effect=AssertionError):
            writer.execute("BEGIN IMMEDIATE")
            writer.execute("UPDATE records SET value='{}' WHERE key='installation'")
            with ThreadPoolExecutor(4) as pool:
                results = list(pool.map(lambda _: self.client._call(EVALUATE, evaluation), range(4)))
            self.assertTrue(results[0]["decision"])
            self.assertIn("proof", results[0]["context"])
            self.assertEqual(results, [results[0]] * 4)
            self.assertEqual(self.claim(request)[0], SCOPE)
            self.assertEqual(self.claim(request), ("consumed", None))
            writer.rollback()

    def test_proof_requires_fresh_policy_reference_key_and_deadline(self):
        self.enroll()
        request = self.prepare()
        self.approve(request)
        evaluation = self.trust.store.read(self.client.key)["evaluation"]
        ctx = evaluation["context"]
        ctx["approval"] = self._call_task(request["request_id"])["result"]["approval"]

        def rejected(proposal):
            result = self.client._call(EVALUATE, proposal)
            self.assertIs(result["decision"], False)
            self.assertNotIn("proof", result["context"])
            self.assertNotIn("access_request", result["context"])

        self.assertTrue(self.client._call(EVALUATE, evaluation)["decision"])
        for field, value in (("approval", None), ("approval", dict(ctx["approval"], id="other")),
                             ("owner", "other"), ("request_id", secrets.token_urlsafe(24))):
            rejected(dict(evaluation, context=dict(ctx, **{field: value})))
        altered = copy.deepcopy(evaluation)
        altered["context"]["authorization_details"][0]["parameters"]["count"] += 1
        rejected(altered)
        with patch.dict(self.policy.rules["warehouse", "warehouse", "east"]["operations"], {}, clear=True):
            rejected(evaluation)
        with patch("kit.api.time") as clock:
            clock.time.side_effect = [ctx["expires"] - 1, ctx["expires"]]
            rejected(evaluation)
        self.state.run(lambda data, now: data["pins"].clear())
        rejected(evaluation)

    def test_enrollment_rejects_substitution_and_identity_changes(self):
        pending = self.begin()
        challenge = pending["challenge"]
        registration = self.auth.credential(challenge, register=True)
        credential = registered(registration, challenge, ORIGIN)
        nonce = enrollment_nonce(self.trust.binding, pending["issuer"], credential, challenge)
        for override in ({"sub": "wrong"}, {"aud": "wrong"}, {"email_verified": False}, {"email": "other@example.org"},
                         {"iss": "https://other.example.org"}, {"iat": int(time.time()) - 400}):
            with self.assertRaises(Unavailable):
                self.trust.sync(challenge, self.google.token(nonce, **override), registration)
        with self.assertRaises(Unavailable):
            self.trust.sync(challenge, self.google.token(nonce), Authenticator().credential(challenge, register=True))
        self.assertIsNone(self.trust.anchor())
        self.trust.sync(challenge, self.google.token(nonce), registration)
        self.assertEqual(self.begin()["credential_id"], credential["credential_id"])
        other = Authenticator().credential(challenge, register=True)
        other_nonce = enrollment_nonce(self.trust.binding, pending["issuer"], registered(other, challenge, ORIGIN), challenge)
        with self.assertRaises(Unavailable):
            self.trust.sync(challenge, self.google.token(other_nonce), other)

    def test_forged_kit_and_scope_changes_do_not_grant(self):
        self.enroll()
        request = self.prepare()
        key = request["request_id"]
        evaluation = self.trust.store.read(self.client.key)["evaluation"]
        nonce = secrets.token_urlsafe(32)
        challenge = encode(challenge_for(ORIGIN, evaluation, nonce))
        proof = dict(nonce=nonce, assertion=self.auth.credential(challenge))
        anchor = self.trust.anchor()
        for field in ("owner", "purpose", "request_id", "app_id", "audience", "expires"):
            altered = copy.deepcopy(evaluation)
            altered["context"][field] = "other"
            with self.assertRaises(Unavailable):
                verify_proof(ORIGIN, altered, proof, anchor)
        altered = copy.deepcopy(evaluation)
        altered["context"]["authorization_details"][0]["parameters"]["count"] = 4
        with self.assertRaises(Unavailable):
            verify_proof(ORIGIN, altered, proof, anchor)
        with self.assertRaises(Unavailable):
            verify_proof(ORIGIN, evaluation, {}, anchor)
        for param in ({"uv": False}, {"origin": "https://other.example.org"}, {"rp": "example.org"}):
            with self.assertRaises(Unavailable):
                verify_proof(ORIGIN, evaluation, dict(proof, assertion=self.auth.credential(challenge, **param)), anchor)
        with self.assertRaises(Unavailable):
            self.client.claim("other", key, **OPTIONS)
        self.approve(request)
        fake = Authenticator()
        fake.id = self.auth.id
        forged = fake.credential(challenge)
        with patch.object(self.client, "_call", side_effect=[
            self._call_task(key), {"decision": True, "context": {"proof": dict(nonce=nonce, assertion=forged),
                                                                 "credential": fake.credential(challenge, register=True)}}
        ]), self.assertRaises(Unavailable):
            self.claim(request)

    def test_revoked_policy_and_pending_backoff(self):
        self.enroll()
        request = self.prepare()
        self.assertEqual(self.claim(request), ("pending", None))
        with self.assertRaises(SlowDown):
            self.claim(request)
        self.approve(request)
        self.config["apps"]["warehouse"]["resources"][0]["operations"].clear()
        self.restart()
        with patch("time.time", return_value=time.time() + 6), self.assertRaises(Unavailable):
            self.claim(request)
        self.assertNotIn("status", self.trust.store.read(self.client.key))

    def _call_task(self, key):
        return self.client._call("/access/v1/requests/" + key)

    def test_unrequestable_and_expired(self):
        with self.assertRaises(Unavailable):
            self.client.prepare("worker", dict(SCOPE, count=True), **OPTIONS)
        with patch("time.time", return_value=time.time() + 301):
            request = self.prepare()
        with patch("time.time", return_value=time.time() + 602):
            self.assertEqual(self.claim(request), ("expired", None))
            self.state.cleanup()
            self.assertFalse(self.state.store.read("installation")["requests"])

    def test_binding_and_cross_application(self):
        request = self.prepare()
        self.assertIsNone(self.state.run(lambda data, now: review(
            self.policy, data, now, self.session, "sid", request["user_code"])))
        self.enroll()
        key = request["request_id"]
        evaluation = self.trust.store.read(self.client.key)["evaluation"]
        hint = self.client._call("/access/v1/evaluation", evaluation)["context"]
        evaluation["denial"] = dict(evaluation_id=hint["evaluation_id"], reason=hint["reason"],
                                     expires_at=hint["access_request"]["expires_at"])
        evaluation["context"]["authorization_details"][0]["parameters"]["count"] = 4
        headers = {"Authorization": "Bearer " + self.token, "Idempotency-Key": key}
        http = self.app.test_client()
        self.assertEqual(http.post("/access/v1/requests", json=evaluation, headers=headers).status_code, 403)
        other, config = registry()
        self.config["apps"]["other"] = config["apps"]["warehouse"]
        self.restart()
        headers["Authorization"] = "Bearer " + other
        self.assertEqual(self.app.test_client().get("/access/v1/requests/" + key, headers=headers).status_code, 403)
        self.config["apps"]["warehouse"]["resources"][0]["operations"].clear()
        self.restart()
        with self.assertRaises(Unavailable):
            self.approve(request)

    def test_cross_app_review_enforces_target_app_passkey(self):
        other_token, config = registry()
        self.config["apps"]["other"] = config["apps"]["warehouse"]
        self.restart()
        self.enroll()
        other_auth = Authenticator()
        other_trust = Trust(SQLiteStore(self.private), origin=ORIGIN, audience="inventory", app_id="other",
                            owner="owner", client_id=CLIENT, email=EMAIL)
        other_client = Client(other_trust, token=other_token, resource_type="warehouse", resource_id="east")
        pending = other_trust.sync(c := secrets.token_urlsafe(32), self.google.token(login_nonce(ORIGIN, c)))
        reg = other_auth.credential(pending["challenge"], register=True)
        other_cred = registered(reg, pending["challenge"], ORIGIN)
        nonce = enrollment_nonce(other_trust.binding, pending["issuer"], other_cred, pending["challenge"])
        other_trust.sync(pending["challenge"], self.google.token(nonce), reg)
        self.state.run(lambda data, now: data["pins"].update({
            self.policy.pin_key("other", "owner"): {"email": EMAIL, "credential": other_cred}}))
        request = other_client.prepare("worker", SCOPE, **OPTIONS)
        evaluation, _, challenge = self.state.run(lambda data, now: review(
            self.policy, data, now, self.session, "sid", request["user_code"]))
        self.assertEqual(evaluation["context"]["app_id"], "other")
        with self.assertRaises(Unavailable):
            self.state.run(lambda data, now: decide(
                self.policy, data, now, self.session, "sid", challenge, self.auth.credential(challenge), True))
        spoofed = Authenticator()
        spoofed.id = other_auth.id
        with self.assertRaises(Unavailable):
            self.state.run(lambda data, now: decide(
                self.policy, data, now, self.session, "sid", challenge, spoofed.credential(challenge), True))
        self.state.run(lambda data, now: decide(
            self.policy, data, now, self.session, "sid", challenge, other_auth.credential(challenge), True))
        self.assertEqual(other_client.claim("worker", request["request_id"], **OPTIONS)[0], SCOPE)
