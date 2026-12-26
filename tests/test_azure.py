import io
import json
import os
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from azure.core import MatchConditions
from azure.core.exceptions import ResourceExistsError, ResourceModifiedError, ResourceNotFoundError
from azure.functions import HttpRequest

from approval_kit import Unavailable
from kit import create_app
from kit.policy import Policy
from kit.store import BlobStore
from tests.fixtures import CLIENT, ORIGIN, Identity, registry

EXAMPLE = Path(__file__).resolve().parents[1] / "deploy" / "registry.example.json"


class Azure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(os.environ, {}, clear=True), patch("logging.error"):
            import function_app
        cls.functions = function_app

    def test_managed_identity_acl(self):
        policy = Policy(ORIGIN, json.loads(EXAMPLE.read_text("utf-8")), azure=True)
        acl = policy.apps["warehouse"]["entra"]
        tenant = acl["tenant_id"]
        identity = Identity()
        claims = dict(iss=f"https://login.microsoftonline.com/{tenant}/v2.0", tid=tenant, aud=acl["audience"],
                      ver="2.0", azp=acl["client_id"], oid=acl["object_id"], idtyp="app")
        token = identity.token("test", **claims)
        with patch("urllib.request.build_opener") as opener:
            jwks = opener.return_value.open
            jwks.side_effect = lambda *args, **kwargs: io.BytesIO(json.dumps(identity.keys).encode())
            for _ in range(12):
                self.assertEqual(policy.authenticate("Bearer " + token), "warehouse")
            for invalid in (dict(scp="read"), dict(ver="1.0"), dict(idtyp="user"), dict(aud="other"),
                            dict(iss="other"), dict(azp="other"), dict(oid="other"), dict(tid="other"),
                            dict(sub=""), dict(exp=int(time.time()) - 1), dict(aud=[acl["audience"]])):
                with self.assertRaises(Unavailable):
                    policy.authenticate("Bearer " + identity.token("test", **dict(claims, **invalid)))
            other = Identity()
            with self.assertRaises(Unavailable):
                policy.authenticate("Bearer " + other.token("test", **claims))
            jwks.assert_called_once()
            self.assertEqual(jwks.call_args.args[0].full_url,
                             f"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys")
            with patch("time.monotonic", return_value=time.monotonic() + 301):
                jwks.side_effect = TimeoutError("sensitive")
                with self.assertRaises(Unavailable):
                    policy.authenticate("Bearer " + token)
                jwks.side_effect = lambda *args, **kwargs: io.BytesIO(json.dumps(other.keys).encode())
                self.assertEqual(policy.authenticate("Bearer " + other.token("test", **claims)), "warehouse")
                with self.assertRaises(Unavailable):
                    policy.authenticate("Bearer " + token)
        with self.assertRaises(ValueError):
            Policy(ORIGIN, registry()[1], azure=True)

    def test_blob_conflicts_rerun_against_winning_write(self):
        store = BlobStore.__new__(BlobStore)
        store.container = Mock()
        blob = store.container.get_blob_client.return_value
        missing = ResourceNotFoundError()
        missing.error_code = "BlobNotFound"
        blob.download_blob.side_effect = [
            missing, SimpleNamespace(readall=lambda: b'{"n": 1}', properties=SimpleNamespace(etag="first")),
            SimpleNamespace(readall=lambda: b'{"n": 2}', properties=SimpleNamespace(etag="second"))]
        blob.upload_blob.side_effect = [ResourceExistsError(), ResourceModifiedError(), None]
        self.assertEqual(store.update("state", lambda data: dict(n=data["n"] + 1), {"n": 0}), {"n": 3})
        calls = blob.upload_blob.call_args_list
        self.assertEqual(calls[0].kwargs, {"overwrite": False})
        self.assertEqual(calls[-1].kwargs, {"overwrite": True, "etag": "second",
                                           "match_condition": MatchConditions.IfNotModified})
        self.assertEqual(json.loads(calls[-1].args[0]), {"n": 3})

    def test_function_bridge_preserves_errors_and_cookie(self):
        function_app = self.functions
        self.assertIsNone(function_app.site)
        with tempfile.TemporaryDirectory() as temp:
            env = dict(KIT_ORIGIN=ORIGIN, KIT_DB=str(Path(temp, "kit.db")), KIT_GOOGLE_CLIENT_ID=CLIENT,
                       KIT_GOOGLE_CLIENT_SECRET="test-only", KIT_CONFIG=json.dumps(registry()[1]))
            with patch.dict(os.environ, env, clear=True):
                app = create_app()

            def get(path):
                return function_app.bridge(app, HttpRequest("GET", ORIGIN + path, body=b""))

            response = get("/login")
            self.assertEqual(response.status_code, 303)
            self.assertIn("__Host-approval=", response.headers["Set-Cookie"])
            self.assertIn("Secure", response.headers["Set-Cookie"])
            self.assertEqual(get("/callback").status_code, 403)
            self.assertEqual(get("/access/v1/requests/unknown").status_code, 401)
            with patch.object(app.extensions["approval_state"], "run", side_effect=RuntimeError("sensitive detail")):
                with self.assertLogs(level="ERROR") as log:
                    result = get("/login")
                self.assertEqual(result.status_code, 503)
                self.assertIn("Unable to continue", result.get_body().decode())
                self.assertIn("frame-ancestors 'none'", result.headers["Content-Security-Policy"])
                self.assertNotIn("sensitive detail", result.get_body().decode() + str(log.output))

    def test_poll_function_uses_authenticated_blob_snapshot_only(self):
        function_app = self.functions
        config = json.loads(EXAMPLE.read_text("utf-8"))
        acl = config["apps"]["warehouse"]["entra"]
        identity = Identity()
        jwt = identity.token("test", iss=f"https://login.microsoftonline.com/{acl['tenant_id']}/v2.0",
                             tid=acl["tenant_id"], aud=acl["audience"], ver="2.0",
                             azp=acl["client_id"], oid=acl["object_id"], idtyp="app")
        env = dict(KIT_ORIGIN=ORIGIN, KIT_BLOB_URL="https://syntheticstore.blob.core.windows.net/approvals",
                   KIT_GOOGLE_CLIENT_ID=CLIENT, KIT_GOOGLE_CLIENT_SECRET="test-only", KIT_CONFIG=json.dumps(config))
        with patch.dict(os.environ, env, clear=True), patch("azure.storage.blob.ContainerClient.from_container_url") as container:
            app = create_app()
        blob = container.return_value.get_blob_client.return_value
        key = secrets.token_urlsafe(24)
        item = dict(id=key, status="pending", app="warehouse", expires=int(time.time()) + 120, code="ABCD2345")
        stream = blob.download_blob.return_value
        stream.readall.side_effect = lambda: json.dumps({"requests": {key: item}}).encode()
        handler = next(f.get_user_function() for f in function_app.app.get_functions()
                       if f.get_function_name() == "approval_http")

        def get(auth=jwt):
            return handler(HttpRequest("GET", ORIGIN + "/access/v1/requests/" + key,
                                       headers={"Authorization": "Bearer " + auth}, body=b""))

        with patch.object(function_app, "site", app), patch("urllib.request.build_opener") as opener, \
                self.assertLogs("approval", "WARNING") as logs:
            jwks = opener.return_value.open
            jwks.side_effect = TimeoutError("private-key-endpoint")
            self.assertEqual(get().status_code, 401)
            self.assertEqual(get("malformed").status_code, 401)
            blob.download_blob.assert_not_called()
            jwks.side_effect = lambda *args, **kwargs: io.BytesIO(json.dumps(identity.keys).encode())
            for _ in range(12):
                response = get()
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                self.assertEqual(json.loads(response.get_body())["task"]["status"], "pending")
            self.assertEqual(jwks.call_count, 2)
            self.assertEqual(blob.download_blob.call_count, 12)
            item.update(status="approved", approval="opaque")
            self.assertEqual(json.loads(get().get_body())["result"]["approval"]["id"], "opaque")
            item.update(app="other")
            self.assertEqual(get().status_code, 403)
            item.update(app="warehouse", expires=int(time.time()))
            self.assertEqual(get().status_code, 403)
            missing = ResourceNotFoundError()
            missing.error_code = "BlobNotFound"
            blob.download_blob.side_effect = missing
            self.assertEqual(get().status_code, 403)
            blob.download_blob.side_effect = TimeoutError("private-storage-error")
            with self.assertLogs(level="ERROR"):
                self.assertEqual(get().status_code, 503)
        blob.upload_blob.assert_not_called()
        events = [json.loads(record.getMessage()) for record in logs.records]
        for event in events:
            self.assertEqual(event.keys(), {"event", "component", "stage", "outcome", "http_status", "duration_ms"})
            self.assertEqual(event["event"], "approval.poll")
            self.assertGreaterEqual(event["duration_ms"], 0)
        self.assertTrue({("auth", "keys_unavailable"), ("read", "error"), ("total", "pending"),
                         ("total", "approved"), ("handler", "ok")}.issubset({(e["stage"], e["outcome"]) for e in events}))
        for marker in (key, jwt, "warehouse", "ABCD2345", "ABCD-2345", "private-", ORIGIN, acl["tenant_id"]):
            self.assertNotIn(marker, str(logs.output))
