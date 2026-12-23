import json
import os
import tempfile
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
    def test_managed_identity_acl(self):
        policy = Policy(ORIGIN, json.loads(EXAMPLE.read_text("utf-8")), azure=True)
        acl = policy.apps["warehouse"]["entra"]
        tenant = acl["tenant_id"]
        identity = Identity()
        claims = dict(iss=f"https://login.microsoftonline.com/{tenant}/v2.0", tid=tenant, aud=acl["audience"],
                      ver="2.0", azp=acl["client_id"], oid=acl["object_id"], idtyp="app")
        with patch("approval_kit.proof.fetch", return_value=identity.keys) as jwks:
            self.assertEqual(policy.authenticate("Bearer " + identity.token("test", **claims)), "warehouse")
            for invalid in (dict(scp="read"), dict(ver="1.0"), dict(idtyp="user"), dict(aud="other"),
                            dict(iss="other"), dict(azp="other"), dict(oid="other"), dict(tid="other")):
                with self.assertRaises(Unavailable):
                    policy.authenticate("Bearer " + identity.token("test", **dict(claims, **invalid)))
            self.assertEqual({call.args[0] for call in jwks.call_args_list},
                             {f"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys"})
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
        with patch.dict(os.environ, {}, clear=True), self.assertLogs(level="ERROR"):
            import function_app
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
