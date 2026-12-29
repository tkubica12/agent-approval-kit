"""Unit tests for optional Azure Key Vault secret loading via Managed Identity."""

import io
import json
import os
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request

from azure.core.exceptions import ClientAuthenticationError
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from approval_kit import Unavailable
from approval_kit.proof import _NoRedirect, encode
from kit import create_app, vault
from tests.fixtures import CLIENT, ORIGIN, registry

EXAMPLE = Path(__file__).resolve().parents[1] / "deploy" / "registry.example.json"
BLOB_URL = "https://syntheticstore.blob.core.windows.net/approvals"
VAULT_URL = "https://synthetic-kv01.vault.azure.net"
CLIENT_ID = "00000000-0000-0000-0000-000000000030"
PUSH_ORIGIN = "https://fcm.googleapis.com"
PUSH_SUBJECT = "mailto:security@example.org"


def _azure_env(**extra):
    env = {
        "KIT_ORIGIN": ORIGIN,
        "KIT_BLOB_URL": BLOB_URL,
        "KIT_CONFIG": EXAMPLE.read_text("utf-8"),
    }
    env.update(extra)
    return env


def _kv_response(body, status=200):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
    stream = io.BytesIO(raw)
    stream.status = status
    return stream


class VaultTests(unittest.TestCase):
    def _vapid_key(self):
        key = ec.generate_private_key(ec.SECP256R1())
        raw = key.private_numbers().private_value.to_bytes(32, "big")
        pub = encode(key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
        return encode(raw), pub

    def test_vault_url_validation(self):
        self.assertEqual(vault.validate_vault_url("https://abc.vault.azure.net"), "https://abc.vault.azure.net")
        self.assertEqual(vault.validate_vault_url("https://abc.vault.azure.net/"), "https://abc.vault.azure.net")
        max_name = "My-Vault-0123456789abcde"
        self.assertEqual(len(max_name), 24)
        self.assertEqual(
            vault.validate_vault_url(f"https://{max_name}.vault.azure.net/"),
            f"https://{max_name}.vault.azure.net",
        )

        invalid_urls = (
            "",
            "   ",
            "http://myvault.vault.azure.net",
            "https://ab.vault.azure.net",
            f"https://{'a' * 25}.vault.azure.net",
            "https://my_vault.vault.azure.net",
            "https://my.vault.vault.azure.net",
            "https://myvault.vault.azure.net//",
            "https://myvault.vault.azure.net/secrets/x",
            "https://myvault.vault.azure.net?api-version=7.4",
            "https://myvault.vault.azure.net#frag",
            "https://myvault.vault.azure.net:443",
            "https://user@myvault.vault.azure.net",
            "https://myvault.vault.azure.net.evil.example",
            "https://myvault.vault.azure.net\n",
            " https://myvault.vault.azure.net ",
            "https://myvault.vault.azure.cn",
            None,
        )
        for bad in invalid_urls:
            with self.subTest(url=bad), self.assertRaises(ValueError):
                vault.validate_vault_url(bad)

    def test_secret_name_validation(self):
        for good in ("a", "google-client-id", "VAPID-Key-123", "a" * 127):
            self.assertEqual(vault.validate_secret_name(good), good)

        invalid_names = (
            "",
            "   ",
            "a" * 128,
            "bad_name",
            "bad.name",
            "bad name",
            "../other",
            "a/b",
            "secret?api-version=7.4",
            "secret#frag",
            "secret%2fother",
            "secret\n",
            None,
        )
        for bad in invalid_names:
            with self.subTest(secret_name=bad), self.assertRaises(ValueError):
                vault.validate_secret_name(bad)

    def test_open_request_disables_ambient_proxy_and_redirects(self):
        req = Request(f"{VAULT_URL}/secrets/demo?api-version=7.4")
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9"}), \
                patch("kit.vault.build_opener") as build:
            vault.open_request(req, timeout=7)
        handlers = build.call_args.args
        self.assertEqual(len(handlers), 2)
        self.assertIsInstance(handlers[0], ProxyHandler)
        self.assertEqual(handlers[0].proxies, {})
        self.assertIsInstance(handlers[1], _NoRedirect)
        self.assertIsNone(handlers[1].redirect_request(req, None, 302, "Found", {}, "https://evil.example"))
        build.return_value.open.assert_called_once_with(req, timeout=7)

    def test_managed_identity_token_uses_azure_client_id_and_vault_scope(self):
        with patch.dict(os.environ, {"AZURE_CLIENT_ID": f" {CLIENT_ID.upper()} "}, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred:
            cred.return_value.__enter__.return_value.get_token.return_value = SimpleNamespace(token="mi-vault-token")
            self.assertEqual(vault.managed_identity_token(), "mi-vault-token")
            cred.assert_called_once_with(client_id=CLIENT_ID)
            cred.return_value.__enter__.return_value.get_token.assert_called_once_with(
                "https://vault.azure.net/.default"
            )

        for empty_env in ({}, {"AZURE_CLIENT_ID": "   "}):
            with patch.dict(os.environ, empty_env, clear=True), \
                    patch("azure.identity.ManagedIdentityCredential") as cred:
                cred.return_value.__enter__.return_value.get_token.return_value = SimpleNamespace(token="sys-token")
                self.assertEqual(vault.managed_identity_token(), "sys-token")
                cred.assert_called_once_with()

        with patch.dict(os.environ, {"AZURE_CLIENT_ID": "not-a-guid"}, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred:
            with self.assertRaises(ValueError):
                vault.managed_identity_token()
            cred.assert_not_called()

        with patch.dict(os.environ, {"AZURE_CLIENT_ID": CLIENT_ID}, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred:
            cred.return_value.__enter__.return_value.get_token.side_effect = ClientAuthenticationError("sensitive-err")
            with self.assertRaises(Unavailable) as ctx:
                vault.managed_identity_token()
            self.assertNotIn("sensitive-err", str(ctx.exception))

        for bad_token in ("", "   ", "bad\ntoken", "bad\rtoken", None, 123):
            with patch.dict(os.environ, {}, clear=True), \
                    patch("azure.identity.ManagedIdentityCredential") as cred:
                cred.return_value.__enter__.return_value.get_token.return_value = SimpleNamespace(token=bad_token)
                with self.assertRaises(Unavailable):
                    vault.managed_identity_token()

    def test_key_vault_secret_fetch_and_fail_closed_errors(self):
        seen = []

        def opener(req, timeout=10):
            seen.append((req, timeout))
            return _kv_response({"value": "secret-from-kv\n"})

        value = vault.key_vault_secret(
            VAULT_URL + "/",
            "google-client-secret",
            token_provider=lambda: "mi-token-123",
            opener=opener,
        )
        self.assertEqual(value, "secret-from-kv")
        self.assertEqual(len(seen), 1)
        req, timeout = seen[0]
        self.assertEqual(req.full_url, f"{VAULT_URL}/secrets/google-client-secret?api-version=7.4")
        self.assertEqual(req.get_method(), "GET")
        self.assertEqual(req.get_header("Authorization"), "Bearer mi-token-123")
        self.assertEqual(timeout, 10)

        # Redirect / HTTP error closes response and raises Unavailable without leaking details.
        err_fp = Mock()
        http_err = HTTPError(f"{VAULT_URL}/secrets/x", 302, "Found", {}, err_fp)
        with self.assertRaises(Unavailable) as ctx:
            vault.key_vault_secret(
                VAULT_URL, "google-client-secret", token_provider=lambda: "mi-token-123",
                opener=Mock(side_effect=http_err),
            )
        err_fp.close.assert_called_once()
        self.assertNotIn("mi-token-123", str(ctx.exception))
        self.assertNotIn(VAULT_URL, str(ctx.exception))

        # Network errors, non-200 status, oversized payload, bad JSON, empty/non-string value all fail closed.
        bad_openers = (
            Mock(side_effect=URLError("private-host-unreachable")),
            Mock(side_effect=TimeoutError("private-timeout")),
            lambda req, timeout=10: _kv_response({"value": "x"}, status=403),
            lambda req, timeout=10: _kv_response(b'{"value":"' + b"a" * 131073 + b'"}'),
            lambda req, timeout=10: _kv_response(b"not-json"),
            lambda req, timeout=10: _kv_response(b'["not-an-object"]'),
            lambda req, timeout=10: _kv_response(b'{"value":"a","value":"b"}'),
            lambda req, timeout=10: _kv_response({}),
            lambda req, timeout=10: _kv_response({"value": ""}),
            lambda req, timeout=10: _kv_response({"value": "   "}),
            lambda req, timeout=10: _kv_response({"value": 42}),
            lambda req, timeout=10: _kv_response({"value": None}),
        )
        for idx, bad_opener in enumerate(bad_openers):
            with self.subTest(case=idx), self.assertRaises(Unavailable) as ctx:
                vault.key_vault_secret(
                    VAULT_URL, "google-client-secret", token_provider=lambda: "mi-token-123", opener=bad_opener
                )
            self.assertNotIn("private-", str(ctx.exception))
            self.assertNotIn("mi-token-123", str(ctx.exception))

    def test_create_app_rejects_key_vault_in_local_sqlite_mode(self):
        with tempfile.TemporaryDirectory() as temp:
            base = {
                "KIT_ORIGIN": ORIGIN,
                "KIT_DB": str(Path(temp, "kit.db")),
                "KIT_CONFIG": json.dumps(registry()[1]),
            }
            cases = (
                dict(base, KIT_KEY_VAULT_URL=VAULT_URL, KIT_GOOGLE_CLIENT_ID=CLIENT,
                     KIT_GOOGLE_CLIENT_SECRET="direct-secret"),
                dict(base, KIT_KEY_VAULT_URL=VAULT_URL, KIT_GOOGLE_CLIENT_ID_SECRET_NAME="g-id",
                     KIT_GOOGLE_CLIENT_SECRET_NAME="g-sec"),
                dict(base, KIT_KEY_VAULT_URL="   ", KIT_GOOGLE_CLIENT_ID=CLIENT,
                     KIT_GOOGLE_CLIENT_SECRET="direct-secret"),
            )
            for idx, env in enumerate(cases):
                with self.subTest(case=idx), \
                        patch.dict(os.environ, env, clear=True), \
                        patch("azure.identity.ManagedIdentityCredential") as cred, \
                        patch("kit.vault.open_request") as opener:
                    with self.assertRaises(ValueError):
                        create_app()
                    cred.assert_not_called()
                    opener.assert_not_called()

    def test_create_app_loads_google_and_vapid_secrets_from_key_vault(self):
        vapid_priv, vapid_pub = self._vapid_key()
        secrets_map = {
            f"{VAULT_URL}/secrets/google-client-id?api-version=7.4": "kv-client.apps.example.org",
            f"{VAULT_URL}/secrets/google-client-secret?api-version=7.4": "kv-google-secret",
            f"{VAULT_URL}/secrets/vapid-private-key?api-version=7.4": vapid_priv,
        }
        requested = []

        def fake_open(req, timeout=10):
            requested.append((req.full_url, req.get_header("Authorization")))
            return _kv_response({"value": secrets_map[req.full_url]})

        env = _azure_env(
            AZURE_CLIENT_ID=CLIENT_ID,
            KIT_KEY_VAULT_URL=VAULT_URL + "/",
            KIT_GOOGLE_CLIENT_ID_SECRET_NAME="google-client-id",
            KIT_GOOGLE_CLIENT_SECRET_NAME="google-client-secret",
            KIT_VAPID_PRIVATE_KEY_SECRET_NAME="vapid-private-key",
            KIT_VAPID_SUBJECT=PUSH_SUBJECT,
            KIT_PUSH_ORIGINS=PUSH_ORIGIN,
        )
        with patch.dict(os.environ, env, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred, \
                patch("azure.storage.blob.ContainerClient.from_container_url"), \
                patch("kit.vault.open_request", side_effect=fake_open), \
                patch("kit.configured", wraps=__import__("kit.push", fromlist=["configured"]).configured) as cfg:
            cred.return_value.__enter__.return_value.get_token.return_value = SimpleNamespace(token="kv-mi-token")
            app = create_app()
            # Direct env vars remain unpopulated (secrets are never written back to os.environ).
            self.assertNotIn("KIT_GOOGLE_CLIENT_ID", os.environ)
            self.assertNotIn("KIT_GOOGLE_CLIENT_SECRET", os.environ)
            self.assertNotIn("KIT_VAPID_PRIVATE_KEY", os.environ)

        # ManagedIdentityCredential was called for BlobStore and once for KeyVault (token reused across 3 secrets).
        self.assertEqual(cred.call_count, 2)
        for call in cred.call_args_list:
            self.assertEqual(call.kwargs, {"client_id": CLIENT_ID})
        cred.return_value.__enter__.return_value.get_token.assert_called_once_with("https://vault.azure.net/.default")
        self.assertEqual(
            requested,
            [
                (f"{VAULT_URL}/secrets/google-client-id?api-version=7.4", "Bearer kv-mi-token"),
                (f"{VAULT_URL}/secrets/google-client-secret?api-version=7.4", "Bearer kv-mi-token"),
                (f"{VAULT_URL}/secrets/vapid-private-key?api-version=7.4", "Bearer kv-mi-token"),
            ],
        )
        cfg.assert_called_once_with(vapid_priv)
        self.assertEqual(app.test_client().get("/healthz").status_code, 200)

        # Verify resolved Google client ID is actually used in the OAuth redirect and VAPID key works.
        with patch.object(app.extensions["approval_state"], "run", side_effect=lambda op: op(
            {"sessions": {}, "flows": {}, "requests": {}, "rates": {}, "pins": {}, "devices": {}}, 1000
        )):
            login = app.test_client().get("/login")
        self.assertEqual(login.status_code, 303)
        self.assertIn("client_id=kv-client.apps.example.org", login.headers["Location"])

        # Verify Push instance derived the expected VAPID public key.
        from kit.push import Push
        self.assertEqual(Push(vapid_priv, PUSH_SUBJECT, {PUSH_ORIGIN}).public_key, vapid_pub)

        # System-assigned MI (without AZURE_CLIENT_ID) also works with Key Vault in Azure/Blob mode.
        sys_env = _azure_env(
            KIT_KEY_VAULT_URL=VAULT_URL,
            KIT_GOOGLE_CLIENT_ID_SECRET_NAME="google-client-id",
            KIT_GOOGLE_CLIENT_SECRET_NAME="google-client-secret",
        )
        with patch.dict(os.environ, sys_env, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as sys_cred, \
                patch("azure.storage.blob.ContainerClient.from_container_url"), \
                patch("kit.vault.open_request", side_effect=fake_open):
            sys_cred.return_value.__enter__.return_value.get_token.return_value = SimpleNamespace(token="sys-mi-token")
            create_app()
        self.assertEqual(sys_cred.call_count, 2)
        for call in sys_cred.call_args_list:
            self.assertEqual(call.args, ())
            self.assertEqual(call.kwargs, {})

        # Invalid VAPID key value fetched from Key Vault disables push without breaking startup.
        bad_vapid_map = dict(secrets_map)
        bad_vapid_map[f"{VAULT_URL}/secrets/vapid-private-key?api-version=7.4"] = "not-a-32-byte-vapid-key"
        with patch.dict(os.environ, env, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as bad_cred, \
                patch("azure.storage.blob.ContainerClient.from_container_url"), \
                patch("kit.vault.open_request", side_effect=lambda req, timeout=10: _kv_response({"value": bad_vapid_map[req.full_url]})), \
                self.assertLogs(level="ERROR") as logs:
            bad_cred.return_value.__enter__.return_value.get_token.return_value = SimpleNamespace(token="kv-mi-token")
            fallback_app = create_app()
        self.assertEqual(fallback_app.test_client().get("/healthz").status_code, 200)
        self.assertIn("Invalid notification configuration", "\n".join(logs.output))

    def test_create_app_skips_vapid_secret_when_push_settings_incomplete(self):
        secrets_map = {
            f"{VAULT_URL}/secrets/google-client-id?api-version=7.4": CLIENT,
            f"{VAULT_URL}/secrets/google-client-secret?api-version=7.4": "kv-secret",
        }
        cases = (
            {},
            {"KIT_VAPID_SUBJECT": PUSH_SUBJECT},
            {"KIT_PUSH_ORIGINS": PUSH_ORIGIN},
            {"KIT_VAPID_SUBJECT": "   ", "KIT_PUSH_ORIGINS": PUSH_ORIGIN},
        )
        for idx, push_env in enumerate(cases):
            requested = []

            def fake_open(req, timeout=10):
                requested.append(req.full_url)
                return _kv_response({"value": secrets_map[req.full_url]})

            env = _azure_env(
                KIT_KEY_VAULT_URL=VAULT_URL,
                KIT_GOOGLE_CLIENT_ID_SECRET_NAME="google-client-id",
                KIT_GOOGLE_CLIENT_SECRET_NAME="google-client-secret",
                KIT_VAPID_PRIVATE_KEY_SECRET_NAME="vapid-private-key",
                **push_env,
            )
            with self.subTest(case=idx), \
                    patch.dict(os.environ, env, clear=True), \
                    patch("azure.identity.ManagedIdentityCredential") as cred, \
                    patch("azure.storage.blob.ContainerClient.from_container_url"), \
                    patch("kit.vault.open_request", side_effect=fake_open), \
                    patch("logging.error"):
                cred.return_value.__enter__.return_value.get_token.return_value = SimpleNamespace(token="kv-token")
                create_app()
            self.assertEqual(
                requested,
                [
                    f"{VAULT_URL}/secrets/google-client-id?api-version=7.4",
                    f"{VAULT_URL}/secrets/google-client-secret?api-version=7.4",
                ],
            )

    def test_direct_env_vars_preserved_and_take_precedence(self):
        vapid_priv, _ = self._vapid_key()

        # 1. Local SQLite mode with direct env vars continues working unchanged.
        with tempfile.TemporaryDirectory() as temp:
            local_env = {
                "KIT_ORIGIN": ORIGIN,
                "KIT_DB": str(Path(temp, "kit.db")),
                "KIT_GOOGLE_CLIENT_ID": CLIENT,
                "KIT_GOOGLE_CLIENT_SECRET": "local-secret",
                "KIT_VAPID_PRIVATE_KEY": vapid_priv,
                "KIT_VAPID_SUBJECT": PUSH_SUBJECT,
                "KIT_PUSH_ORIGINS": PUSH_ORIGIN,
                "KIT_CONFIG": json.dumps(registry()[1]),
            }
            with patch.dict(os.environ, local_env, clear=True), \
                    patch("kit.vault.open_request") as opener:
                app = create_app()
                self.assertEqual(app.test_client().get("/healthz").status_code, 200)
                opener.assert_not_called()

        # 2. Azure/Blob mode without KIT_KEY_VAULT_URL with direct env vars continues working unchanged.
        azure_direct = _azure_env(
            KIT_GOOGLE_CLIENT_ID=CLIENT,
            KIT_GOOGLE_CLIENT_SECRET="direct-secret",
            KIT_VAPID_PRIVATE_KEY=vapid_priv,
            KIT_VAPID_SUBJECT=PUSH_SUBJECT,
            KIT_PUSH_ORIGINS=PUSH_ORIGIN,
        )
        with patch.dict(os.environ, azure_direct, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred, \
                patch("azure.storage.blob.ContainerClient.from_container_url"), \
                patch("kit.vault.open_request") as opener:
            app = create_app()
            self.assertEqual(app.test_client().get("/healthz").status_code, 200)
            # Only BlobStore created a credential; Key Vault was never queried.
            cred.assert_called_once_with()
            opener.assert_not_called()

        # 3. Azure/Blob mode with KIT_KEY_VAULT_URL + direct env vars: direct env takes precedence (0 KV calls).
        azure_precedence = _azure_env(
            KIT_KEY_VAULT_URL=VAULT_URL,
            KIT_GOOGLE_CLIENT_ID=CLIENT,
            KIT_GOOGLE_CLIENT_ID_SECRET_NAME="unused-client-id",
            KIT_GOOGLE_CLIENT_SECRET="direct-secret",
            KIT_GOOGLE_CLIENT_SECRET_NAME="unused-client-secret",
            KIT_VAPID_PRIVATE_KEY=vapid_priv,
            KIT_VAPID_PRIVATE_KEY_SECRET_NAME="unused-vapid-key",
            KIT_VAPID_SUBJECT=PUSH_SUBJECT,
            KIT_PUSH_ORIGINS=PUSH_ORIGIN,
        )
        with patch.dict(os.environ, azure_precedence, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred, \
                patch("azure.storage.blob.ContainerClient.from_container_url"), \
                patch("kit.vault.open_request") as opener:
            app = create_app()
            self.assertEqual(app.test_client().get("/healthz").status_code, 200)
            cred.assert_called_once_with()
            opener.assert_not_called()

        # 4. Mixed mode: direct KIT_GOOGLE_CLIENT_ID + Key Vault KIT_GOOGLE_CLIENT_SECRET_NAME.
        requested = []

        def fake_open(req, timeout=10):
            requested.append(req.full_url)
            return _kv_response({"value": "mixed-kv-secret"})

        azure_mixed = _azure_env(
            AZURE_CLIENT_ID=CLIENT_ID,
            KIT_KEY_VAULT_URL=VAULT_URL,
            KIT_GOOGLE_CLIENT_ID=CLIENT,
            KIT_GOOGLE_CLIENT_SECRET_NAME="google-client-secret",
        )
        with patch.dict(os.environ, azure_mixed, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred, \
                patch("azure.storage.blob.ContainerClient.from_container_url"), \
                patch("kit.vault.open_request", side_effect=fake_open):
            cred.return_value.__enter__.return_value.get_token.return_value = SimpleNamespace(token="kv-token")
            create_app()
        self.assertEqual(requested, [f"{VAULT_URL}/secrets/google-client-secret?api-version=7.4"])

    def test_create_app_fails_closed_on_invalid_or_unavailable_kv_config(self):
        # Invalid KIT_KEY_VAULT_URL fails even when direct env vars are also present.
        invalid_url_env = _azure_env(
            KIT_KEY_VAULT_URL="https://evil.example.org",
            KIT_GOOGLE_CLIENT_ID=CLIENT,
            KIT_GOOGLE_CLIENT_SECRET="direct-secret",
        )
        with patch.dict(os.environ, invalid_url_env, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred, \
                patch("azure.storage.blob.ContainerClient.from_container_url"):
            with self.assertRaises(ValueError):
                create_app()
            cred.assert_not_called()

        # Missing secret name when direct env var is absent fails closed.
        missing_secret_name = _azure_env(
            KIT_KEY_VAULT_URL=VAULT_URL,
            KIT_GOOGLE_CLIENT_ID=CLIENT,
        )
        with patch.dict(os.environ, missing_secret_name, clear=True), \
                patch("azure.storage.blob.ContainerClient.from_container_url"):
            with self.assertRaises(KeyError):
                create_app()

        # Secret name without KIT_KEY_VAULT_URL does not read from Key Vault.
        no_vault_url = _azure_env(
            KIT_GOOGLE_CLIENT_ID=CLIENT,
            KIT_GOOGLE_CLIENT_SECRET_NAME="google-client-secret",
        )
        with patch.dict(os.environ, no_vault_url, clear=True), \
                patch("azure.storage.blob.ContainerClient.from_container_url"), \
                patch("kit.vault.open_request") as opener:
            with self.assertRaises(KeyError):
                create_app()
            opener.assert_not_called()

        # Invalid secret name fails before acquiring a token or calling Key Vault.
        bad_secret_name = _azure_env(
            KIT_KEY_VAULT_URL=VAULT_URL,
            KIT_GOOGLE_CLIENT_ID=CLIENT,
            KIT_GOOGLE_CLIENT_SECRET_NAME="../other",
        )
        with patch.dict(os.environ, bad_secret_name, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred, \
                patch("azure.storage.blob.ContainerClient.from_container_url"), \
                patch("kit.vault.open_request") as opener:
            with self.assertRaises(ValueError):
                create_app()
            cred.assert_not_called()
            opener.assert_not_called()

        # Invalid VAPID secret name fails closed when push is configured.
        bad_vapid_secret = _azure_env(
            KIT_KEY_VAULT_URL=VAULT_URL,
            KIT_GOOGLE_CLIENT_ID=CLIENT,
            KIT_GOOGLE_CLIENT_SECRET="direct-secret",
            KIT_VAPID_PRIVATE_KEY_SECRET_NAME="bad_secret_name",
            KIT_VAPID_SUBJECT=PUSH_SUBJECT,
            KIT_PUSH_ORIGINS=PUSH_ORIGIN,
        )
        with patch.dict(os.environ, bad_vapid_secret, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred, \
                patch("azure.storage.blob.ContainerClient.from_container_url"), \
                patch("kit.vault.open_request") as opener:
            with self.assertRaises(ValueError):
                create_app()
            opener.assert_not_called()

        # Key Vault HTTP failure raises Unavailable (which function_app.py catches cleanly).
        kv_failure = _azure_env(
            KIT_KEY_VAULT_URL=VAULT_URL,
            KIT_GOOGLE_CLIENT_ID=CLIENT,
            KIT_GOOGLE_CLIENT_SECRET_NAME="google-client-secret",
        )
        with patch.dict(os.environ, kv_failure, clear=True), \
                patch("azure.identity.ManagedIdentityCredential") as cred, \
                patch("azure.storage.blob.ContainerClient.from_container_url"), \
                patch("kit.vault.open_request", return_value=nullcontext(_kv_response({"error": "denied"}, status=403))):
            cred.return_value.__enter__.return_value.get_token.return_value = SimpleNamespace(token="kv-token")
            with self.assertRaises(Unavailable):
                create_app()


if __name__ == "__main__":
    unittest.main()
