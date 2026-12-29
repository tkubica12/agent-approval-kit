"""Optional Azure Key Vault secret loading via Managed Identity."""

import os
import re
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from approval_kit.proof import Unavailable, _NoRedirect, loads

VAULT_URL_RE = re.compile(r"^https://[a-zA-Z0-9-]{3,24}\.vault\.azure\.net/?$")
SECRET_NAME_RE = re.compile(r"^[a-zA-Z0-9-]{1,127}$")
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
VAULT_SCOPE = "https://vault.azure.net/.default"
API_VERSION = "7.4"
MAX_RESPONSE_BYTES = 131072


def open_request(request: Request, timeout: int = 10):
    return build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=timeout)


def validate_vault_url(vault_url: str) -> str:
    if not isinstance(vault_url, str) or not VAULT_URL_RE.fullmatch(vault_url):
        raise ValueError("Invalid KIT_KEY_VAULT_URL")
    return vault_url.rstrip("/")


def validate_secret_name(secret_name: str) -> str:
    if not isinstance(secret_name, str) or not SECRET_NAME_RE.fullmatch(secret_name):
        raise ValueError("Invalid Key Vault secret name")
    return secret_name


def _managed_identity_client_id(client_id: str | None = None) -> str:
    raw = os.getenv("AZURE_CLIENT_ID", "") if client_id is None else client_id
    if not isinstance(raw, str):
        raise ValueError("Invalid AZURE_CLIENT_ID")
    effective = raw.strip().lower()
    if effective and not GUID_RE.fullmatch(effective):
        raise ValueError("Invalid AZURE_CLIENT_ID")
    return effective


def managed_identity_token(*, client_id: str | None = None, scope: str = VAULT_SCOPE) -> str:
    from azure.core.exceptions import AzureError
    from azure.identity import ManagedIdentityCredential

    effective_client_id = _managed_identity_client_id(client_id)
    try:
        credential = (
            ManagedIdentityCredential(client_id=effective_client_id)
            if effective_client_id
            else ManagedIdentityCredential()
        )
        with credential as identity:
            token = identity.get_token(scope).token
    except (AzureError, OSError, RuntimeError, TypeError, AttributeError):
        raise Unavailable("Managed identity token unavailable") from None
    if not isinstance(token, str) or not token.strip() or "\r" in token or "\n" in token:
        raise Unavailable("Malformed managed identity token")
    return token


def key_vault_secret(
    vault_url: str,
    secret_name: str,
    *,
    client_id: str | None = None,
    token_provider=None,
    opener=None,
    timeout: int = 10,
) -> str:
    base_url = validate_vault_url(vault_url)
    name = validate_secret_name(secret_name)
    get_token = token_provider or (lambda: managed_identity_token(client_id=client_id))
    token = get_token()
    if not isinstance(token, str) or not token.strip() or "\r" in token or "\n" in token:
        raise Unavailable("Malformed managed identity token")
    url = f"{base_url}/secrets/{name}?api-version={API_VERSION}"
    req = Request(url, headers={"Authorization": "Bearer " + token})
    do_open = opener or open_request
    try:
        with do_open(req, timeout=timeout) as response:
            if getattr(response, "status", None) != 200:
                raise Unavailable("Key Vault secret request failed")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as error:
        error.close()
        raise Unavailable("Key Vault secret request failed") from None
    except (OSError, HTTPException):
        raise Unavailable("Key Vault secret request failed") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise Unavailable("Key Vault secret response too large")
    payload = loads(raw)
    value = payload.get("value")
    if not isinstance(value, str) or not value.strip():
        raise Unavailable("Empty Key Vault secret value")
    return value.strip()


class KeyVault:
    def __init__(self, vault_url: str, *, client_id: str | None = None, opener=None, timeout: int = 10):
        self.vault_url = validate_vault_url(vault_url)
        self.client_id = _managed_identity_client_id(client_id)
        self._opener = opener
        self._timeout = timeout
        self._token: str | None = None

    @classmethod
    def from_env(cls, *, azure: bool):
        raw_url = os.getenv("KIT_KEY_VAULT_URL", "")
        if not raw_url:
            return None
        if not azure:
            raise ValueError("KIT_KEY_VAULT_URL requires Azure Blob storage")
        return cls(raw_url)

    def _get_token(self) -> str:
        if self._token is None:
            self._token = managed_identity_token(client_id=self.client_id)
        return self._token

    def secret(self, secret_name: str) -> str:
        validate_secret_name(secret_name)
        return key_vault_secret(
            self.vault_url,
            secret_name,
            token_provider=self._get_token,
            opener=self._opener,
            timeout=self._timeout,
        )
