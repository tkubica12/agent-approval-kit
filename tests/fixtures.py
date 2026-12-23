"""In-process test identities and a software authenticator. No external accounts."""

import hashlib
import json
import secrets
import time
from urllib.parse import urlsplit

import cbor2
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from approval_kit.proof import GOOGLE, encode

ORIGIN = "https://reviews.example.org"
CLIENT = "test.apps.example.org"
EMAIL = "owner@example.org"


def registry():
    token = secrets.token_urlsafe(32)
    app = dict(audience="inventory", token_sha256=hashlib.sha256(token.encode()).hexdigest(),
               enrollment_url="http://consumer:8080/enroll", enrollment_token=secrets.token_urlsafe(32),
               resources=[dict(type="warehouse", id="east", owner="owner", operations={
                   "reserve": dict(purpose="stock", title={"en": "Reserve stock", "cs": "Rezervace zásob"},
                                   fields={"sku": "str", "count": "int"})})])
    return token, {"users": {"owner": {"email": EMAIL}}, "apps": {"warehouse": app}}


class Identity:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        self.keys = {"keys": [dict(jwk, kid="test", alg="RS256")]}

    def token(self, nonce, **kwargs):
        now = int(time.time())
        claims = dict(iss=GOOGLE, aud=CLIENT, sub="synthetic", iat=now, exp=now + 300, email=EMAIL,
                      email_verified=True, nonce=nonce)
        claims.update(kwargs)
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "test"})


class Authenticator:
    def __init__(self, origin=ORIGIN):
        self.origin = origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id = secrets.token_bytes(32)

    def credential(self, challenge, *, register=False, uv=True, rp=None, origin=None):
        client = json.dumps({"type": "webauthn.create" if register else "webauthn.get",
                             "challenge": challenge, "origin": origin or self.origin}).encode()
        auth = hashlib.sha256((rp or urlsplit(self.origin).hostname).encode()).digest()
        auth += bytes([1 | (4 if uv else 0) | (64 if register else 0)]) + bytes(4)
        response = {"clientDataJSON": encode(client)}
        if register:
            point = self.key.public_key().public_numbers()
            cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: point.x.to_bytes(32), -3: point.y.to_bytes(32)})
            auth += bytes(16) + len(self.id).to_bytes(2) + self.id + cose
            response["attestationObject"] = encode(cbor2.dumps({"fmt": "none", "authData": auth, "attStmt": {}}))
        else:
            message = auth + hashlib.sha256(client).digest()
            response.update(authenticatorData=encode(auth), signature=encode(self.key.sign(message, ec.ECDSA(hashes.SHA256()))))
        return dict(id=encode(self.id), rawId=encode(self.id), type="public-key", response=response)
