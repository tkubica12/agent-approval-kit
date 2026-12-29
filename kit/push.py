"""Optional Web Push transport and one user-verified device per owner."""

import json
import logging
import os
import re
import secrets
import time
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import Request, build_opener

import http_ece
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from py_vapid import Vapid, VapidException

from approval_kit.proof import (
    Unavailable, _NoRedirect, challenge_for, decode, digest, encode, require, verify_proof,
)
from .store import charge

PROVIDERS = {
    "https://fcm.googleapis.com": r"/(?:fcm/send|wp)/[A-Za-z0-9_:-]{20,2048}",
    "https://updates.push.services.mozilla.com": r"/wpush/v[12]/[A-Za-z0-9_-]{20,2048}",
    "https://web.push.apple.com": r"/[A-Za-z0-9_-]{20,2048}",
}


def configured(key=None):
    key = os.getenv("KIT_VAPID_PRIVATE_KEY", "") if key is None else key
    subject, origins = (os.getenv(k, "") for k in ("KIT_VAPID_SUBJECT", "KIT_PUSH_ORIGINS"))
    if not any((key, subject, origins)):
        return None
    try:
        return Push(key, subject, set(origins.split(",")))
    except (Unavailable, ValueError, VapidException):
        logging.error("Invalid notification configuration; using manual codes")
        return None


def device_key(owner):
    return "owner:" + owner


def owner_pins(policy, data, owner, *, identity=None):
    pins = []
    for name in policy.apps_for(owner):
        pin = policy.pin_for(data, name, owner, identity=identity)
        if pin:
            pins.append((policy.pin_key(name, owner), pin))
    return pins


def device_for(policy, data, owner):
    if owner not in policy.users:
        return None
    device = data["devices"].get(device_key(owner))
    if not isinstance(device, dict):
        return None
    pin_key = device.get("pin")
    if not isinstance(pin_key, str):
        return None
    for name in policy.apps_for(owner):
        if policy.pin_key(name, owner) == pin_key:
            pin = policy.pin_for(data, name, owner)
            if pin and device.get("binding") == digest(pin):
                return device
            return None
    return None


class Push:
    def __init__(self, key, subject, origins):
        require(origins and origins <= PROVIDERS.keys())
        require(re.fullmatch(r"mailto:[^@\s]+@[\w.-]+\.[a-zA-Z]+|https://[\w-]+\.[\w.-]+", subject))
        raw = decode(key)
        require(len(raw) == 32)
        self.vapid = Vapid(ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1()))
        self.public_key = encode(self.vapid.public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
        self.subject, self.origins = subject, origins

    def validate(self, subscription):
        endpoint, keys = subscription.get("endpoint"), subscription.get("keys")
        require(isinstance(endpoint, str) and isinstance(keys, dict))
        require(any(re.fullmatch(re.escape(origin) + PROVIDERS[origin], endpoint) for origin in self.origins))
        point = decode(keys.get("p256dh"))
        require(len(point) == 65 and point[0] == 4 and len(decode(keys.get("auth"))) == 16)
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        except ValueError:
            raise Unavailable() from None
        return dict(endpoint=endpoint, keys=dict(p256dh=keys["p256dh"], auth=keys["auth"]))

    def pair(self, policy, data, now, session, subscription, lang):
        owner = session["owner"]
        key = device_key(owner)
        charge(data, "pair:" + key, now, 5)
        require(not device_for(policy, data, owner))
        pins = owner_pins(policy, data, owner, identity=session.get("identity"))
        require(pins)
        clean = self.validate(subscription)
        nonce = secrets.token_urlsafe(32)
        digests = {pin_key: digest(pin) for pin_key, pin in pins}
        binding = ["approval-kit/pair/v2", owner, digests, digest(clean), self.public_key, now + 120]
        session["pair"] = dict(subscription=clean, nonce=nonce, binding=binding, pins=digests, lang=lang, expires=now + 120)
        return encode(challenge_for(policy.origin, binding, nonce)), [pin["credential"] for _, pin in pins]

    def confirm(self, policy, data, now, session, assertion):
        owner = session["owner"]
        key = device_key(owner)
        pair = session.pop("pair", None)
        require(pair and now < pair["expires"] and not device_for(policy, data, owner))
        require(isinstance(assertion, dict) and isinstance(assertion.get("id"), str))
        pins = dict(owner_pins(policy, data, owner, identity=session.get("identity")))
        require(pins and pair.get("pins"))
        live_digests = {pin_key: digest(pins[pin_key]) for pin_key in pair["pins"] if pin_key in pins}
        require(live_digests == pair["pins"])
        match = next(((pin_key, pin) for pin_key, pin in pins.items()
                      if pin_key in live_digests and pin["credential"]["credential_id"] == assertion["id"]), None)
        require(match)
        pin_key, pin = match
        clean = self.validate(pair["subscription"])
        binding = ["approval-kit/pair/v2", owner, live_digests, digest(clean), self.public_key, pair["expires"]]
        require(binding == pair["binding"])
        verify_proof(policy.origin, binding, dict(nonce=pair["nonce"], assertion=assertion), pin["credential"])
        require(all(device["subscription"]["endpoint"] != clean["endpoint"]
                    for other_key, device in data["devices"].items() if other_key != key))
        data["devices"][key] = dict(id=secrets.token_urlsafe(24), subscription=clean, lang=pair["lang"],
                                    pin=pin_key, binding=digest(pin), vapid=self.public_key, expires=now + 90 * 86400)

    def reserve(self, policy, data, now, item):
        """Only called while committing a new task. No network I/O in a CAS retry."""
        if not policy.pin_for(data, item["app"], item["owner"]):
            return None
        device = device_for(policy, data, item["owner"])
        if not device or device["vapid"] != self.public_key:
            return None
        if not any(device["subscription"]["endpoint"].startswith(origin + "/") for origin in self.origins):
            return None
        rate = "notify:" + policy.pin_key(item["app"], item["owner"])
        if sum(now - t < 300 for t in data["rates"].get(rate, [])) >= 5:
            return None
        charge(data, rate, now, 5, 300)
        link = secrets.token_urlsafe(24)
        item.update(notification=digest(link), device=device["id"])
        return device_key(item["owner"]), device, link, item["expires"]

    def deliver(self, state, delivery):
        key, device, link, expires = delivery
        try:
            status = self.send(device["subscription"], link, expires, device["lang"])
        except (OSError, HTTPException, ValueError, Unavailable, VapidException, http_ece.ECEException):
            logging.warning("Notification unavailable; use the manual code")
            return
        if status in (404, 410):
            def discard(data, now):
                if data["devices"].get(key, {}).get("id") == device["id"]:
                    del data["devices"][key]

            state.run(discard)
        elif status not in (200, 201, 202):
            logging.warning("Notification not accepted; use the manual code")

    def send(self, subscription, link, expires, lang):
        subscription = self.validate(subscription)
        now = int(time.time())
        require(now < expires)
        endpoint, keys = subscription["endpoint"], subscription["keys"]
        origin = next(o for o in self.origins if endpoint.startswith(o + "/"))
        headers = self.vapid.sign(dict(aud=origin, sub=self.subject, exp=now + 3600))
        headers.update({"Content-Type": "application/octet-stream", "Content-Encoding": "aes128gcm",
                        "TTL": str(expires - now)})
        payload = json.dumps(dict(link=link, expires=expires, lang=lang)).encode()
        body = http_ece.encrypt(payload, private_key=ec.generate_private_key(ec.SECP256R1()),
                                dh=decode(keys["p256dh"]), auth_secret=decode(keys["auth"]), version="aes128gcm")
        try:
            with build_opener(_NoRedirect).open(Request(endpoint, body, headers), timeout=3) as response:
                return response.status
        except HTTPError as error:
            error.close()
            return error.code
