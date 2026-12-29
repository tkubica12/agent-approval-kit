"""Deployment-owned application registry, typed operations and identity ACLs."""

import hashlib
import hmac
import re
import unicodedata
from urllib.parse import urlsplit

import jwt

from approval_kit.proof import ID, TTL, Unavailable, digest, identifier, require, service_url, site_origin

GUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
TYPES = {"str": str, "bool": bool, "int": int}


class SigningKeysUnavailable(Unavailable):
    """Entra signing keys could not be loaded. No stale keys or unsigned fallback."""


def authority(tenant):
    return "https://login.microsoftonline.com/" + tenant


def valid(condition):
    if not condition:
        raise ValueError("Invalid application registry")


def translation(value):
    valid(isinstance(value, dict) and value.keys() == {"cs", "en"})
    valid(all(isinstance(s, str) and s.strip() and len(s) <= 240 for s in value.values()))


def validate_value(value, kind):
    if value is None and kind.endswith("?"):
        return
    require(type(value) is TYPES[kind.rstrip("?")])
    if isinstance(value, str):
        require(len(value) <= 2048 and not any(unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in value))
    if type(value) is int:
        require(abs(value) < 2**53)


class Policy:
    def __init__(self, origin, config, *, azure):
        self.origin = site_origin(origin)
        self.azure = azure
        valid(not azure or origin.startswith("https://"))
        valid(config.keys() == {"users", "apps"})
        self.users, self.apps = config["users"], config["apps"]
        valid(isinstance(self.users, dict) and 0 < len(self.users) <= 64)
        valid(isinstance(self.apps, dict) and 0 < len(self.apps) <= 32)
        self.emails = {}
        self.rules = {}
        self.signing_keys = {}
        identities = set()
        secrets = set()
        for owner, user in self.users.items():
            identifier(owner)
            valid(user.keys() == {"email"})
            email = user["email"].lower()
            valid(re.fullmatch(r"[^@\s]{1,64}@[^@\s]{1,190}", email) and email not in self.emails)
            self.emails[email] = owner
        for name, app in self.apps.items():
            identifier(name)
            identifier(app["audience"])
            valid(isinstance(app["resources"], list) and 0 < len(app["resources"]) <= 64)
            endpoint = urlsplit(app["enrollment_url"])
            service_url(f"{endpoint.scheme}://{endpoint.netloc}", local=not azure)
            valid(re.fullmatch(r"/[A-Za-z0-9_/-]+", endpoint.path) and not endpoint.query and not endpoint.fragment)
            if azure:
                valid(app.keys() == {"audience", "entra", "enrollment_url", "enrollment_resource", "resources"})
                pins = app["entra"]
                valid(pins.keys() == {"tenant_id", "audience", "client_id", "object_id"})
                valid(all(re.fullmatch(GUID, value) for value in pins.values()))
                valid(re.fullmatch(r"(?:api://)?" + GUID, app["enrollment_resource"]))
                identity = pins["tenant_id"], pins["object_id"]
                tenant = pins["tenant_id"]
                if tenant not in self.signing_keys:
                    self.signing_keys[tenant] = jwt.PyJWKClient(
                        authority(tenant) + "/discovery/v2.0/keys", timeout=2, lifespan=300,
                        cache_keys=False, cooldown_duration=5,
                    )
            else:
                valid(app.keys() == {"audience", "token_sha256", "enrollment_url", "enrollment_token", "resources"})
                identity = app["token_sha256"]
                valid(re.fullmatch(r"[a-f0-9]{64}", identity))
                token = app["enrollment_token"]
                valid(re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token))
                key = hashlib.sha256(token.encode()).hexdigest()
                valid(key not in secrets)
                secrets.add(key)
            valid(identity not in identities)
            identities.add(identity)
            for resource in app["resources"]:
                valid(resource.keys() == {"type", "id", "owner", "operations"})
                key = name, identifier(resource["type"]), identifier(resource["id"])
                valid(key not in self.rules and resource["owner"] in self.users)
                valid(isinstance(resource["operations"], dict))
                self.rules[key] = resource
                for op, rule in resource["operations"].items():
                    identifier(op)
                    identifier(rule["purpose"])
                    translation(rule["title"])
                    valid(not rule.keys() - {"title", "purpose", "fields", "labels"})
                    valid(0 < len(rule["fields"]) <= 48)
                    for field, kind in rule["fields"].items():
                        identifier(field)
                        valid(kind in TYPES or (kind.endswith("?") and kind[:-1] in TYPES))
                    for field, label in rule.get("labels", {}).items():
                        valid(field in rule["fields"])
                        translation(label)
        valid(not identities.intersection(secrets))

    def authenticate(self, auth):
        require(isinstance(auth, str) and auth.startswith("Bearer "))
        token = auth[7:]
        if not self.azure:
            require(re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token))
            key = hashlib.sha256(token.encode()).hexdigest()
            for name, app in self.apps.items():
                if hmac.compare_digest(app["token_sha256"], key):
                    return name
        else:
            require(0 < len(token) <= 16384)
            try:
                decoded = jwt.decode_complete(token, options={"verify_signature": False})
                hint, header = decoded["payload"], decoded["header"]
                require(header.get("alg") == "RS256" and isinstance(header.get("kid"), str) and header["kid"])
            except (jwt.PyJWTError, ValueError, TypeError):
                raise Unavailable() from None
            for name, app in self.apps.items():
                pins = app["entra"]
                tenant = pins["tenant_id"]
                if hint.get("tid") != tenant or hint.get("oid") != pins["object_id"]:
                    continue
                # The unverified hint only selects a configured tenant. Cache public
                # key sets, never tokens or authorization decisions.
                try:
                    key = self.signing_keys[tenant].get_signing_key(header["kid"])
                    require(key.key_type == "RSA")
                    claims = jwt.decode(
                        token, key.key, algorithms=["RS256"], issuer=authority(tenant) + "/v2.0",
                        audience=pins["audience"],
                        options={"strict_aud": True, "require": ["iat", "exp", "iss", "aud", "sub"]},
                    )
                except jwt.PyJWKClientConnectionError:
                    raise SigningKeysUnavailable() from None
                except (jwt.PyJWTError, ValueError, TypeError, KeyError):
                    raise Unavailable() from None
                require(type(claims["iat"]) is int and type(claims["exp"]) is int)
                require(isinstance(claims["sub"], str) and 0 < len(claims["sub"].strip()) <= 255)
                require(claims.get("tid") == tenant and claims.get("oid") == pins["object_id"]
                        and claims.get("ver") == "2.0" and claims.get("azp") == pins["client_id"]
                        and "scp" not in claims and claims.get("idtyp", "app") == "app")
                return name
        raise Unavailable()

    def binding(self, name, owner):
        return [self.origin, self.apps[name]["audience"], name, owner]

    def match(self, name, evaluation, now):
        app = self.apps[name]
        require(evaluation.keys() == {"subject", "action", "resource", "context"})
        subject, action, target, ctx = (evaluation[k] for k in ("subject", "action", "resource", "context"))
        require(all(isinstance(v, dict) for v in (subject, target, action, ctx)))
        require(subject.keys() == {"type", "id"} and subject["type"] == "principal"
                and isinstance(subject["id"], str) and re.fullmatch(r"[0-9a-f]{64}", subject["id"]))
        require(target.keys() == {"type", "id"} and all(isinstance(v, str) for v in target.values()))
        resource = self.rules.get((name, target["type"], target["id"]))
        require(resource and action.keys() == {"name"} and isinstance(action["name"], str))
        rule = resource["operations"].get(action["name"])
        require(rule and ctx.keys() == {"app_id", "audience", "owner", "purpose", "request_id", "expires",
                                       "authorization_details"})
        require(ctx["app_id"] == name and ctx["audience"] == app["audience"]
                and ctx["owner"] == resource["owner"] and ctx["purpose"] == rule["purpose"])
        require(isinstance(ctx["request_id"], str) and re.fullmatch(ID, ctx["request_id"]))
        require(type(ctx["expires"]) is int and now < ctx["expires"] <= now + TTL)
        details = ctx["authorization_details"]
        require(isinstance(details, list) and len(details) == 1 and isinstance(details[0], dict))
        detail = details[0]
        require(detail.keys() == {"type", "parameters"} and detail["type"] == action["name"])
        parameters = detail["parameters"]
        require(isinstance(parameters, dict) and parameters.keys() == rule["fields"].keys())
        for key, value in parameters.items():
            validate_value(value, rule["fields"][key])
        return rule

    def pin_key(self, name, owner):
        return digest(self.binding(name, owner))

    def apps_for(self, owner):
        return sorted({key[0] for key, resource in self.rules.items() if resource["owner"] == owner})

    def pin_for(self, data, name, owner, *, identity=None):
        if owner not in self.users or name not in self.apps_for(owner):
            return None
        pin = data["pins"].get(self.pin_key(name, owner))
        if not (pin and pin.get("credential") and pin.get("email") == self.users[owner]["email"].lower()):
            return None
        if identity is not None and pin.get("identity") != identity:
            return None
        return pin

    def registered_apps(self, data, owner, *, identity=None):
        return [name for name in self.apps_for(owner) if self.pin_for(data, name, owner, identity=identity)]
