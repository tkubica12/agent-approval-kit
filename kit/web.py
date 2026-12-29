"""Single-use OIDC flows and owner reviews opened by code or notification."""

import base64
import hashlib
import json
import re
import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit

from flask import Blueprint, g, make_response, redirect, render_template, request

from approval_kit.proof import (
    NONCE, TTL, Unavailable, decode, digest, encode, enrollment_nonce, google_claims, loads, registered, require, timestamp,
)
from . import api, diagnostics, oidc
from .push import device_for, device_key
from .store import charge


def asset(name):
    text = Path(__file__).with_name(name).read_text(encoding="utf-8")
    checksum = base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
    return text, "'sha256-" + checksum + "'"


CSS, STYLE_HASH = asset("owner.css")
JS, SCRIPT_HASH = asset("passkey.js")
INSTALL, INSTALL_HASH = asset("install.js")
PUSH_JS, PUSH_HASH = asset("subscribe.js")
OPEN_JS, OPEN_HASH = asset("open.js")
LAUNCH = json.dumps({
    "css": CSS, "js": OPEN_JS,
    "csp": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://accounts.google.com; "
           f"style-src {STYLE_HASH}; script-src {OPEN_HASH}",
})
WORKER = "const launch = " + LAUNCH + ";\n" + Path(__file__).with_name("sw.js").read_text(encoding="utf-8")

STAGES = {
    "register": ("Checking the new passkey", "Kontrola nového přístupového klíče"),
    "session": ("Restoring the sign-in session", "Obnovení přihlašovací relace"),
    "return": ("Checking the return from Google", "Kontrola návratu z Googlu"),
    "expired": ("Passkey registration expired", "Platnost registrace klíče vypršela"),
    "exchange": ("Completing Google sign-in", "Dokončení přihlášení přes Google"),
    "identity": ("Verifying the Google identity", "Ověření identity Google"),
    "account": ("Checking the selected account", "Kontrola zvoleného účtu"),
    "connect": ("Connecting to the application", "Spojení s aplikací"),
    "enroll": ("Confirming the passkey with the application", "Potvrzení klíče v aplikaci"),
    "response": ("Checking the application’s response", "Kontrola odpovědi aplikace"),
    "save": ("Saving the sign-in session", "Uložení přihlašovací relace"),
    "login_start": ("Starting Google sign-in", "Zahájení přihlášení přes Google"),
}


def require_fresh(record):
    if time.time() >= record.get("until", 0):
        g.stage = "expired"
        raise Unavailable()


def website(policy, state, google, push):
    web = Blueprint("web", __name__, template_folder="templates")
    secure = policy.origin.startswith("https://")
    cookie = "__Host-approval" if secure else "approval"
    rp = urlsplit(policy.origin).hostname

    def lang():
        value = request.args.get("lang", request.cookies.get("language"))
        return value if value in ("cs", "en") else request.accept_languages.best_match(["en", "cs"], "en")

    def page(view, **values):
        language = lang()
        script = view in ("review", "enroll", "pair")
        install = view in ("login", "code")
        hashes = [SCRIPT_HASH] if script else [INSTALL_HASH] if install else []
        subscribe = view == "code" and push and "device" in values and not values["device"]
        if subscribe:
            hashes.append(PUSH_HASH)
        if view == "open":
            hashes.append(OPEN_HASH)
        html = render_template("page.html", view=view, lang=language, t=lambda en, cs: cs if language == "cs" else en,
                               css=CSS, js=JS if script else "", install=INSTALL if install else "",
                               subscribe=PUSH_JS if subscribe else "", vapid=push.public_key if subscribe else "",
                               opener=OPEN_JS if view == "open" else "", **values)
        response = make_response(html)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://accounts.google.com; "
            "img-src 'self'; manifest-src 'self'; worker-src 'self'; "
            f"style-src {STYLE_HASH}; script-src " + (" ".join(hashes) or "'none'")
        )
        if "lang" in request.args:
            response.set_cookie("language", language, secure=secure, httponly=True, samesite="Lax")
        return response

    @web.record_once
    def errors(setup):
        def error(status):
            stage = getattr(g, "stage", None)
            return page("error", status=status, stage=stage, message=STAGES.get(stage),
                        diagnostic_id=getattr(g, "diagnostic_id", None), uncertain=getattr(g, "uncertain", False)), status

        setup.app.extensions["approval_error"] = error

    def sid():
        return request.cookies.get(cookie, "")

    def move(response, value):
        response.set_cookie(cookie, value, secure=secure, httponly=True, samesite="Lax", max_age=600)
        return response

    @web.get("/manifest.webmanifest")
    def manifest():
        return Path(__file__).with_name("manifest.webmanifest").read_bytes(), {"Content-Type": "application/manifest+json"}

    @web.get("/icon-192.png")
    @web.get("/icon-512.png")
    def icon():
        filename = "icon-192.png" if request.path == "/icon-192.png" else "icon-512.png"
        return Path(__file__).with_name(filename).read_bytes(), {"Content-Type": "image/png"}

    @web.get("/sw.js")
    def worker():
        return WORKER, {
            "Content-Type": "text/javascript", "Content-Security-Policy": "default-src 'none'; img-src 'self'",
        }

    def session_for(data, *, post=False, ready=False):
        session = data["sessions"].get(digest(sid()))
        require(session and session["owner"] in policy.users)
        if "diagnostic_id" in g:
            diagnostics.restore(session)
        owner = session["owner"]
        require(policy.users[owner]["email"].lower() == session["email"])
        user = data["pins"].get("user:" + owner)
        require(user and user["identity"] == session["identity"] and user["email"] == session["email"])
        if post:
            require(request.form.get("csrf") == session["csrf"])
        if "app" in session:
            name = session["app"]
            require(name in policy.apps_for(owner))
            pin = data["pins"].get(policy.pin_key(name, owner))
            require(pin and pin["identity"] == session["identity"] and pin["issuer"] == session["issuer"]
                    and pin["email"] == session["email"])
            require("challenge" in session and "credential" not in pin)
            require(not ready)
        elif ready:
            require("challenge" not in session and policy.registered_apps(data, owner, identity=session["identity"]))
        return session

    @web.before_request
    def check_origin():
        stage = {"web.login": "login_start", "web.callback": "return", "web.register": "register",
                 "web.choose": "login_start", "web.home": "page" if sid() else None}.get(request.endpoint)
        if stage:
            diagnostics.begin(stage)
            g.stage = stage
        if request.method == "POST":
            require(request.headers.get("Origin") == policy.origin
                    and request.mimetype == "application/x-www-form-urlencoded")

    @web.after_request
    def completed(response):
        if "event" in g:
            status = response.status_code
            outcome = "ok"
            if status >= 400:
                outcome = "uncertain" if getattr(g, "uncertain", False) else "error" if status >= 500 else "rejected"
                if g.stage in ("connect", "enroll", "exchange") and not getattr(g, "remote_attempt", False):
                    stage = {"connect": "login_sync", "enroll": "register_sync", "exchange": "exchange"}[g.stage]
                    diagnostics.record(stage, outcome)
                elif g.stage != g.event and g.stage not in ("connect", "enroll", "exchange"):
                    diagnostics.record(g.stage, outcome, status)
            diagnostics.record(g.event, outcome, status)
        return response

    def app_status(data, session):
        owner, identity = session["owner"], session["identity"]
        configured = policy.apps_for(owner)
        ready = [name for name in configured if policy.pin_for(data, name, owner, identity=identity)]
        pending = [name for name in configured if name not in ready]
        device = device_for(policy, data, owner)
        return device["id"] if device else None, ready, pending

    def code_page(data, session, *, invalid=False):
        device_id, ready, pending = app_status(data, session)
        return page("code", session=session, device=device_id, ready=ready, pending=pending, invalid=invalid)

    @web.get("/")
    def home():
        if not sid():
            return page("login")
        g.stage = "session"

        data = state.snapshot()
        if digest(sid()) not in data["sessions"]:
            diagnostics.record("session", "rejected")
            return page("login")
        session = session_for(data)
        diagnostics.record("session", "ok")
        if "target" in session:
            return show_review(target=session["target"], resumed=True)
        if "challenge" in session:
            require_fresh(session)
            g.stage = "register"
            options = {
                "challenge": session["challenge"], "rp": {"name": "Agent Approval Kit", "id": rp},
                "user": {"id": encode(bytes.fromhex(policy.pin_key(session["app"], session["owner"]))),
                         "name": session["email"], "displayName": session["email"] + " · " + session["app"]},
                "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in (-7, -257)],
                "authenticatorSelection": {"userVerification": "required", "residentKey": "required"},
                "attestation": "none", "timeout": 120000,
            }
            return page("enroll", session=session, options=options)
        if not policy.registered_apps(data, session["owner"], identity=session["identity"]):
            return page("choose", session=session, apps=policy.apps_for(session["owner"]))
        return code_page(data, session)

    def assertion_options(credentials, challenge):
        return dict(challenge=challenge, rpId=rp, userVerification="required", timeout=120000,
                    allowCredentials=[dict(type="public-key", id=credential["credential_id"]) for credential in credentials])

    @web.post("/push/pair")
    def pair():
        require(push)
        subscription = loads(request.form.get("subscription", ""))

        def begin(data, now):
            session = session_for(data, post=True, ready=True)
            challenge, credentials = push.pair(policy, data, now, session, subscription, lang())
            return session, assertion_options(credentials, challenge)

        session, options = state.run(begin)
        return page("pair", session=session, options=options)

    @web.post("/push/confirm")
    def confirm():
        require(push)
        assertion = loads(request.form.get("credential", ""))

        def save(data, now):
            session = session_for(data, post=True, ready=True)
            push.confirm(policy, data, now, session, assertion)

        state.run(save)
        return redirect("/", 303)

    @web.post("/push/revoke")
    def revoke():
        def remove(data, now):
            session = session_for(data, post=True, ready=True)
            key = device_key(session["owner"])
            device = data["devices"].get(key)
            require(device and device["id"] == request.form.get("device"))
            del data["devices"][key]
            for other in data["sessions"].values():
                if "pair" in other and other["owner"] == session["owner"]:
                    del other["pair"]

        state.run(remove)
        return redirect("/", 303)

    def start(flow):
        flow_id = secrets.token_urlsafe(32)
        url = google.start(flow)

        def save(data, now):
            charge(data, "login", now, 60)
            data["sessions"].pop(digest(sid()), None)
            data["flows"].pop(digest(sid()), None)
            data["flows"][digest(flow_id)] = dict(flow, expires=now + TTL, diagnostic_id=g.diagnostic_id)

        state.run(save)
        return move(redirect(url, 303), flow_id)

    @web.get("/login")
    def login():
        return start({})

    @web.get("/open")
    def landing():
        return page("open")

    @web.post("/open")
    def notification():
        link = request.form.get("link", "")
        require(push and re.fullmatch(r"[A-Za-z0-9_-]{32}", link))
        target = digest(link)

        data = state.snapshot()
        item = api.notified_item(policy, data, target)
        app, owner = item["app"], item["owner"]
        policy.match(app, item["evaluation"], int(time.time()))
        if digest(sid()) in data["sessions"]:
            session = session_for(data, ready=True)
            require(session["owner"] == owner)
            return show_review(target=target)
        diagnostics.begin("login_start")
        g.stage = "login_start"
        pin = policy.pin_for(data, app, owner)
        require(pin and "identity" in pin)
        return start(dict(owner=owner, target=target, target_app=app, identity=pin["identity"]))

    @web.post("/choose")
    def choose():
        session = state.run(lambda data, now: session_for(data, post=True))
        name = request.form.get("app")
        require(name in policy.apps_for(session["owner"]))
        return start(dict(app=name, identity=session["identity"], owner=session["owner"]))

    @web.get("/callback")
    def callback():
        g.stage = "return"

        def take(data, now):
            flow = data["flows"].pop(digest(sid()), None)
            require(flow and flow["state"] == request.args.get("state"))
            return flow

        flow = state.run(take)
        diagnostics.restore(flow)
        g.event = "register_callback" if "registration" in flow else "login_callback"
        if "registration" in flow:
            require_fresh(flow)
        g.stage = "exchange"
        require("error" not in request.args)
        token = google.exchange(flow, request.args.get("code"))
        g.stage = "identity"
        claims = google_claims(token, google.client_id, flow["nonce"])
        g.stage = "account"
        owner = policy.emails.get(claims["email"])
        identity = [claims["iss"], claims["sub"]]
        require(owner and flow.get("identity", identity) == identity and flow.get("owner", owner) == owner)
        snap = state.snapshot()
        user_key = "user:" + owner
        user = dict(email=claims["email"], identity=identity)
        require(snap["pins"].get(user_key, user) == user)
        names = policy.apps_for(owner)
        require(names)
        ready = policy.registered_apps(snap, owner, identity=identity)
        name = flow.get("app")
        if not name and "target" not in flow and not ready and len(names) == 1:
            name = names[0]
        session = dict(owner=owner, identity=identity, email=claims["email"], csrf=secrets.token_urlsafe(32),
                       diagnostic_id=g.diagnostic_id)
        if "target" in flow:
            require(push)
            session["target"] = flow["target"]
        session_id = secrets.token_urlsafe(32)
        result = None
        credential = None
        if name:
            require(name in names)
            body = dict(challenge=flow["challenge"], id_token=token)
            g.stage = "connect"
            if "registration" in flow:
                require_fresh(flow)
                g.stage = "enroll"
                body["registration"] = flow["registration"]
            result = oidc.sync(policy.apps[name], owner, body)
            g.stage = "response"
            require(isinstance(result.get("issuer"), str) and re.fullmatch(NONCE, result["issuer"]))
            if "challenge" in result:
                require("registration" not in flow and isinstance(result["challenge"], str)
                        and re.fullmatch(NONCE, result["challenge"]) and type(result.get("expires")) is int
                        and time.time() < result["expires"] <= time.time() + TTL + 30)
                session.update(app=name, issuer=result["issuer"], challenge=result["challenge"], until=result["expires"])
            else:
                credential = {k: result.get(k) for k in ("credential_id", "public_key")}
                require(len(decode(credential["credential_id"])) <= 1023 and decode(credential["public_key"]))
                if "registration" in flow:
                    require(credential == flow["credential"] and result["issuer"] == flow["issuer"])
                    session["enrolled"] = name

        def save(data, now):
            require(now < min(flow["expires"], claims["expires"]))
            require(data["pins"].setdefault(user_key, user) == user)
            if "target" in session:
                item = api.notified_item(policy, data, session["target"])
                require(item["owner"] == owner and item["app"] == flow["target_app"]
                        and policy.pin_for(data, item["app"], owner, identity=identity))
            if name:
                key = policy.pin_key(name, owner)
                pin = data["pins"].setdefault(key, dict(user, issuer=result["issuer"]))
                require(pin["identity"] == identity and pin["issuer"] == result["issuer"] and pin["email"] == claims["email"])
                if "challenge" in result:
                    require("credential" not in pin)
                else:
                    require(pin.setdefault("credential", credential) == credential)
            data["sessions"][digest(session_id)] = dict(session, expires=now + 600)

        g.stage = "save"
        started = time.monotonic()
        state.run(save)
        diagnostics.record("save", "ok", started=started)
        return move(redirect("/", 303), session_id)

    @web.post("/register")
    def register():
        session = state.run(lambda data, now: session_for(data, post=True))
        require("challenge" in session)
        require_fresh(session)
        registration = loads(request.form.get("credential", ""))
        credential = registered(registration, session["challenge"], policy.origin)
        # Browser JSON can also carry redundant key material and extension results.
        # Forward only the evidence independently verified by the consumer.
        registration = dict(id=registration["id"], rawId=registration["rawId"], type=registration["type"],
                            response={key: registration["response"][key] for key in ("attestationObject", "clientDataJSON")})
        binding = policy.binding(session["app"], session["owner"])
        nonce = enrollment_nonce(binding, session["issuer"], credential, session["challenge"])
        return start(dict(app=session["app"], identity=session["identity"], owner=session["owner"], nonce=nonce,
                          issuer=session["issuer"], registration=registration, credential=credential,
                          challenge=session["challenge"], until=session["until"]))

    @web.post("/review")
    def review():
        return show_review()

    def show_review(*, target=None, resumed=False):
        def lookup(data, now):
            session = session_for(data, post=not target, ready=True)
            if resumed:
                require(session.pop("target", None) == target)
            if target:
                require(push)
            found = api.review(policy, data, now, session, sid(), request.form.get("code", ""), target=target)
            if not found:
                require(not target)
                return session, None, None, None, None, app_status(data, session)
            item = data["requests"][session["review"]]
            app = item["app"]
            pin = policy.pin_for(data, app, session["owner"], identity=session["identity"])
            require(pin)
            display = item["code"][:4] + "-" + item["code"][4:] if target else None
            return session, app, pin["credential"], found, display, None

        session, app, credential, found, display, empty = state.run(lookup)
        if not found:
            device_id, ready, pending = empty
            return page("code", session=session, device=device_id, ready=ready, pending=pending, invalid=True), 404
        evaluation, rule, challenge = found
        options = assertion_options([credential], challenge)
        ctx = evaluation["context"]
        values = ctx["authorization_details"][0]["parameters"]
        fields = [(rule.get("labels", {}).get(k, {}).get(lang(), k), json.dumps(values[k], ensure_ascii=False))
                  for k in rule["fields"]]
        return page("review", session=session, app=app, options=options, title=rule["title"][lang()],
                    evaluation=evaluation, fields=fields, expires=timestamp(ctx["expires"]), comparison=display)

    @web.post("/deny")
    @web.post("/approve")
    def decision():
        approved = request.path == "/approve"
        assertion = loads(request.form.get("credential", "")) if approved else None

        def save(data, now):
            session = session_for(data, post=True, ready=True)
            api.decide(policy, data, now, session, sid(), request.form.get("challenge"), assertion, approved,
                       matched=bool(push) and request.form.get("match") == "yes")
            return session

        return page("done", session=state.run(save), approved=approved)

    @web.post("/logout")
    def logout():
        def remove(data, now):
            session_for(data, post=True)
            del data["sessions"][digest(sid())]

        state.run(remove)
        response = redirect("/", 303)
        response.delete_cookie(cookie, secure=secure, httponly=True, samesite="Lax")
        return response

    return web
