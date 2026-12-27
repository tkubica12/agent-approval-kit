"""Single-evaluation AuthZEN endpoint and an experimental ARAP trusted-state flow."""

import hmac
import secrets
import time

from flask import Blueprint, g, request

from approval_kit.client import EVALUATE, REQUESTS
from approval_kit.proof import (
    TTL, SlowDown, Unavailable, challenge_for, digest, encode, loads, require, timestamp, verify_proof,
)
from . import diagnostics
from .policy import SigningKeysUnavailable
from .push import device_for
from .store import charge


def approval(item):
    return {"id": item["approval"], "approved_until": timestamp(item["expires"])}


def task(origin, item):
    status = item["status"]
    require(status in ("pending", "denied", "approved"))
    result = {"task": {"id": item["id"], "status": status, "expires_at": timestamp(item["expires"]),
                       "status_endpoint": origin + REQUESTS + "/" + item["id"]}}
    if status != "denied":
        result["task"]["display"] = {"user_code": item["code"][:4] + "-" + item["code"][4:]}
    if status == "approved":
        result["result"] = {"mode": "reevaluate", "approval": approval(item)}
    return result


def reevaluate(policy, state, name, evaluation, reference):
    stage, outcome = "reevaluate_read", "error"
    started = time.monotonic()
    try:
        data = state.snapshot()
        diagnostics.timing("approval.evaluate", stage, "ok", started)
        stage, started = "reevaluate_check", time.monotonic()
        now = time.time()
        rule = policy.match(name, evaluation, now)
        ctx = evaluation["context"]
        item = data["requests"].get(ctx["request_id"])
        require(item and item["id"] == ctx["request_id"] and item["app"] == name and item["owner"] == ctx["owner"])
        require(item["fingerprint"] == digest(evaluation) and item["rule"] == digest(rule))
        require(item["status"] == "approved" and item["expires"] == ctx["expires"] and reference == approval(item))
        pin = data["pins"].get(policy.pin_key(name, ctx["owner"]))
        require(pin and pin.get("credential") and pin["email"] == policy.users[ctx["owner"]]["email"].lower())
        diagnostics.timing("approval.evaluate", stage, "ok", started)
        stage, started = "reevaluate_proof", time.monotonic()
        verify_proof(policy.origin, evaluation, item["proof"], pin["credential"])
        require(time.time() < item["expires"])
        outcome = "ok"
        return {"decision": True, "context": {"proof": item["proof"]}}
    except Unavailable:
        outcome = "denied"
        raise
    finally:
        diagnostics.timing("approval.evaluate", stage, outcome, started)


def routes(policy, state, push=None):
    api = Blueprint("api", __name__)

    @api.before_request
    def authenticate():
        event = {"api.poll": "approval.poll", "api.evaluate": "approval.evaluate"}.get(request.endpoint)
        g.api_started = time.monotonic()
        outcome = "error"
        try:
            g.application = policy.authenticate(request.headers.get("Authorization"))
            outcome = "ok"
        except Unavailable as exc:
            outcome = "keys_unavailable" if isinstance(exc, SigningKeysUnavailable) else "rejected"
            return {"error": "unauthorized"}, 401, {"WWW-Authenticate": "Bearer"}
        finally:
            if event:
                diagnostics.timing(event, "auth", outcome, g.api_started)

    @api.after_request
    def completed(response):
        if request.endpoint == "api.poll":
            status = response.status_code
            outcome = {401: "rejected", 403: "unavailable"}.get(status, "error")
            diagnostics.timing("approval.poll", "total", getattr(g, "poll_status", outcome), g.api_started, status)
        elif "reevaluation" in g:
            diagnostics.timing("approval.evaluate", "reevaluate_total", g.reevaluation, g.api_started, response.status_code)
        return response

    def body():
        require(request.mimetype == "application/json")
        return loads(request.get_data())

    @api.post(EVALUATE)
    def evaluate():
        name = g.application
        evaluation = body()
        ctx = evaluation.get("context")
        require(isinstance(ctx, dict))
        if "approval" in ctx:
            reference = ctx.pop("approval")
            g.reevaluation = "error"
            try:
                result = reevaluate(policy, state, name, evaluation, reference)
            except Unavailable:
                g.reevaluation = "denied"
                return {"decision": False, "context": {"reason": "policy_denied", "next_action": "none"}}
            g.reevaluation = "approved"
            return result

        # The consumer may have crossed the next whole second first. Wait outside
        # the transaction; policy.match still checks the actual clock and deadline.
        expires = ctx.get("expires")
        now = time.time()
        if type(expires) is int and now < expires - TTL <= now + 1:
            time.sleep(expires - TTL - now)

        def decide(data, now):
            rule = policy.match(name, evaluation, now)
            request_id = ctx["request_id"]
            item = data["requests"].get(request_id)
            if not item:
                charge(data, "issue:" + name, now, 20, 300)
                item = dict(id=request_id, app=name, expires=ctx["expires"], owner=ctx["owner"],
                            evaluation_id=secrets.token_urlsafe(24), fingerprint=digest(evaluation),
                            rule=digest(rule), status="evaluated")
                data["requests"][request_id] = item
            require(item["app"] == name and item["fingerprint"] == digest(evaluation) and item["rule"] == digest(rule))
            require(item["status"] != "denied")
            return {"decision": False, "context": {
                "evaluation_id": item["evaluation_id"], "reason": "approval_required",
                "access_request": {"expires_at": timestamp(item["expires"]), "endpoint": policy.origin + REQUESTS},
            }}

        try:
            return state.run(decide)
        except Unavailable:
            return {"decision": False, "context": {"reason": "policy_denied", "next_action": "none"}}

    @api.post(REQUESTS)
    def submit():
        name = g.application
        evaluation = body()
        denial = evaluation.pop("denial", None)

        def create(data, now):
            rule = policy.match(name, evaluation, now)
            key = evaluation["context"]["request_id"]
            require(request.headers.get("Idempotency-Key") == key)
            item = data["requests"].get(key)
            require(item and item["app"] == name and item["fingerprint"] == digest(evaluation)
                    and item["rule"] == digest(rule))
            require(denial == {"evaluation_id": item["evaluation_id"], "expires_at": timestamp(item["expires"]),
                               "reason": "approval_required"})
            delivery = None
            if item["status"] == "evaluated":
                code = "".join(secrets.choice("23456789ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(8))
                require(all(other.get("code") != code for other in data["requests"].values()))
                item.update(status="pending", code=code, evaluation=evaluation, attempts=0)
                if push:
                    delivery = push.reserve(policy, data, now, item)
            return task(policy.origin, item), delivery

        reply, delivery = state.run(create)
        if delivery:
            push.deliver(state, delivery)
        return reply, 202

    @api.get(REQUESTS + "/<key>")
    def poll(key):
        started = time.monotonic()
        outcome = "error"
        try:
            item = state.request(key)
            outcome = "ok"
        finally:
            diagnostics.timing("approval.poll", "read", outcome, started)
        require(item and item["app"] == g.application and item["id"] == key)
        reply = task(policy.origin, item)
        g.poll_status = item["status"]
        return reply

    return api


def notified_item(policy, data, target):
    item = next((item for item in data["requests"].values() if item.get("notification") == target), None)
    require(item and item["status"] == "pending" and item["app"] in policy.apps and item["owner"] in policy.users)
    device = device_for(policy, data, item["app"], item["owner"])
    require(device and item["device"] == device["id"])
    return item


def review(policy, data, now, session, sid, code, *, target=None):
    name, owner = session["app"], session["owner"]
    charge(data, "code:" + owner, now, 5)
    code = code.strip().upper().replace("-", "").encode()
    candidates = [notified_item(policy, data, target)] if target else data["requests"].values()
    for item in candidates:
        if (item["app"], item["owner"], item["status"]) != (name, owner, "pending"):
            continue
        if not target and not hmac.compare_digest(code, item["code"].encode()):
            continue
        rule = policy.match(name, item["evaluation"], now)
        require(item["rule"] == digest(rule) and item["fingerprint"] == digest(item["evaluation"]))
        if item["attempts"] >= 5:
            raise SlowDown()
        nonce = secrets.token_urlsafe(32)
        item.update(nonce=nonce, session=digest(sid), attempts=item["attempts"] + 1, compare=bool(target))
        if target:
            del item["notification"]
        session["review"] = item["id"]
        return item["evaluation"], rule, encode(challenge_for(policy.origin, item["evaluation"], nonce))
    return None  # Commit even a failed lookup against the owner's attempt limit.


def decide(policy, data, now, session, sid, challenge, assertion, approved, *, matched=False):
    item = data["requests"].get(session.get("review"))
    require(item and item["status"] == "pending" and item.get("session") == digest(sid)
            and item["app"] == session["app"] and item["owner"] == session["owner"])
    evaluation = item["evaluation"]
    rule = policy.match(item["app"], evaluation, now)
    require(item["rule"] == digest(rule) and digest(evaluation) == item["fingerprint"])
    require(encode(challenge_for(policy.origin, evaluation, item["nonce"])) == challenge)
    if approved:
        if item.get("compare"):
            device = device_for(policy, data, item["app"], item["owner"])
            require(matched and device and device["id"] == item["device"])
        proof = dict(nonce=item["nonce"], assertion=assertion)
        pin = data["pins"][policy.pin_key(item["app"], item["owner"])]
        verify_proof(policy.origin, evaluation, proof, pin["credential"])
        item.update(status="approved", proof=proof, approval=secrets.token_urlsafe(24))
    else:
        item.update(status="denied")
        del item["code"]
    for key in ("nonce", "session", "evaluation"):
        del item[key]
    for key in ("notification", "device", "compare"):
        item.pop(key, None)
    del session["review"]
