"""Single-evaluation AuthZEN endpoint and an experimental ARAP trusted-state flow."""

import hmac
import secrets

from flask import Blueprint, request

from approval_kit.client import EVALUATE, REQUESTS
from approval_kit.proof import (
    SlowDown, Unavailable, challenge_for, digest, encode, loads, require, timestamp, verify_proof,
)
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


def routes(policy, state):
    api = Blueprint("api", __name__)

    @api.before_request
    def authenticate():
        from flask import g
        try:
            g.application = policy.authenticate(request.headers.get("Authorization"))
        except Unavailable:
            return {"error": "unauthorized"}, 401, {"WWW-Authenticate": "Bearer"}

    def application():
        from flask import g
        return g.application

    def body():
        require(request.mimetype == "application/json")
        return loads(request.get_data())

    @api.post(EVALUATE)
    def evaluate():
        name = application()
        evaluation = body()
        ctx = evaluation.get("context")
        require(isinstance(ctx, dict))
        reevaluate = "approval" in ctx
        reference = ctx.pop("approval", None)

        def decide(data, now):
            rule = policy.match(name, evaluation, now)
            request_id = ctx["request_id"]
            item = data["requests"].get(request_id)
            if not item:
                require(not reevaluate)
                charge(data, "issue:" + name, now, 20, 300)
                item = dict(id=request_id, app=name, expires=ctx["expires"], owner=ctx["owner"],
                            evaluation_id=secrets.token_urlsafe(24), fingerprint=digest(evaluation),
                            rule=digest(rule), status="evaluated")
                data["requests"][request_id] = item
            require(item["app"] == name and item["fingerprint"] == digest(evaluation) and item["rule"] == digest(rule))
            if reevaluate:
                require(item["status"] == "approved" and reference == approval(item))
                pin = data["pins"].get(policy.pin_key(name, ctx["owner"]))
                require(pin and pin.get("credential") and pin["email"] == policy.users[ctx["owner"]]["email"].lower())
                verify_proof(policy.origin, evaluation, item["proof"], pin["credential"])
                return {"decision": True, "context": {"proof": item["proof"]}}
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
        name = application()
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
            if item["status"] == "evaluated":
                code = "".join(secrets.choice("23456789ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(8))
                require(all(other.get("code") != code for other in data["requests"].values()))
                item.update(status="pending", code=code, evaluation=evaluation, attempts=0)
            return task(policy.origin, item)

        return state.run(create), 202

    @api.get(REQUESTS + "/<key>")
    def poll(key):
        name = application()

        def read(data, now):
            item = data["requests"].get(key)
            require(item and item["app"] == name)
            return task(policy.origin, item)

        return state.run(read)

    return api


def review(policy, data, now, session, sid, code):
    name, owner = session["app"], session["owner"]
    charge(data, "code:" + owner, now, 5)
    code = code.strip().upper().replace("-", "").encode()
    for item in data["requests"].values():
        if (item["app"], item["owner"], item["status"]) != (name, owner, "pending"):
            continue
        if not hmac.compare_digest(code, item["code"].encode()):
            continue
        rule = policy.match(name, item["evaluation"], now)
        require(item["rule"] == digest(rule) and item["fingerprint"] == digest(item["evaluation"]))
        if item["attempts"] >= 5:
            raise SlowDown()
        nonce = secrets.token_urlsafe(32)
        item.update(nonce=nonce, session=digest(sid), attempts=item["attempts"] + 1)
        session["review"] = item["id"]
        return item["evaluation"], rule, encode(challenge_for(policy.origin, item["evaluation"], nonce))
    return None  # Commit even a failed lookup against the owner's attempt limit.


def decide(policy, data, now, session, sid, challenge, assertion, approved):
    item = data["requests"].get(session.get("review"))
    require(item and item["status"] == "pending" and item.get("session") == digest(sid)
            and item["app"] == session["app"] and item["owner"] == session["owner"])
    evaluation = item["evaluation"]
    rule = policy.match(item["app"], evaluation, now)
    require(item["rule"] == digest(rule) and digest(evaluation) == item["fingerprint"])
    require(encode(challenge_for(policy.origin, evaluation, item["nonce"])) == challenge)
    if approved:
        proof = dict(nonce=item["nonce"], assertion=assertion)
        pin = data["pins"][policy.pin_key(item["app"], item["owner"])]
        verify_proof(policy.origin, evaluation, proof, pin["credential"])
        item.update(status="approved", proof=proof, approval=secrets.token_urlsafe(24))
    else:
        item.update(status="denied")
        del item["code"]
    for key in ("nonce", "session", "evaluation"):
        del item[key]
    del session["review"]
