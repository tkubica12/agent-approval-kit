# Agent Approval Kit

Give a trusted backend a way to ask a person for one narrowly scoped exception.
The agent gets a short code, not credentials. The owner visits a bookmarked
site, inspects the exact parameters and confirms with a passkey. The protected
service verifies that signature itself and consumes its own saved request once.

One installation serves one trusted group, with explicit applications, resources
and owners. Use separate deployments and separate storage for separate groups.
This is not a shared SaaS tenant boundary, a notification service or an OAuth server.

## Consumer SDK

Copy `approval_kit/` and `LICENSE` from a pinned commit into the application's
import root (including the Functions ZIP or Docker build context). Install
`requirements-sdk.txt`. No Flask, Azure or database library is required by the SDK.

```python
from approval_kit import Client, Trust

trust = Trust(private_store, origin="https://reviews.example.org",
              audience="inventory", app_id="warehouse", owner="owner",
              client_id=google_client_id, email=owner_email)
client = Client(trust, token=backend_token, resource_type="warehouse", resource_id="east")
options = dict(operation="reserve", purpose="stock")
pending = client.prepare(authenticated_caller, {"sku": "BOX-42", "count": 3}, **options)
# Later, after the user has reviewed the operation:
scope_or_status, expires = client.claim(authenticated_caller, pending["request_id"], **options)
```

Derive `authenticated_caller` from the validated principal, never a tool argument.
`backend_token` is a no-argument callable returning a raw managed identity JWT
or a dedicated local random token. Pass `base_url` only for a fixed internal
route; the public origin remains the WebAuthn boundary. Handle `Busy`, `SlowDown`
and `Unavailable` as non-grants. Only a returned scope with an unexpired integer
deadline is usable. Recheck current policy, resource versions and time immediately
before executing exactly that scope. Consumption precedes execution: failure after
consumption requires a fresh review, not a retry of the side effect.

Implement `read(key)` and atomic `update(key, change, initial)` on the **consumer's
private store**. Pass the current JSON value or `initial` to `change`, roll back
on exceptions, retry conflicts against fresh state, and return only a confirmed
commit. The consumer retains one active snapshot per resource and owner. Never
grant the Kit access to this store. Expose only a dedicated authenticated
enrollment POST endpoint to the Kit, not to the agent. Call
`trust.sync(challenge, id_token, registration=None)` and return its public result.
Choose the trust configuration from your own allowlist. Reject other fields and
oversized payloads, never log tokens, and do not expose this call as a tool.

## Protocol

This is a constrained implementation of [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html)
single evaluations and an **experimental** implementation of the
[Access Request and Approval draft](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html).
No certification or general interoperability is claimed. There is no bulk API,
search, OAuth grant or CIBA flow.

1. `POST /access/v1/evaluation` returns a denial. Only `context.access_request`
   makes that denial requestable. No prompt is created by evaluation.
2. `POST /access/v1/requests` echoes the evaluation plus the denial binding.
   `Idempotency-Key` must be the consumer's random 32-character request ID.
   The Kit returns a task and an eight-character code. Identical retries share it.
3. `GET /access/v1/requests/{id}` returns task state. Even `approved` grants nothing.
4. A new evaluation carries `context.approval`. With a current allow decision,
   the consumer verifies the WebAuthn assertion against its own anchor and original
   snapshot, then conditionally spends that snapshot.

`context.authorization_details` uses [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)
style typed objects: exactly one `{type, parameters}` per request. The type
matches `action.name`. This local profile binds all context, the subject digest,
resource, operation and exact typed parameters, application, audience, owner,
purpose, deadline and request ID to the review nonce, origin and RP ID. The
consumer does not trust display text, a supplied key or a bare approval flag.

## Development

Use Python 3.12 or 3.13. Install `requirements.txt` in an isolated environment
and run `python -m unittest discover -v`. The tests use synthetic inventory
reservations, local SQLite databases, a software authenticator and a local test
issuer. They require no accounts or external requests.

MIT licensed. Portions of the approval, enrollment and browser implementation
are adapted from [Agent Mail Guard](https://github.com/tkubica12/agent-mail-guard).
