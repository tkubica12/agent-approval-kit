# Agent Approval Kit

Give a trusted backend a way to ask a person for one narrowly scoped exception.
The agent gets a short code, not credentials. The owner visits a bookmarked
site, inspects the exact parameters and confirms with a passkey. The protected
service verifies that signature itself and consumes its own saved request once.

One installation serves one trusted group, with explicit applications, resources
and owners. Use separate deployments and separate storage for separate groups.
This is not a shared SaaS tenant boundary or an OAuth server.

[How it works: architecture, standards and both flows](docs/architecture.md)

## Deploy

Use the [deployment guide](deploy/README.md) and [example registry](deploy/registry.example.json)
to provision a dedicated installation for one trust group. A single container
image (`ghcr.io/tkubica12/agent-approval-kit`) supports both **Azure Container
Apps Express** (`deploy/aca-express.bicep` — scale-to-zero, user-assigned
managed identity, private Blob storage protected by an Enforced Network Security
Perimeter and Entra ID JWT authentication) and single-host **Docker and SQLite**
with local tokens. **Azure Functions Flex Consumption** (`deploy/main.bicep`)
remains supported. None of these options needs a message broker, database
server, push service or shared consumer database.

Prebuilt release artifacts are published for tagged releases:

* **Unified container image (GHCR):** `docker pull ghcr.io/tkubica12/agent-approval-kit:<tag>`
  (stable releases also publish `<major>.<minor>` and `latest`). Works for both
  Azure Container Apps Express (`KIT_BLOB_URL`) and local Docker (`KIT_DB=/data/approvals.db`).
* **Azure Functions Flex Consumption ZIP:** download
  `agent-approval-kit-<tag>-flex-py312-linux-x86_64.zip` and `SHA256SUMS.txt`
  from [GitHub Releases](https://github.com/tkubica12/agent-approval-kit/releases),
  verify with `sha256sum -c SHA256SUMS.txt`, and deploy with `--build-remote false`.

Open the configured origin on a trusted device outside the agent's control.
Sign in with the allowlisted Google account. On your first visit, choose an
application if more than one is configured, create a passkey and confirm with
the same Google account. No pending request, setup script or manual key
transfer is needed. Once at least one application has a passkey, future
sign-ins open the code page directly without choosing an application; entering
a code matches across all of your ready applications, and additional
applications can be set up or synced from the same page. Each application
still verifies only its own pinned passkey. The site supports English and
Czech; it requires an up-to-date browser with WebAuthn JSON support.
Entering a code only opens a review. Deny unexpected requests.

On Android, open the site in Chrome and choose **Add to Home screen → Install**
from the menu when offered. The in-page install button appears only when
the browser provides an installation prompt. Installation works independently
of notifications. After the service worker activates, a public starting
screen shows connection progress even on a slow network. Sign-in and review
always require a live connection.

With [optional Web Push](deploy/README.md#optional-web-push), select **Set up
notifications** on the code page, allow notifications and confirm with one of
your passkeys. One paired browser receives generic alerts for all of your ready
applications. Tap a generic alert to open the review directly if signed in (or
after one Google sign-in if signed out), **compare** the displayed code with
the code in your conversation, check the application and operation, then
confirm the match and sign with that application's passkey. No typing is
needed. If an alert is missing or stale, use the original manual code on the
bookmarked site.

## Consumer SDK

Copy `approval_kit/`, [LICENSE](LICENSE) and [requirements-sdk.txt](requirements-sdk.txt)
from the same pinned commit into the application's import root. Include the
package and license in the Functions ZIP or Docker image. Run
`python -m pip install -r requirements-sdk.txt` in the consumer environment.
The SDK does not require Flask, Azure or a database library.

```python
from approval_kit import Client, Trust

trust = Trust(private_store, origin="https://reviews.example.org",
              audience="inventory", app_id="warehouse", owner="owner",
              client_id=google_client_id, email=owner_email)
client = Client(trust, token=backend_token, resource_type="warehouse", resource_id="east")
options = dict(operation="reserve", purpose="stock")
pending = client.prepare(authenticated_caller, {"sku": "BOX-42", "count": 3}, **options)
# Show pending["user_code"] and pending["expires_at"]. Poll later with the saved ID:
scope_or_status, expires = client.claim(authenticated_caller, pending["request_id"], **options)
```

Derive `authenticated_caller` from the validated principal, never a tool argument.
For managed identity, pass a no-argument callable returning the raw JWT as
`backend_token`. For local token authentication, pass the raw token string.
Use `base_url` only for a fixed internal route; the public origin remains the
WebAuthn boundary. If `claim` returns `("pending", None)`, wait at least
`pending["interval"]` seconds before polling again. Treat `Busy`, `SlowDown`
and `Unavailable` as non-grants. Only a returned scope with an unexpired integer
deadline is usable. Recheck current policy, resource versions and time immediately
before executing exactly that scope. Consumption precedes execution: failure after
consumption requires a fresh review, not a retry of the side effect.

Implement `read(key)` and atomic `update(key, change, initial)` on the **consumer's
private store**. Pass the current JSON value or `initial` to `change`, roll back
on exceptions, retry conflicts against fresh state, and return only a confirmed
commit. The consumer retains one active snapshot per resource and owner. Never
grant the Kit access to this store. Expose only a dedicated authenticated
enrollment POST endpoint to the Kit, not to the agent. For sign-in, call
`trust.sync(challenge, id_token)`. When the Kit sends a `registration` object,
pass it to `trust.sync(challenge, id_token, registration)`. Return the public
result as JSON with HTTP 200 on success.
Choose the trust configuration from your own allowlist. Reject other fields and
oversized payloads, never log tokens, and do not expose this call as a tool.
The Kit sends `X-Approval-Owner` as a routing hint, **not** an identity. On
multi-owner endpoints allowlist it after authenticating the Kit and use only
locally configured email, app, origin, audience and owner bindings.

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
3. `GET /access/v1/requests/{id}` authenticates the application and reads one
   committed snapshot. Polling never updates the Kit's record, extends the
   deadline or sends another notification. Even `approved` grants nothing.
4. A new evaluation carries `context.approval`. With a current allow decision,
   the consumer verifies the WebAuthn assertion against its own anchor and original
   snapshot, then conditionally spends that snapshot.

If a response is lost, the same authenticated service can retrieve the proof
again before expiry. Re-evaluation reads a fresh snapshot, checks the current
rule, exact request, approval reference, pinned key and signature, and does not
send a new notification. This is not permission to repeat a side effect: the
consumer's private record can still be consumed only once.

`context.authorization_details` uses [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)
style typed objects: exactly one `{type, parameters}` per request. The type
matches `action.name`. This local profile binds all context, the subject digest,
resource, operation and exact typed parameters, application, audience, owner,
purpose, deadline and request ID to the review nonce, origin and RP ID. The
consumer does not trust display text, a supplied key or a bare approval flag.

## Trust and limits

* Google sign-in uses the code flow, PKCE, state and nonce with `openid email`.
  The allowlisted verified email bootstraps a pinned Google issuer and subject.
  During registration, a fresh Google ID token binds the public credential to
  a consumer-generated challenge and installation, application, audience, owner
  and origin. Both services independently check the registration, Google signature,
  allowed audience and identity. Neither can replace a pin through the web UI.
* The Kit is trusted to show the correct operation and serve the right JavaScript.
  WebAuthn proves user verification at the origin, **not** what a compromised
  page displayed. Protect the site, DNS, deployments and first enrollment.
  A malicious enrollment UI could steer the user toward an unintended key.
  No device attestation or hardware-only guarantee is claimed.
* Only the authenticated backend may propose a typed request for its registered
  resources. It must authorize its own principals and validate values and business
  limits. Send minimal data. Exact parameters are displayed as escaped JSON
  values; do not send secrets, files, large bodies or bearer tokens as parameters.
  Bind larger objects through a digest plus human-reviewable metadata and verify
  them again in the consumer. The caller fingerprint is a digest, not anonymization.
* Requests and OIDC flows expire in five minutes, sessions in ten. The Kit rejects
  expired handles on read and removes expired records on writes. Periodic cleanup
  is controlled by `KIT_CLEANUP_INTERVAL_SECONDS` (default `0` on Azure/Blob so
  stateless containers scale cleanly to zero, `86400` in local SQLite mode;
  03:00 UTC timer on Azure Functions).
  Approval or denial immediately removes the displayed parameters from the Kit's
  record. The SDK replaces an expired snapshot on the next successful `prepare` or
  scrubs it on a matching `claim`. Include idle consumer stores in your retention
  policy. Pins survive cleanup and restarts.
* The Kit allows five review lookups per owner per minute, five successful opens
  per request and twenty new request IDs per application per five minutes.
  The SDK limits each resource and owner within an application to three new
  requests in fifteen minutes and enforces a five-second poll interval.
* This is for small groups. All Kit state shares one bounded transactional
  document; SQLite serializes writers and Blob uses conditional writes with
  conflict retries. Do not grant agents access to either store, sign-in session,
  deployment credentials, authenticator or application identity. Protect backups
  and logs; do not restore stale unconsumed grants. After recovery wait out the
  entire validity window before reopening traffic.

## Development

Use Python 3.12 or 3.13. Install `requirements.txt` in an isolated environment
and run `python -m unittest discover -v`. The tests use synthetic inventory
reservations, local SQLite databases, a software authenticator and a local test
issuer. They require no accounts or external requests.
For one standalone HTTP example, run
`python -m unittest -v tests.test_web.Web.test_http_round_trip_and_replay`.
It starts two temporary loopback WSGI servers, completes first registration
and a signed inventory reservation, checks replay rejection and shuts down.
No test authentication mode exists in the deployed application.
`python -m unittest -v tests.test_push` tests the notification path with a
synthetic receiver, local decryption and a mocked transport. It does not
contact a push provider.

MIT licensed. Portions of the approval, enrollment and browser implementation
are adapted from [Agent Mail Guard](https://github.com/tkubica12/agent-mail-guard).
