# Deployment

For either deployment, register a Google web client. In production, allow only
`https://<your-site>/callback`. Use a stable, lowercase HTTPS origin without
a port, path or trailing slash. An origin change requires new WebAuthn
enrollment. Use the same client ID in the [consumer](../README.md#consumer-sdk)
but keep the client secret only in Kit settings.

## Azure Container Apps Express

[aca-express.bicep](aca-express.bicep) deploys the unified GHCR container image
(`ghcr.io/tkubica12/agent-approval-kit:<tag>`) statelessly to an Azure Container
Apps Express environment (`environmentMode: 'Express'`, no VNet). Use a separate
installation for each trust group and follow the same Entra ID `Kit API`,
reverse enrollment channel and registry setup described below.

The template provisions:

* An Express managed environment and Container App scaling between `0` and `4`
  replicas (`concurrentRequests: '30'`) with an HTTP readiness probe on
  `GET /healthz` (`200 {"status": "ok"}`, `Cache-Control: no-store`, no storage
  or secret access) and `KIT_CLEANUP_INTERVAL_SECONDS=0` so idle replicas scale
  cleanly to zero (expired records are filtered on every read and pruned on
  every write).
* A dedicated user-assigned managed identity (`AZURE_CLIENT_ID`) with Storage
  Blob Data Contributor scoped to the private `approvals` container.
* A private Storage Account (`publicNetworkAccess: 'Disabled'`,
  `allowSharedKeyAccess: false`) associated with an **Enforced** Network
  Security Perimeter whose inbound rule admits managed identities of the
  subscription.
* Secrets (`KIT_CONFIG`, and optionally direct `KIT_GOOGLE_CLIENT_SECRET` /
  `KIT_VAPID_PRIVATE_KEY`) supplied via Container Apps `secretRef` environment
  variables without Secret volumes, **or** loaded directly at runtime from Azure
  Key Vault via Managed Identity (`KIT_KEY_VAULT_URL` + secret names).

Create a private parameters file with `name`, `image` (pin an immutable release
tag such as `ghcr.io/tkubica12/agent-approval-kit:v1.0.0`), `registry` (an
object, not JSON text), either direct `googleClientId` / `googleClientSecret`
or Key Vault parameters (`keyVaultUrl`, `googleClientIdSecretName`,
`googleClientSecretName`), and optional `origin` / Web Push parameters:

```sh
az deployment group create --subscription "$subscription" --resource-group "$group" \
  --template-file deploy/aca-express.bicep --parameters "@$privateParameters" \
  --query properties.outputs
```

Use the returned `enrollmentPrincipalId` to allowlist the Kit identity on each
consumer enrollment endpoint.

### Optional Key Vault secrets with Enforced NSP

To avoid granting a CI/CD OIDC deployment identity read access to secrets (and
without enabling ARM `enabledForTemplateDeployment`), associate a private Azure
Key Vault (`publicNetworkAccess: 'Disabled'`, `enableRbacAuthorization: true`)
with an **Enforced** Network Security Perimeter whose inbound rule admits
managed identities of the subscription, and assign `Key Vault Secrets User`
solely to the Kit user-assigned managed identity (`enrollmentPrincipalId`).
Pass `keyVaultUrl` (`KIT_KEY_VAULT_URL`, `https://<vault>.vault.azure.net/`)
together with `googleClientIdSecretName` (`KIT_GOOGLE_CLIENT_ID_SECRET_NAME`),
`googleClientSecretName` (`KIT_GOOGLE_CLIENT_SECRET_NAME`) and, when Web Push
is enabled (`vapidSubject` and `pushOrigins` both set),
`vapidPrivateKeySecretName` (`KIT_VAPID_PRIVATE_KEY_SECRET_NAME`). At startup
the Kit acquires a token for `https://vault.azure.net/.default` using
`AZURE_CLIENT_ID` and reads those secrets directly over HTTPS without redirects
or ambient proxies. `KIT_KEY_VAULT_URL` is accepted only in Azure/Blob mode
(`KIT_BLOB_URL`), never with local SQLite (`KIT_DB`). Direct environment
variables (`KIT_GOOGLE_CLIENT_ID`, `KIT_GOOGLE_CLIENT_SECRET`,
`KIT_VAPID_PRIVATE_KEY`) continue to work unchanged and take precedence when
set.

ACA Express does not currently support custom domains natively. Leave `origin`
empty to use the default Container App HTTPS FQDN, or place your own HTTPS
reverse proxy / Azure Front Door in front of the Container App and set `origin`
to that public HTTPS origin (without a trailing slash).

## Azure Functions Flex Consumption

Use a separate installation for each trust group. The template creates a
Linux Python 3.12 Flex plan and app, a dedicated storage account with anonymous
access and shared keys disabled, private `releases` and `approvals` containers,
and a system-assigned identity with Storage Blob Data Owner on that account
for Functions host storage. Do not reuse this account for consumer data.
The endpoints use HTTPS and identity-based access, not a VNet private endpoint.
For isolated networks add network integration and DNS before deployment.

1. Create a dedicated single-tenant **Kit API** registration accepting v2
   access tokens. Give the protected service a managed identity. Set
   `entra.tenant_id` to the tenant, `entra.audience` to the Kit API application
   ID, `entra.client_id` to the calling identity's client ID and `entra.object_id`
   to its service principal object ID. Use lowercase GUIDs. The backend requests
   `api://<Kit API ID>/.default` with managed identity, passing a callable such
   as `lambda: identity.get_token(scope).token` to `Client`. Use a unique
   managed identity per application. No Graph or management permissions are
   needed. The API checks signature, fixed tenant issuer, v2 audience, `azp`
   and `oid`; delegated tokens are not accepted.
2. Configure the reverse channel independently. `enrollment_url` points only
   to the protected service's dedicated HTTPS enrollment endpoint.
   `enrollment_resource` is its application ID or `api://<application ID>`.
   Allowlist the **Kit** managed identity only for this endpoint. Verify its
   access token with the consumer's own tenant, audience and caller checks.
   Never allow this identity to execute business operations.
3. Copy [the registry](registry.example.json) outside the checkout and replace
   every sample identifier, email and endpoint. Use a unique email for each
   `users` alias. Assign one owner to each `(app, resource type, resource id)`
   and specify only allowed operations. `audience` outside `entra` is the
   logical service ID, not an OAuth audience. Application, audience, owner, resource,
   operation, purpose and field IDs use `[A-Za-z0-9][A-Za-z0-9_.-]{0,79}`.
   A field is `str`, `bool` or `int`; append `?` to allow JSON null. No missing
   or extra keys are accepted. Strings are limited to 2,048 characters without
   control or format characters, integers to the exact JavaScript integer range,
   and HTTP bodies to 32 KiB. Both title translations are required. Optional
   `labels` translate field names, never values. Keep the registry small enough
   for an app setting. Set `operations` to `{}` for enrollment only.
4. Create a private ARM parameters file with `name`, `origin`, `googleClientId`,
   `googleClientSecret` (prefer a Key Vault parameter reference) and `registry`
   (an object, not JSON text). Keep all values out of source, build logs and
   the ZIP. The template stores the Google secret as a protected app setting;
   restrict app configuration readers. Use the same name and resource group
   on repeat deployments. Run the following from the repository root with an
   explicitly selected subscription, existing resource group and approved Python
   feed. Provisioning requires permission to assign the scoped storage role.

```powershell
az deployment group create --subscription $subscription --resource-group $group `
  --template-file deploy\main.bicep --parameters "@$privateParameters" `
  --query properties.outputs
```

Use the returned `enrollmentPrincipalId` to complete the consumer allowlist.
Wait for the storage role to propagate before deploying the code. Set `$name`
to the Function App name from the parameters file.

```powershell
python deploy\package.py
az functionapp deployment source config-zip --subscription $subscription `
  --resource-group $group --name $name --src dist\approval-kit.zip --build-remote false
```

The ZIP builder resolves binary wheels for CPython 3.12 Linux x86-64 and
includes only runtime sources, dependencies and license. Use a Linux-compatible
Python environment and archive the verified ZIP and its SHA-256 for exact
redeployment. Direct dependencies are pinned; transitive resolution may change
between builds. Prebuilt Flex Consumption packages
(`agent-approval-kit-<tag>-flex-py312-linux-x86_64.zip`) and `SHA256SUMS.txt`
are published with [GitHub Releases](https://github.com/tkubica12/agent-approval-kit/releases);
verify the download with `sha256sum -c SHA256SUMS.txt` before deploying with
`--build-remote false`.
See [Functions infrastructure guidance](https://learn.microsoft.com/azure/azure-functions/functions-infrastructure-as-code).

For an existing Flex app set `KIT_ORIGIN`, `KIT_GOOGLE_CLIENT_ID`,
`KIT_GOOGLE_CLIENT_SECRET`, `KIT_BLOB_URL` (container URL without trailing slash)
and `KIT_CONFIG` (serialized registry). Disable the Functions homepage and
preserve the root HTTP route. Do not set `KIT_DB` on Azure. Missing settings
fail closed. Keep callback query strings, cookies, request bodies and
Authorization headers out of platform, proxy and application logs.

## Docker and SQLite

Copy the [example registry](registry.example.json) outside the checkout and
set your identifiers, email and enrollment URL. Make **two replacements per
application**: replace `entra` with `token_sha256` (lowercase SHA-256 hex of
the raw backend token), and replace `enrollment_resource` with
`enrollment_token` (a different raw secret).

Generate independent values using `secrets.token_urlsafe(32)` in
a trusted provisioning environment, never in an agent. The consumer sends
the first token and verifies the second. Do not share credentials across
applications. Only the Kit mounts its `/data` volume. Run one instance.

Keep an environment file outside the checkout with `KIT_DB=/data/approvals.db`,
`KIT_ORIGIN`, `KIT_GOOGLE_CLIENT_ID`, `KIT_GOOGLE_CLIENT_SECRET` and compact
single-line `KIT_CONFIG`. The unified image does not hardcode `KIT_DB` so the
same image can run on Azure with `KIT_BLOB_URL`; set `KIT_DB` explicitly for
local SQLite runs. Use HTTPS at the proxy, preserve the request Origin and
disable caching. For local development only, use `http://localhost:8080` with
`http://localhost:8080/callback`. Server-to-server HTTP is only for loopback or
isolated single-label container hosts with explicit ports. Do not expose that
network to the agent.

Pull a published container image from GHCR (stable tags also publish
`<major>.<minor>` and `latest`):

```sh
docker pull ghcr.io/tkubica12/agent-approval-kit:<tag>
```

Or build locally with a pip configuration for your approved feed:

```powershell
docker build --secret "id=pip_config,src=$pipConfig" -t approval-kit .
docker run --rm --env-file $privateEnv -e KIT_DB=/data/approvals.db -p 127.0.0.1:8080:8080 `
  --mount source=approval-data,target=/data approval-kit
```

The build secret is not baked into the image. Optional runtime settings:
`KIT_BIND` (default `0.0.0.0`), `KIT_PORT` or `PORT` (default `8080`), and
`KIT_CLEANUP_INTERVAL_SECONDS` (default `86400` for SQLite, `0` for Blob).
`GET /healthz` returns `200 {"status": "ok"}` with `Cache-Control: no-store`.
For a native single-host run, install `requirements-local.txt`, set the same
environment plus an absolute `KIT_DB` path and run `python -m kit` on an
isolated host. Waitress listens on port 8080 on all interfaces.

## Optional Web Push

The HTTPS site is installable independently of push. Serve `/`, `/manifest.webmanifest`,
`/icon-192.png`, `/icon-512.png`, `/open` and `/sw.js` on the same public
origin. Keep all HTML, session and approval responses uncached. The site
registers the service worker on the sign-in and code pages independently of
notification permission. Once active, it generates a public starting screen
for top-level, query-free navigations to `/` and `/open` only. It never stores
server responses or sign-in state. [Chrome decides](https://web.dev/articles/install-criteria)
when to offer an installation prompt based on HTTPS, the manifest, prior
installation and user engagement. The browser menu may also offer a shortcut.

Omit all three settings for manual codes only. To enable pairing:

| App setting | Value |
| --- | --- |
| `KIT_VAPID_PRIVATE_KEY` | A dedicated, stable P-256 private scalar, 32 raw bytes encoded as 43 unpadded base64url characters. Generate it offline with a trusted key tool. Use a managed identity Key Vault reference on Azure. Never place it in source, deployment outputs, logs or the image. |
| `KIT_VAPID_SUBJECT` | An operator contact such as `mailto:security@example.org` or an HTTPS origin without a path. This is shared with the push provider. |
| `KIT_PUSH_ORIGINS` | For Android Chrome: `https://fcm.googleapis.com`. A comma-separated subset of this origin, `https://updates.push.services.mozilla.com` and `https://web.push.apple.com` is supported. No ports, redirects, custom hosts or wildcard domains. |

`deploy/main.bicep` accepts `vapidKeyReference` (an App Service Key Vault
reference, **not the key**), `vapidSubject` and `pushOrigins`.
`deploy/aca-express.bicep` accepts either direct `vapidPrivateKey` (stored as a
Container App secret and passed via `secretRef` to `KIT_VAPID_PRIVATE_KEY`) or
`keyVaultUrl` + `vapidPrivateKeySecretName` (loaded at runtime via Managed
Identity), together with `vapidSubject` and `pushOrigins`. Grant the Functions
or Container App identity read access to that dedicated secret only. Validate
delivery separately; browser and provider support varies.
Invalid settings disable notifications, never the manual review requirement.

One browser per owner can be paired for up to 90 days and receives generic
alerts for all of that owner's ready applications. A push subscription endpoint
cannot be shared across different owners. Pairing requires a signed-in owner
with at least one ready application, browser permission and a fresh assertion
from one of the owner's registered passkeys. The Kit stores the sensitive
subscription and its verifying pin binding in private state. Revoke it from
the code page, even on a different device. Sign-out alone does not revoke it.
Disable the browser permission separately if needed. Revoke before changing
the VAPID key or moving to another browser; remove the old browser
subscription through site settings before pairing with the new key.

The provider sees routing and timing metadata. The lock screen can reveal that
a review exists. Only a generic message is shown. The encrypted locator expires
with the task; already dispatched alerts cannot be recalled. The Kit attempts
delivery at most once per new task and at most five times per app and owner in
five minutes. An interrupted send, throttling or provider outage may lose an
alert. HTTP 404/410 retires the subscription. Never retry an operation just to
get a notification. Use the same code manually.

## Diagnosing sign-in

The Kit writes one-line JSON events at WARNING. Route `FunctionAppLogs` to
a protected Log Analytics workspace, or capture the WSGI process logs. The
template does not provision a monitoring service. Do not enable unrestricted
request logging or collect callback URLs. Restrict readers and retention.

Use the **diagnostic ID** shown on a failure, never the callback URL. The
random ID connects the Google round trips, app calls, the local commit and
the response page. It travels to the authenticated enrollment endpoint in
`X-Approval-Diagnostic-Id` only. It is separate from authentication state and
must never authorize a request. A lost cookie can break correlation.

```kusto
FunctionAppLogs
| where TimeGenerated > ago(1h) and Message contains "approval.enrollment"
| extend e = parse_json(Message)
| where e.diagnostic_id == "<diagnostic ID>"
| project TimeGenerated, e.component, e.stage, e.outcome, e.http_status, e.duration_ms
| order by TimeGenerated asc
```

`login_sync` and `register_sync` describe the remote response, not a grant.
`http_status` is zero when no remote response exists or the step is internal.
`timeout`, `transport` and `http_error` distinguish transport failures from
HTTP responses. `identity` includes ID token and signing-key verification.
`save` means the Kit committed its session. `register_callback` reports the
redirect and `page` the server response, not delivery to a device. If a
confirmation is uncertain, start a fresh sign-in. Never replay a callback,
reset a pin automatically or rely on logs as evidence of approval.

## Diagnosing task polling

Keep the consumer and Kit clocks synchronized. If an initial evaluation
arrives up to one second before its five-minute window opens, the Kit waits
once before accessing storage. It then applies the same strict time check.
The wait does not change the submitted deadline or repeat the request.

Each authenticated status GET reads a fresh committed installation snapshot
without a SQLite write transaction or Blob upload. A concurrent review may
still be pending in that snapshot. Poll again at the advertised interval.
Missing, expired and other applications' tasks return the same rejection;
they never become an approval. The consumer's independent polling backoff,
re-evaluation and one-use ledger still apply.

Each process caches only the configured tenant's public signing key set for
up to five minutes. It verifies the token and application ACL on every call.
Unknown key IDs can trigger a refresh after a five-second cooldown. A failed
refresh does not authorize a token using an expired key set. Key discovery
uses a two-second socket timeout. Read-only Blob snapshots use a two-second
connect and three-second read timeout with no storage pipeline retry backoff. These
are per-operation limits, not an end-to-end deadline.

With the same `FunctionAppLogs` destination, inspect aggregate WARNING events
without collecting task IDs, codes, URLs, identities or payloads:

```kusto
FunctionAppLogs
| where TimeGenerated > ago(1h) and Message contains "approval.poll"
| extend e = parse_json(Message)
| where e.event == "approval.poll" and e.component == "kit"
| summarize calls=count(), p95_ms=percentile(tolong(e.duration_ms), 95),
            max_ms=max(tolong(e.duration_ms))
  by bin(TimeGenerated, 5m), stage=tostring(e.stage),
     outcome=tostring(e.outcome), status=toint(e.http_status)
```

`entry` marks the start of the Functions HTTP handler, before authentication.
`auth` includes key discovery (`keys_unavailable` on connection failure);
`read` includes storage authentication and snapshot decoding. Both use
status zero for internal work. `total` measures the API route and `handler`
the enclosing Functions invocation including the WSGI bridge. These timings
overlap; do not add them. Neither measures cold start, queueing before Python
or delivery back to the consumer. A consumer-side error alone cannot identify
the failing phase or establish what HTTP status the Kit returned.

## Diagnosing re-evaluation and app launch

Use the same aggregation with `approval.evaluate` or `approval.navigation`
in both event filters. Neither event includes a task, account or session
identifier. Keep raw HTTP access logging disabled.

* `approval.evaluate`: `auth` and `handler` cover both initial and subsequent
  evaluations. After an authenticated request presents an approval, the Kit
  times `reevaluate_read` (one committed snapshot), `reevaluate_check`
  (policy, binding and pin), `reevaluate_proof` (WebAuthn and final expiry)
  and `reevaluate_total`. A successful HTTP response may contain a denial:
  check the total outcome, not just the status. No proof is cached.
* `approval.navigation`: `home` measures the server-rendered page even without
  a cookie; `open` measures the notification landing GET when it reaches the
  server and `resolve` the POST. The active worker can serve the public
  landing page locally, so a notification may produce only `resolve`. The
  landing page and signed-out home need no storage.
  Restoring a session reads a snapshot. Opening a review still atomically
  consumes the notification locator and creates a fresh challenge.
* During synchronization `sync_identity` measures acquisition of the managed
  identity token, outside `login_sync` and `register_sync`. `sync_headers`
  measures the call through receipt of HTTP headers, including connection and
  upstream processing. `sync_body` measures reading and decoding the reply.
  These anonymous timings do not identify an individual request or separate
  DNS, TLS, platform queueing and remote execution.

These server timings start inside the Python handler, not when the person
taps an icon. They cannot measure browser startup, network transit, platform
queueing or process initialization. No HTML or approval state is cached for
offline launch.

## Checking launch behavior

After the worker activates, the icon first displays a local connection status
and navigates once to `/?launch` for the live page. A notification removes the
fragment before submitting its locator once to `/open`. The worker does not
handle the live page, POSTs, sign-in callbacks or APIs. After two seconds the
starting screen offers connection guidance. If the browser reports it is
offline, the screen asks the user to reconnect instead of sending or queuing
anything. Returning online does not replay a request. First visits, disabled
workers and the time before the browser starts the worker still depend on
the browser and network. A connection failure during navigation can still
produce the browser's own network error.

With Python Playwright and Chromium available in the test environment, run
`python -m tests.browser_launch` from the repository root. It uses an isolated
mobile viewport and loopback server to hold the next response, measure first
contentful paint, and check offline behavior and single submission. No real
account, notification delivery or hosted instance is involved.

## Operations

Verify a fresh sign-in and registration, denial, one-time approval and replay
rejection with synthetic data before enabling real operations. Keep the website
bookmarked. To pause new reviews, disable operations in the registry and
consumer. To close the installation, disable the protected service's exception
path first, then stop the Kit and revoke channel access. Do not treat a UI
outage as revocation. Pin recovery is deliberately administrative: stop traffic,
revoke access, wait for outstanding requests to expire, verify the owner out of
band and reprovision a fresh trust binding in **both** systems. Owners cannot
replace a pinned key through the web interface.
