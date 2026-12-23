# Deployment

## Azure Functions Flex Consumption

Use a separate installation for each trust group. The template creates a
Linux Python 3.12 Flex plan and app, a dedicated storage account with anonymous
access and shared keys disabled, private `releases` and `approvals` containers,
and a system-assigned identity with Storage Blob Data Owner on that account
for Functions host storage. Do not reuse this account for consumer data.
The endpoints use HTTPS and identity-based access, not a VNet private endpoint.
For isolated networks add network integration and DNS before deployment.

1. Register a Google web client. Allow only `https://<your-site>/callback`.
   Use the same client ID in the consumer, but keep the client secret only
   in Kit settings. Register a stable public origin, lowercase and without
   a trailing slash. An origin change requires new WebAuthn enrollment.
2. Create a dedicated single-tenant **Kit API** registration accepting v2
   access tokens. Give the protected service a managed identity. Set
   `entra.tenant_id` to the tenant, `entra.audience` to the Kit API application
   ID, `entra.client_id` to the calling identity's client ID and `entra.object_id`
   to its service principal object ID. Use lowercase GUIDs. The backend requests
   `api://<Kit API ID>/.default` with managed identity, passing a callable such
   as `lambda: identity.get_token(scope).token` to `Client`. Use a unique
   managed identity per application. No Graph or management permissions are
   needed. The API checks signature, fixed tenant issuer, v2 audience, `azp`
   and `oid`; delegated tokens are not accepted.
3. Configure the reverse channel independently. `enrollment_url` points only
   to the protected service's dedicated HTTPS enrollment endpoint.
   `enrollment_resource` is its application ID or `api://<application ID>`.
   Allowlist the **Kit** managed identity only for this endpoint. Verify its
   access token with the consumer's own tenant, audience and caller checks.
   Never allow this identity to execute business operations.
4. Copy [the registry](registry.example.json) outside the checkout and replace
   every sample identifier and email. Keep each `users` alias unique, assign
   exactly one owner to each `(app, resource type, resource id)` and specify
   only allowed operations. `audience` outside `entra` is the logical target
   service ID, not an OAuth audience. Application, audience, owner, resource,
   operation, purpose and field IDs use `[A-Za-z0-9][A-Za-z0-9_.-]{0,79}`.
   A field is `str`, `bool` or `int`; append `?` to allow JSON null. No missing
   or extra keys are accepted. Strings are limited to 2,048 characters without
   control or format characters, integers to the exact JavaScript integer range,
   and HTTP bodies to 32 KiB. Both title translations are required. Optional
   `labels` translate field names, never values. Keep the registry small enough
   for an app setting. Set `operations` to `{}` for enrollment only.
5. Create a private ARM parameters file with `name`, `origin`, `googleClientId`,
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
python deploy\package.py
az functionapp deployment source config-zip --subscription $subscription `
  --resource-group $group --name $name --src dist\approval-kit.zip --build-remote false
```

Wait for role propagation before deploying code. Use the returned
`enrollmentPrincipalId` to complete the consumer allowlist. The ZIP builder
resolves binary wheels for CPython 3.12 Linux x86-64 and includes only runtime
sources, dependencies and license. Use a Linux-compatible Python environment
and archive the verified ZIP and its SHA-256 for exact redeployment. Direct
dependencies are pinned; transitive resolution may change between builds.
See [Functions infrastructure guidance](https://learn.microsoft.com/azure/azure-functions/functions-infrastructure-as-code).

For an existing Flex app set `KIT_ORIGIN`, `KIT_GOOGLE_CLIENT_ID`,
`KIT_GOOGLE_CLIENT_SECRET`, `KIT_BLOB_URL` (container URL without trailing slash)
and `KIT_CONFIG` (serialized registry). Disable the Functions homepage and
preserve the root HTTP route. Do not set `KIT_DB` on Azure. Missing settings
fail closed. Keep callback query strings, cookies, request bodies and
Authorization headers out of platform, proxy and application logs.

## Docker and SQLite

Use the same registry with **two replacements per application**: replace
`entra` with `token_sha256` (lowercase SHA-256 hex of the raw backend token),
and replace `enrollment_resource` with `enrollment_token` (different raw
secret). Generate independent values using `secrets.token_urlsafe(32)` in
a trusted provisioning environment, never in an agent. The consumer sends
the first token and verifies the second. Do not share credentials across
applications. Only the Kit mounts its `/data` volume. Run one instance.

Keep an environment file outside the checkout with `KIT_ORIGIN`,
`KIT_GOOGLE_CLIENT_ID`, `KIT_GOOGLE_CLIENT_SECRET` and compact single-line
`KIT_CONFIG`. The image sets `KIT_DB=/data/approvals.db`. Use HTTPS at the
proxy, preserve the request Origin and disable caching. For local development
only, `http://localhost:8080` is supported with an exact Google callback.
Server-to-server HTTP is only for loopback or isolated single-label container
hosts with explicit ports. Do not expose that network to the agent.

```powershell
docker build --secret "id=pip_config,src=$pipConfig" -t approval-kit .
docker run --rm --env-file $privateEnv -p 127.0.0.1:8080:8080 `
  --mount source=approval-data,target=/data approval-kit
```

Use a pip configuration for your approved feed. The build secret is not baked
into the image. For a native single-host run, install `requirements-local.txt`,
set the same environment plus an absolute `KIT_DB` path and run `python -m kit`
on an isolated host. Waitress listens on port 8080 on all interfaces.

## Operations

Verify a fresh sign-in and registration, denial, one-time approval and replay
rejection with synthetic data before enabling real operations. Keep the website
bookmarked. To pause new reviews, disable operations in the registry and
consumer. To close the installation, disable the protected service's exception
path first, then stop the Kit and revoke channel access. Do not treat a UI
outage as revocation. Pin recovery is deliberately administrative: stop traffic,
revoke access, wait for outstanding requests to expire, verify the owner out of
band and reprovision a fresh trust binding in **both** systems. No self-service
key replacement or migration endpoint exists.
