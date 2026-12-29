# How Agent Approval Kit works

An inventory agent asks to reserve three boxes. The inventory service knows
which warehouse, caller and products are allowed. The Kit knows which person
can review that action. Neither a chat response nor a notification is proof
of consent. The inventory service must verify a signature over **this one
reservation** before it acts.

## Who holds what

| Component | Responsibility and private state |
| --- | --- |
| Agent | Requests a permitted workflow and shows the short code. It has no Kit service credential, enrollment channel or passkey. |
| Protected service | Authenticates the caller, validates business rules, freezes the operation and owns its credential pin and one-use ledger. |
| Kit | Authenticates applications, applies its registry, renders exact fields, verifies the owner and coordinates short-lived tasks. Its database is separate from the service. |
| Owner's device | Creates and uses the passkey. The browser can opt in to an encrypted notification, independently of installation. |

One installation is a trusted group, not a multi-tenant isolation boundary.
The Kit must serve honest review pages. WebAuthn verifies the origin, challenge
and user verification, not what the screen actually showed.

## 1. Sign in and enroll without a live request

```mermaid
sequenceDiagram
    actor Owner
    participant Kit
    participant Google
    participant Service
    Owner->>Kit: Open the bookmarked site
    Kit->>Google: Sign in with state, nonce and PKCE
    Google-->>Kit: Authorization code
    alt At least one application already pinned in Kit
        Kit-->>Owner: Unified owner session on the code page
    else First-time setup or adding another application
        opt Multiple applications or adding from the code page
            Owner->>Kit: Select an application to set up
            Kit->>Google: Sign in for the selected application
            Google-->>Kit: Authorization code for the same account
        end
        Kit->>Service: Verified ID token and login challenge
        Service-->>Kit: Registration challenge or existing pin
        opt No existing passkey
            Kit->>Owner: Create a passkey with user verification
            Owner-->>Kit: WebAuthn registration
            Kit->>Google: Confirm identity with a key-bound nonce
            Google-->>Kit: Authorization code for registration
            Kit->>Service: ID token, challenge and registration
            Service-->>Kit: Independently verified public credential
        end
        Kit-->>Owner: Enter a code, add more apps or pair notifications
    end
```

The Kit exchanges each authorization code server-side. Once an owner has at
least one pinned application in the Kit, regular sign-in needs only one Google
round trip and opens the code page directly without calling any consumer
service. Setting up a new application (or synchronizing a pin after Kit
storage recovery) uses the dedicated enrollment channel: for every ID token
sent to the service, both systems check Google's signature, issuer, audience,
verified email, subject, time and nonce. The registration nonce binds the key
to a service-generated challenge, the installation, origin, application,
service and owner. The service verifies WebAuthn itself, pins only the first
credential and never takes a replacement key from a task. The Kit checks the
returned public credential against its own result.

The service may have saved a key even if the reply or the Kit's final write
failed. A **new sign-in** (or selecting that application from the code page),
not a reload of the callback, synchronizes that existing pin. If there is no
pin, the site offers registration again and waits for a user action. Signing in
never authorizes a business operation.

## 2. Review one operation

```mermaid
sequenceDiagram
    participant Agent
    participant Service
    participant Kit
    actor Owner
    Agent->>Service: Explicitly prepare a reservation
    Service->>Kit: Evaluate the frozen operation
    Kit-->>Service: Deny with a requestable hint
    Service->>Kit: Submit the bound access request
    opt Eligible paired browser for owner
        Kit-->>Owner: Attempt generic Web Push alert
    end
    Kit-->>Service: Task and code
    Service-->>Agent: Show code and expiry
    alt Open from notification
        Owner->>Kit: Open one request (directly if signed in, or after one Google sign-in)
        Kit-->>Owner: Show target app and code for comparison
    else Manual
        Owner->>Kit: Enter the code at the trusted origin (matched across ready apps)
    end
    Kit-->>Owner: Target application, exact fields, service, caller fingerprint and expiry
    Owner->>Kit: Deny or sign one approval with that application's passkey
    Service->>Kit: Poll task status
    opt Approved task
        Service->>Kit: Re-evaluate with approval reference
        Kit-->>Service: Current decision and assertion if allowed
        opt Allowed and service verifies proof
            Service->>Service: Consume once and recheck policy
            Service-->>Agent: Result within the approved scope
        end
    end
```

A plain denial creates no task. Submission must echo the denied evaluation.
Only the first committed submission can trigger a delivery attempt, and only
when the target application has a registered pin and the owner has a valid
paired browser. One paired browser per owner serves all of that owner's ready
applications, while notification rate limits stay isolated per application and
owner. The notification carries no code, owner, application, parameters or
authority. Its random locator travels in the encrypted payload, then in a
same-origin fragment removed before the browser posts it. It is not a login
credential. The server checks the currently paired device record, owner,
application pin, policy and pending task again, including after a sign-in
redirect. With an active owner session, opening a notification goes straight
to the review without another Google sign-in; when signed out, one Google
sign-in resumes the review directly without calling the consumer enrollment
endpoint. An opened locator cannot select a second request.

Manual code entry searches across all ready applications belonging to the
signed-in owner under the owner's lookup rate limit, ignoring unregistered
applications and other owners' requests. Every review creates a fresh challenge
over the immutable operation and request identity, displays the target
application and exact fields, and constrains WebAuthn strictly to that
application's pinned passkey. A newer review invalidates an older challenge.
The comparison checkbox is an explicit acknowledgement, not cryptographic proof
that a human read the code. Both paths require a fresh user-verified assertion
verified exclusively against the target application's pinned passkey. The
service uses its own stored key and snapshot. It consumes its record atomically
**before** the side effect and fails closed on ambiguity.

## Standards and boundaries

| Standard | Use here |
| --- | --- |
| [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html) | Single evaluation subset: subject, resource, action, context and decision. |
| [Access Request and Approval Profile](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html) | Experimental draft flow: requestable denial, separate submission, task, re-evaluation. Approval is not a permit. |
| [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396) | RAR-style `authorization_details` with one typed operation. No OAuth authorization grant is issued by the Kit. |
| [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html) and [PKCE](https://www.rfc-editor.org/rfc/rfc7636) | Google authenticates the owner. The Kit is a relying party, not an identity provider. |
| [WebAuthn](https://www.w3.org/TR/webauthn-3/) | Registration, optional pairing and per-request user verification. |
| [Web Push](https://www.rfc-editor.org/rfc/rfc8030), [message encryption](https://www.rfc-editor.org/rfc/rfc8291) and [VAPID](https://www.rfc-editor.org/rfc/rfc8292) | Optional notification transport only. No push-based approval or CIBA flow. |

These are implementation boundaries, not a certification claim. See the
[deployment guide](../deploy/README.md) for privacy limits, diagnostics and
recovery.
