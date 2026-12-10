# Known SDK Security and Data Flows

These are requirements for the external Known SDK, not claims about shipped
packages or deployed servers. Core cryptography, DNS/HTTPS fetch policy, key
providers, and lifecycle validation remain governed by the
[DNSid threat model](../security/THREAT_MODEL.md) and
[SDK inventory](../security/INVENTORY.md). Known uses public SDK APIs for them.

## Foundry Trust and Threats

The registry credential is supplied by the caller and is never written to
configuration or recovery files. Credential scopes, expiry, and revocation belong
to E4. Organization API keys can affect other identities. Responses must pass
binding, signature, TLS, and log-trust checks before countersigning or completion.
The registry is trusted to allocate domains and sign publication with the entity
key; a compromised registry can misrepresent identities.

| Threat | Required mitigation | Residual / owner |
|---|---|---|
| A compromised host uses the setup credential against other agents | Keep credentials out of configuration and recovery files; reject redirects; public checks use a client without credentials | Organization API keys have broad privileges. Scopes and expiry belong to E4. |
| Registry substitutes an operational key or another tenant's identity | Compare organization and saved identity before mutation; validate prepared signatures; check that signed `ku` matches the provider key before enabling signing | A compromised registry can still misrepresent identities. |
| Concurrent startup, lost responses, or cache expiry creates a second identity | Persist the public key before create; recover with exact bytes; server keeps name ownership beyond cache expiry | Same-key replicas converge. Replicas with different keys get `KEY_MISMATCH`; E6 owns key convergence. |
| An invalid countersignature consumes the shared submission key | Server validates signatures before admission; clients verify accepted history | Server acceptance gate. |
| A crafted name or modified recovery file changes bindings | Digest paths, escape diagnostics, owner-only atomic files, validate schema and bindings; no secrets in recovery files | Same-user or root compromise is out of scope. |

## Foundry Data Flows

- Registry requests carry the organization credential, account name, public JWK,
  replay key, proof signature, and ISSUANCE countersignature. The name is not
  published. Public DNS, JWKS, status, and log requests carry no credentials.
- Owner-only recovery files hold registry/org/name, provider references, public
  keys, identity and domain, proof and submission bytes, outcomes, and publication
  fields. They hold no credentials or private keys. Bindings document retention,
  backups, and the limits of container-local storage.
- `Create` never creates or selects a key; an empty provider returns `KEY_MISSING`.
  Private material stays in the provider. Loading configuration alone creates no keys
  or identities.

Foundry recovery data persists beyond process lifetime. Operators own backup,
retention, and shared/container storage policy under
[Storage and Recovery](04-storage-and-recovery.md). Do not report the absence of
core SDK persistence as the absence of product recovery data.

## Verifier Admission and Observation

[Known Verify](02-verifier.md#security-considerations) adds no account lookup,
telemetry endpoint, or autonomous enrollment. The registration URL is a value
returned to the caller; the SDK does not fetch it or follow its redirect.
Observation runs only through the explicitly supplied callback.

Strict mode rejects missing registration evidence. Optional mode permits
unauthenticated callers, including a caller that omits signatures or claims an
unpublished domain. An unregistered subject is an unauthenticated claim, never
a verified principal. Applications must inspect status before assigning identity
permissions. All established verification failures still propagate unchanged.

Callbacks run on the request critical path, can delay or fail a request, and must
not log raw unvalidated subjects. Services own event retention, rate limiting,
and protection against DNS/log amplification. Do not add an extension-level
negative cache or send events to a vendor service implicitly.

## Dependency and Release Boundary

Follow the [SDK package and release requirements](09-sdk-integration.md).
Preserve license and attribution requirements for extracted source.
