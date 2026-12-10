# Known Foundry Create

> **Product profile.** Known Foundry is Identity Digital's hosted agent-identity
> product. `create(name)` works only against the Identity Digital registry with
> Foundry named create enabled. It is not part of the DNSid protocol, and other
> registries do not implement it. Use the low-level
> [registry APIs](../sdk-design/05-transport-and-registry.md) for any other registry.

Shared SDK design for the Known Foundry `create(name)` call and the identity handle
it returns. Owner: [E5](https://github.com/Identity-Digital/known-foundry/issues/5)
([design issue #49](https://github.com/Identity-Digital/known-foundry/issues/49)).
It builds on [core](../sdk-design/01-core-identity-manager.md), [registry](../sdk-design/05-transport-and-registry.md),
[log binding](../sdk-design/11-c2sp-tlog-binding.md), and [configuration](../sdk-design/12-configuration-loading.md).
It does not change protocol wire rules, ordinary registration, or counterparty acceptance.

Assumptions about server behavior are recorded in the
[server requirements](07-server-requirements.md).

## Scope and Ownership

Foundry create uses the named caller-key Live/pool path from
[E2](https://github.com/Identity-Digital/known-foundry/issues/2). The adapter sends
`tier="live"`, `managed=true`, `name`, and `public_key` through `RegisterLiveAgent`.
The server selects the domain. The SDK never selects, buys, or guesses a domain, and
never falls back to sandbox registration.

| Owner | Responsibility |
|---|---|
| SDK (E5) | Provider wiring, durable recovery state, registry/proof/issuance adapters, bounded retries, typed errors, public readiness checks, CLI. |
| Operator | Supplies the operational key, created before `Create` runs. Supplies credentials and configuration. |
| Server (E2) | Authentication, authorization, quotas, name ownership, domain allocation, durable workflow recovery. |
| E6 | Key providers, provisioning, and key convergence across replicas. |
| E7 / E8 | Rotation; revoke, retire, and terminal serving. |

Low-level registry and signing APIs stay available.

## Module Placement

The external Known SDK owns the Foundry facade, handle, store, configuration,
and errors. It composes public DNSid APIs under [Known configuration](03-configuration.md)
and the [package-boundary rules](09-sdk-integration.md#package-boundaries).
It must not re-export generic APIs under Foundry names.

## Public Workflow

Names are language-neutral; each binding uses its native spelling, context, and
cancellation conventions.

```
Create(name: string) -> FoundryIdentity

TYPE FoundryIdentity
  domain: string                 // immutable assigned domain
  state?: AgentStatus.state      // last public protocol observation; absent until observed
  registryStatus?: string        // last control-plane observation
  Active() -> FoundryIdentity
  Sign(data: bytes) -> bytes
  IdentityManager() -> IdentityManager
END
```

The configured facade loads [Known configuration](03-configuration.md),
so an application needs one import and one `create(name)` call. Explicit dependency
injection uses the same implementation.

`Create` validates configuration, resolves the organization, obtains the signing key,
creates or reopens one server identity, and durably records its ID and domain. It
does not wait for protocol `ACTIVE`. If the server accepted the operation but no
domain is known yet, `Create` returns a resumable error with the known facts.

`Active` completes the required proof and issuance, then waits for the public checks
in [Durable Setup](#durable-setup). Each call makes a new public observation. Registry
`READY`, `VERIFIED`, or workflow completion alone does not satisfy `Active`. `state`
holds only a real public observation, never a value mapped from `registryStatus`.

The SDK starts no background task. If the process stops after `Create`, the server
can wait for the customer countersignature. Callers normally call `Active` directly
after `Create`. Cancellation keeps progress and never cancels the server identity.

### Signing

The handle owns the application-signing controller and supplies the public
[core signing-pause contract](../sdk-design/01-core-identity-manager.md#managed-rotation-recovery-contract).
`Sign` and the manager returned by `IdentityManager()` use the same controller, so
profile helpers (JWT, HTTP message signatures, Web Bot Auth) follow the same rules.
`Sign` signs raw bytes through the provider and adds no new format.

`IdentityManager()` builds the manager with the normal core constructor from the
saved domain, GI, and publication configuration. Until the publication
configuration is saved (step 5 of [Durable Setup](#durable-setup)),
`IdentityManager()` returns `SigningPaused` and builds nothing. Core keeps its
construction rules; the handle never passes placeholder values. Later calls
return the same manager.

Signing is paused:

- until `Active` verifies the identity, or `Create` reopens a `complete` operation
  whose provider key matches the saved current key binding and whose saved state
  records no terminal state or pause;
- during rotation, as defined in core;
- after an observation finds a terminal state or a key-binding mismatch.

While paused, signing returns a typed `SigningPaused` error. The key check compares
against the public key recorded when signing was enabled; it does not add a provider
or network call per signature. The pause protects the application from producing
signatures that verifiers reject. It is not a security boundary: code with access to
the provider can sign directly.

Reopening a `complete` operation after a restart enables signing without a network
check, so a restart does not depend on DNS or log availability. Call `Active` to
refresh the public observation. A refresh that finds a terminal state or mismatch
saves it (`registryStatus`, `signingPaused`) and pauses signing, so a restart stays
paused. Only a later `Active` that verifies the identity again clears a mismatch
pause; a terminal state is never cleared.

With saved state, repeated `Create` calls reopen the same identity, including after
rotation, without another issuance. A replica without saved state after rotation
derives a new `registrationKey` from its current key, and the server returns the
existing identity (pending E2 confirmation in [08](08-open-questions.md#known-foundry-create)).
It recovers the earlier ISSUANCE under [Issuance Recovery](#issuance-recovery). `Create`
never replaces a terminal identity.

### Name Normalization

Names are exact, case-sensitive Unicode strings: nonempty, valid Unicode scalar
values, at most 255 scalar values. This matches
[server PR #3150](https://github.com/Identity-Digital/dnsid/pull/3150). Do not trim,
normalize, or re-case names before hashing, storage, transmission, or comparison.
`agent`, `Agent`, and `agent ` are distinct; NFC and decomposed spellings are distinct.

Names are account handles, not domains, and are not published. Use digests or safe
encodings for storage keys and escape names in diagnostics. Any further name policy
needs an agreed server rule and shared vectors.

## Configuration and Trust

`KnownConfig.foundry` holds the optional `organizationId` and `governanceId`
expectations ([configuration](03-configuration.md#loaded-configuration)). `Create` reads the
organization ID and GI from authenticated onboarding
([05](../sdk-design/05-transport-and-registry.md#account-binding-discovery)) and compares them
with configured and saved values before any mutation: the organization ID
byte-exact, and the GI as a normalized domain under 05. Never select named
state by name alone across organizations. A credential for a different organization
fails before creation.

The entity key comes from `publicationConfig.ekUrl`. The Foundry facade does not
accept ordinary `domain`, `rootDomain`, or `governanceDomain` selectors.

Log trust requires explicit `logTrust` or an injected `LogRegistry`. Checkpoint stores
follow [12](../sdk-design/12-configuration-loading.md#construction). All SDK networking uses the
loaded transport settings. Public checks use a separate client without credentials;
registry credentials never reach DNS, public JWKS, status, or log hosts, or redirects.

The registry is trusted to allocate the domain and to sign publication with the
entity key. Before completion, `Active` verifies that signed `ku` serves the
provider's RFC 7638 thumbprint, or a successor authorized by verified lifecycle
history. Public readiness uses a fresh, isolated verification and does not change
application `trustedEntities` or `VerifyDomain` policy.

### Server Compatibility and Enablement

Foundry requires the `v1` [management API](../sdk-design/05-transport-and-registry.md#management-apis).
A `v2` selection, including on an injected client, returns `UnsupportedRegistry`
before onboarding, key provisioning, or registration.

If the onboarding read in step 1 returns 404 or 405, or a response without `org_id`
or `ek.status`, `Create` returns `UnsupportedRegistry` before any mutation. A response
without `governance_domain` or `gi` is an organization that has not started governance
onboarding: it is not ready ([05](../sdk-design/05-transport-and-registry.md#account-binding-discovery)),
and `Create` returns the resumable not-ready error before any mutation. This rejects registries
that are not Identity Digital. It does not detect an Identity Digital server
without Foundry named create.

There is no other runtime capability check. A released Foundry adapter targets a server
contract that has passed
[server acceptance](07-server-requirements.md#acceptance-checks).
Record the supported server revision with each SDK release. Do not enable creation
against the ordinary 24-hour replay-cache contract. If E2/E5 agree a version or
capability negotiation, unsupported servers must fail before mutation. Replacement
and E7 rotation hosting have separate gates.

## Durable Setup

`Create` does steps 1–3. `Active` does steps 4–8. Each step persists progress before
the next mutation. Each call uses one finite deadline. State and locking follow
[Storage and Recovery](04-storage-and-recovery.md).

1. Validate the name, configuration, provider, and algorithm. Read onboarding.
   Lock, load, and validate named state.
2. Obtain the signing key. If the provider's `ListKeyIds()` is empty, return
   `KEY_MISSING`. `Create` never generates, provisions, or selects a key; key
   provisioning and replica convergence stay with E6
   ([open decision](08-open-questions.md#known-foundry-create)). The Live adapter requires Ed25519. Persist
   bindings, creation intent, provider reference, and the provider's public JWK (the
   creation key) before creation.
3. Creation is unresolved until both the ID and the domain are saved. If it is
   unresolved, derive `registrationKey`, rebuild the identical
   request, and call `RegisterLiveAgent` with `registrationKey` as the
   `Idempotency-Key` header. Validate `requestId` and any challenge
   against the sent request. Take the domain from the validated challenge, or from
   the response `domain` field on a challenge-free replay
   ([05](../sdk-design/05-transport-and-registry.md#live-provisioning-types)). Persist ID, domain,
   and proof facts. If no domain is known, persist the ID and status and return the
   resumable error; the next call replays the same request. Once the ID and domain
   are saved, use authenticated reads, not another create.
4. If the server requires a proof challenge, use `SubmitLiveProof` and
   `ReissueLiveProof` with the saved `requestId`. Persist the exact challenge and
   signature before submission. Sign the decoded `challengeMessage` bytes unchanged.
   Reissue only after the challenge expires, on the same operation and key. If a
   submitted proof's outcome is unknown and the registry still waits for proof
   after expiry, request a reissue: the server refuses a used challenge (HTTP 409),
   and the SDK then waits for the registry status. A successful reissue replaces
   the saved challenge and signature.
5. Wait for `VERIFIED` or `READY`, or a customer-action or error result. Read the
   publication configuration and entity key from `ekUrl`. Apply
   [Registry States](#registry-states).
6. If saved state records an accepted ISSUANCE, verify it. If the registry reports
   `READY` and no ISSUANCE is saved, recover it under [Issuance Recovery](#issuance-recovery);
   never prepare another. Otherwise run the shared
   issuance coordinator: prepare, validate, countersign, verify the completed entry
   including its own signature, persist exact bytes, submit with
   `issuanceKey` as the `Idempotency-Key` header. Apply
   [Issuance Recovery](#issuance-recovery) before reporting a final failure.
7. Wait for publication, then verify public DNS, HTTPS, and log evidence: domain,
   profile, GI, entity key, log, current provider key, protocol `ACTIVE` at signed
   `su`, and fresh lifecycle evidence through `VerifyLogEvidence`. Use signed current
   `ku`. Bound propagation polling, including `RecordNotFound`.
8. Persist completion, enable signing, and return.

## Organization and Creation Replay

Derive keys with RFC 8785 JCS, UTF-8, SHA-256, and unpadded base64url. `initialKeyId`
is the RFC 7638 thumbprint of the frozen `creationInput.public_key`, not the
historical `initialPublicKey` that may be recovered after rotation.

```
registrationKey = base64url-no-pad(SHA-256(JCS([
  "dnsid-managed-registration-v1", organizationId, name, initialKeyId
])))
issuanceKey = base64url-no-pad(SHA-256(JCS([
  "dnsid-managed-issuance-v1", registrationKey
])))
```

The Live `request_id` equals `registrationKey`; the server's internal operation ID
can differ. Preserve the frozen creation key through retries, credential changes,
and rotation. Without saved state, freeze the provider's current key before
creation. Recovering an earlier ISSUANCE must not change `requestId`,
`registrationKey`, or `issuanceKey`.

Replicas that use the same key and name converge on one server identity. They also
converge on one ISSUANCE through [Issuance Recovery](#issuance-recovery). A replica
with a different key receives `KEY_MISMATCH` and the known facts; the SDK does not
pick, copy, or adopt keys. A replica without saved state relies on the server
returning the identity on replay (SR-5).

The SDK does not decide name reuse, replacement, or cleanup. It relies on the server
assumptions in the
[server requirements](07-server-requirements.md#proposal-name-reuse-and-failed-provisioning).

These vectors freeze the derivation. Serialize the string arrays with RFC 8785
string escaping; a general JSON encoder can differ (for example by escaping `<`,
`>`, `&`, or U+2028). All rows use organization
`11111111-1111-4111-8111-111111111111` and `initialKeyId`
`kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k`. Names are shown as JSON string literals.

| Name | `registrationKey` |
|---|---|
| `"billing-agent"` | `2sWNUpI4tnAzJ3quPrT78uJNVdo96m4En3cZsggktcA` (`issuanceKey` `pxQMSC0k-V9nn9qLqMRDczyUxyNyQE87LbGuK5SEWGw`) |
| `"agent"` | `ksFWEjxU0Yf_F7-_UEwFWQ3J97VRmQPVLjVM5l-3YlY` |
| `"Agent"` | `43mRUDBHeMLHZ6AZKy6RTQXox_LZxBDLa3IXLQ0qCGI` |
| `"agent "` | `eVX-4H-42OOxnU2EbgtKoEzYad0bIaaRoCkf5T2BIEM` |
| `"caf\u00e9"` | `kBdivhIHZhZ_20_Ku_KnIVYE7x0iSw4K1ceQb2s6fxs` |
| `"cafe\u0301"` | `WxS5QzyfB3D0utVhJDzJQTY6eXDMagDV3tqOImr_u6A` |
| `"\u00a0cafe\u0301\u3000"` | `x6ARjxrBFYbZ1jCSznnOWBUX9DpFr4edVmYy1zLnyTc` |
| U+1F600 repeated 255 times | `AEttzAMd8C-GpyQqR_y5G-IfIawJpRWIMi4ZpfbkqWU` |
| `"a\"b"` | `2bWVuTgcCN056vagU5cF40TRXcroeKQCLhd5hTVjhcM` |
| `"a\\b"` | `g8sOgOWQxkQncp1g_H2nI81dTe-60Y8p6ryb87s3Vrk` |
| `"a\u0001b"` | `oNMzk-Vz7VqZ75bxvj4srioM6Dtxd0lNFT3W_-uOF0A` |
| `"a\nb"` | `yM6te8_oTYfg8b2Co21WukeVw4SfYQgCG9brN_W9Bio` |
| `"<a>&"` | `D-ZrRgfx1r9BUVg-wF9Pbey_cfLsZjWeOUCRCsYhTnk` |
| `"a\u2028b"` | `-0mnonROfh4y6N--aNbASSi_x7pWEcBu8-Ldwmop4mU` |
| `"a\u007fb"` | `V9Xm6mXYXgQCT7DLYtBfT-etOMFRmX9mgKK60ocWtTA` |
| `"a/b"` | `vQvjQxYsTU1TyU3oai2SQY07iNjuCrSBPH5fCjHqhiE` |

Rejected names: empty, any lone surrogate (for example `"\ud800"`), and 256 scalar
values (for example U+1F600 repeated 256 times).

## Issuance Recovery

The SDK reads lifecycle history only when it expects an ISSUANCE to exist: after a
rejection, or when the registry reports `READY` and no ISSUANCE is saved. It does
not scan the log before preparation, and it never treats empty history as proof
that no ISSUANCE exists.

A rejection is final for the submitted bytes only. When the server rejects
preparation or submission, read lifecycle history and verify any accepted ISSUANCE
against the identity, the initial public key, entity key, and log trust before
recording a final failure. The ISSUANCE's operational key must equal the saved
creation key, or the creation key must follow from it through verified KEY_ROTATION
events and match signed `ku`. The second case is a replica that started without saved
state after rotation: save the ISSUANCE key as `initialPublicKey` and the creation key
as `currentPublicKey`; `creationInput` keeps the creation key. If the history is
empty or has no ISSUANCE yet, return a resumable error; the log can lag the server. Unavailable or invalid evidence
stays an error. Another replica can have submitted different
valid signature bytes; adopt its verified accepted entry. Never treat its receipt as
acceptance of the local bytes, and never resubmit an accepted event.

Retry an unknown outcome with the same bytes and key. Replace an expired preparation
only when the server state permits it under
[11](../sdk-design/11-c2sp-tlog-binding.md#submission-and-idempotency); keep the same issuance key.
Otherwise return a recoverable error.

Whether `TLOG_INVALID_ENTRY` for locally verified bytes ends the operation, and
whether the issuance key may prepare again after it, are server decisions
([08](08-open-questions.md#known-foundry-create)). Until decided, it stays a
resumable error that keeps the registry code.

## Registry States

Registry states and protocol `AgentStatus.state` are separate. Existing registry
wait helpers stay unchanged.

| Registry state | Handle behavior |
|---|---|
| `PENDING`, `PROVISIONING`, `VERIFICATION` | Complete required proof or wait. |
| `VERIFIED`, `READY` | Continue issuance and public checks. Not proof of `ACTIVE`. |
| `ERROR` | Return a workflow error with known facts. Resume only through an agreed server recovery path. |
| `REJECTED`, `CANCELLED` | Return a typed workflow outcome. The name stays owned. |
| `REVOKED`, `RETIRED` | Terminal. Pause signing, stop waiting, keep history. |
| Unknown | Keep it for diagnostics. Never treat it as ready or as a released name. |

The SDK never releases a name, restarts `ERROR`, or replaces an identity by calling
create.

## Completed-Operation Resume

Verify historical issuance from retained public bindings and log inclusion; the
initial private key need not exist after rotation. Before enabling signing, check the
current provider key against the saved current binding (restart) or against fresh
signed `ku` and lifecycle continuity (`Active`). Rotation changes the key but keeps
ID, domain, and history. Pending rotations resume through the core rotation
coordinator. A superseded local key pauses signing; the SDK never generates a key to
fix a mismatch.

Same-name replacement after revoke or retire is disabled until E2 agrees how
replacement intent differs from a delayed create. Until then, a terminal identity
returns a typed terminal error. See the
[name-reuse proposal](07-server-requirements.md#proposal-name-reuse-and-failed-provisioning).

## Retry, Deadlines, and Errors

Each call has one finite deadline covering locks, provider calls, network, storage,
and retries. Pass the deadline to provider calls that accept cancellation. For a
provider call that does not, check the deadline before and after the call; the
provider's own timeout bounds the call. Do not change the `KeyProvider` interface
for this. Retry transient failures and unknown outcomes only with the same input
and bytes. Integrity, policy, and binding failures stop.

Typed errors carry the phase, HTTP status and wire code, known ID and domain,
registry state, and whether the operation can resume. Callers never parse message
text. Errors keep progress; calling `Create` or `Active` again resumes.

| Error | Meaning |
|---|---|
| `KEY_MISSING` | The provider has no active key (`ListKeyIds()` is empty). |
| `KEY_MISMATCH` | The supplied key differs from the existing identity (server HTTP 409, PR #3304). Remedy text points to the one-identity-per-cloud guidance ([D9, #63](https://github.com/Identity-Digital/known-foundry/issues/63)). |
| `KEY_REVOKED` | The organization API credential is revoked (E4). Not inferred from a generic 403. |
| `SigningPaused` | Signing is paused; see [Signing](#signing). |
| [`UnsupportedRegistry`](../sdk-design/05-transport-and-registry.md#unsupportedregistry) | The registry does not serve the Identity Digital onboarding contract, or the selected API is not `v1`; see [Server Compatibility](#server-compatibility-and-enablement). |
| Busy, deadline, unsupported contract or algorithm, workflow outcome, terminal identity | Separate categories with structured causes. |

Keep `422 IDEMPOTENCY_MISMATCH` and Live `409 IDEMPOTENCY_CONFLICT` as their own
codes. Keep all other server codes unchanged.

## Related Contracts

[Storage and recovery](04-storage-and-recovery.md), [CLI and quick starts](05-cli-and-quick-starts.md),
[security](06-security.md), and the [shared acceptance scenarios](conformance/README.md#foundry-workflow-scenarios)
complete this workflow. The [implementation acceptance checklist](conformance/README.md#foundry-implementation-acceptance-checklist)
is a Known SDK release requirement, not a DNSid SDK compliance requirement.
