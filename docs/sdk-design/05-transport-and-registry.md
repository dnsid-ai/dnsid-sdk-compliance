# Transport and Registry Workflows

This document defines SDK-managed HTTPS transport helpers and registry
control-plane workflows. These are useful SDK features, but they are distinct
from peer identity verification.

## Transport Responsibilities

#### `CreateDnsidHttpClient(transportConfig: TransportConfig) -> HttpClient`

*Application-layer transport helper. Not defined by the DNSid protocol.*

Creates an SDK-managed HTTP client for DNSid-aware HTTPS requests. The client applies `TransportConfig.dnsServer` for HTTPS origin name resolution and `TransportConfig.caBundlePath` for TLS trust augmentation without mutating global process or runtime DNS, HTTP, or TLS settings.

`TransportConfig` is the `DnsidConfig.transport` section for an identity manager,
not a dependency object. Standalone transport helpers accept the same type.
See [Configuration Ownership and Loading](01-core-identity-manager.md#configuration-ownership-and-loading)
for snapshot, validation, loading, and injected-transport conflict rules.

`TransportConfig` fields:

| Field | Type | Required | Description |
|---|---|---|---|
| `dnsServer` | string | no | DNS server used by SDK-managed DNS TXT verification and SDK-managed HTTPS origin resolution. Intended for product and development environments that need resolver injection; not a DNSid protocol field. Example forms include `127.0.0.1:7753` and `dns-compose:53`. |
| `caBundlePath` | string | no | Path to an additional PEM CA bundle used for SDK-managed HTTPS verification, including JWKS, status, registry, and requests made through DNSid HTTP transport helpers. This augments the platform trust store and does not disable TLS verification. Intended for development or private PKI deployments; not a DNSid protocol field. |
| `privateAddressHosts` | []string | no | Hostnames, or leading-dot suffixes such as `.test`, whose SDK-managed HTTPS destinations may resolve to loopback or private-use addresses. Empty by default. See [Private Address Hosts](#private-address-hosts). Not a DNSid protocol field. |

Language bindings SHOULD expose this capability through their platform's
idiomatic HTTP abstraction, such as a configured HTTP client, transport,
session, or request function. The environment variables that populate this
section (`DNSID_DNS_SERVER`, `DNSID_CA_BUNDLE`, `DNSID_PRIVATE_HOSTS`) are
defined in [12](12-configuration-loading.md#environment-variables); constructors
and transport helpers do not read the environment. The helper is intended for registry workflows,
[`JWKS`](07-protocol-data-types.md#jwks) /
[`AgentStatus`](07-protocol-data-types.md#agentstatus) / capabilities
fetches, and application requests that need the same DNSid transport
configuration.

#### Private Address Hosts

SDK-managed HTTPS fetches reject loopback, private, link-local, multicast,
reserved, and otherwise non-routable destinations by default
([01: HTTPSFetcher Interface](01-core-identity-manager.md#httpsfetcher-interface)).
Local development and testnet deployments, such as a `dnsid local` stack that
serves `*.test` agents, JWKS, status, and log resources from loopback, need a
way to reach those services without weakening the guard elsewhere.
`privateAddressHosts` is that opt-in.

Semantics:

- Entries are hostnames or leading-dot suffixes. `agent.test` matches
  only that name; `.test` matches `test` and every name beneath it, with
  DNS-label boundary matching (`evil-test` and `test.example` do not
  match `.test`). Matching is case-insensitive and ignores a trailing dot.
- A matching host may resolve to loopback (`127.0.0.0/8`, `::1`) or private-use
  (RFC 1918, RFC 4193) addresses. Link-local, multicast, reserved, unspecified,
  and other non-routable classes are still rejected, and a resolution that
  mixes public and non-public addresses is rejected.
- Matching is per destination hostname, evaluated independently for the
  initial request and every redirect hop. It never exempts IP-literal URLs.
- Every other fetcher guarantee is unchanged: validated resolution, connection
  to the validated address, TLS verification (use `caBundlePath` for a local
  CA), HTTPS scheme, exact `200 OK`, finite deadlines, redirect counts, and
  streamed size limits.
- The setting applies to every fetch the SDK makes with this `TransportConfig`:
  JWKS, status, and capabilities documents, OIDC discovery and JWKS, and the
  C2SP verification factory's default resource fetcher when it is given this
  configuration. This includes advertised-log profile and resource reads:
  counterparties may select any valid HTTPS path or port on matching hosts,
  even if the operator intended the allowance for one testnet log. Record
  authentication does not approve that destination or prevent these reads
  before counterparty acceptance. Use narrow allowances; TLS and address-class
  restrictions still apply. It does not apply to injected fetchers
  ([01: injected-transport conflicts](01-core-identity-manager.md#configuration-ownership-and-loading)).
- Entries are validated at construction: IP literals, ports, schemes, paths,
  and credentials are rejected with `ArgumentError`.
- There is no built-in exemption. SDKs MUST NOT treat `.test`, `.localhost`,
  `.internal`, or any other name as allowed unless it is configured. Reserved
  TLDs are ordinary suffix entries; `.test` is the expected entry for a local
  `dnsid` stack, and development tooling that starts such a stack SHOULD emit
  or export `DNSID_PRIVATE_HOSTS=.test` alongside `DNSID_DNS_SERVER` and
  `DNSID_CA_BUNDLE`.

```
FUNCTION CreateDnsidHttpClient(transportConfig: TransportConfig) -> HttpClient
  client = NewHttpClient()
  IF transportConfig.dnsServer != "" THEN
    client.SetResolver(transportConfig.dnsServer)
  END
  IF transportConfig.caBundlePath != "" THEN
    client.AddTrustedCABundle(transportConfig.caBundlePath)
  END
  RETURN client
END
```

---

## Registry Responsibilities

### Management APIs

SDKs support two registry management APIs. They offer the same workflows with
different routes, wire names, and a few different rules. They are operator API
profiles, not DNSid protocol versions.

| `RegistryConfig.api` | Prefix | Server |
|---|---|---|
| `v1` (default) | `/api/v1` | Identity Digital DNSid API, including `dnsid local` |
| `v2` | `/v2` | [Open DNSid Server](https://github.com/dnsid-ai/server), contract `0.3.0` |

An unknown value is an `ArgumentError`. `v2` requires an explicit `registryUrl`.
The SDK never probes routes or falls back to the other API. The selection does not
change verification, trust, public URLs, or OIDC issuers. The `v2` adapter
targets [Open DNSid Server contract `0.3.0`](https://github.com/dnsid-ai/server/blob/5b0c813a4f08e9ff03616c1eaa8e5d2e1ea439f8/api/openapi.yaml).
SDKs state this source baseline in their compatibility documentation and do not
negotiate it through `info.version`.

Each API has one adapter behind the common `RegistryClient` operations and
result types. The adapter owns routes, wire names, and outcome mapping.
Issuance, rotation, and publication waiting use only the common results, so they
do not branch on the API. An operation the selected API lacks returns
[`UnsupportedRegistry`](#unsupportedregistry) before network I/O or key
generation; Foundry and other modules use this same error type.

| Operation | `v1` route | `v2` route |
|---|---|---|
| `RegisterAgent` | `POST /api/v1/agent` | `POST /v2/agent` |
| `ListAgents` | `GET /api/v1/agent` | `GET /v2/agent` |
| `GetRegistration` | `GET /api/v1/agent/{domain}/status` | `GET /v2/agent/{domain}/status` |
| `PrepareIssuance` | `GET /api/v1/agent/{domain}/tlog/issuance/prepare` | `GET /v2/agent/{domain}/prepare/issuance` |
| `PrepareKeyRotation` | `POST /api/v1/agent/{domain}/tlog/key-rotation/prepare` | `POST /v2/agent/{domain}/prepare/key-rotation` |
| `SubmitPreparedEvent` | `POST /api/v1/agent/{domain}/tlog/events` | `POST /v2/agent/{domain}/events` |
| `RevokeAgent` | `POST /api/v1/agent/{domain}/revoke` | `POST /v2/agent/{domain}/revoke?stream_id={id}` |
| `RetireAgent` | `POST /api/v1/agent/{domain}/retire` | `POST /v2/agent/{domain}/retire?stream_id={id}` |
| `CancelAgent` | `POST /api/v1/agent/{domain}/cancel` | `POST /v2/agent/{domain}/cancel?stream_id={id}` |
| Canonical record, signature publication, Live/proof, onboarding, verification | Routes below | Unsupported |

`v2` rules that differ from `v1`:

| Topic | `v2` rule |
|---|---|
| Creation | Require `domain` and `publicKeyJwk`, serialized as `fqdn` and `public_key`; reject omission locally with `ArgumentError` before network I/O. Optional `name` and `capabilitiesUrl` serialize as `display_name` and `capabilities_url`. The `v2` capabilities URL uses printable ASCII; its 256-character limit is also 256 bytes. Reject a longer URL before network I/O; this limit does not apply to `v1`. Reject GI/root/zone/tier/environment selectors, metadata, and an idempotency key locally. `managed` is not sent; every `v2` registration is registry-managed, as `publicationAuthority` reports. Accept HTTP 201 or 200. Identical-request replay is limited to before ISSUANCE submission; no keyed replay or automatic creation retries. See [Registration Replay and Recovery](#registration-replay-and-recovery). The server refuses any other body member, and any undeclared query parameter on every route, with 400 `bad_request`. |
| Result mapping | `id` is `stream_id`; `domain` is `fqdn`. `publicationConfig` comes from `record`: `v`, `gi`, `ku`, `ek`, `lr`, `su`, and `cu`; there is no `ka`. The SDK uses these URLs as given and never builds a key, status, or log URL from the server's path layout. `publicationAuthority` is `registry`. `registryStatus` is `state`; `ACTIVE` is ready, and `REVOKED` and `RETIRED` are terminal. `dnsPublished` is true when `dns` is `published`. `protocolStatus` comes from `state`, `last_transition_at`, and `revocation_reason`. Reject an unknown lifecycle state; adding a state is a breaking contract change. |
| Name reuse | The server reuses a name after its agent ends, with a new `stream_id`. Another creation POST after cancellation or name reuse can create a new registration. Preserve known stream IDs and compare them with recovery responses and reads: a different `stream_id` is not the saved registration and MUST NOT overwrite it. |
| Preparation | No `Idempotency-Key`; the low-level idempotency parameter is optional and unused on `v2`. Prepared entries are the c2sp-tlog method's canonical JCS JSON envelopes. Parse and validate them by that method's rules, and return the exact bytes with only the method's signatures added. Issuance preparation returns the same bytes until the ISSUANCE is logged. Rotation preparation reserves nothing; the server checks the predecessor when it admits the signed bytes. |
| Submission | No `Idempotency-Key`; the low-level idempotency parameter is optional and unused on `v2`. The server deduplicates exact bytes. Outcomes map as in [`v2` Submission Outcomes](#v2-submission-outcomes). |
| Lifecycle | Always send `stream_id` from the saved registration, so a retry cannot end a replacement. `reason` uses the specification's codes. Cancel applies only before the ISSUANCE is submitted, and deletes the registration; a retried cancel that answers 404 is done. A revoke before the ISSUANCE is submitted is 409 `wrong_state`; cancel instead. A `stream_id` that differs from the name's current stream returns 409 `stream_moved` before lifecycle-state checks. Return that HTTP status and code unchanged and set `registrationReplaced` to true without a status read. This SDK flag means the saved stream is not current, not that re-registration occurred: cancelling a newer registration can uncover an earlier one. Call `GetRegistration` explicitly if the current registration is needed. `wrong_state` reports a refused transition, not a stale stream, and needs no replacement-detection read. Do not substitute an SDK-defined code or error class. |
| Errors | Every error is `{error, message}`; `error` is the code. `submission_busy` is 503 on every write route. A write can be applied after its connection drops at the server's write timeout, so read the registration before acting on a lost answer. |
| Authorization | Bearer token; anonymous access only for an explicitly configured loopback server. |
| OIDC | The server has no issuer. |

Every `RegistryClient`, including an injected or wrapped one, reports its
`registryUrl` and `api`. Saved registrations and managed operations persist these
as `registryUrl` and `registryApi`. A missing `registryApi` means `v1`. A legacy
`v1` managed operation without `registryUrl` may inherit the supplied `v1`
client's URL. Saved bindings must match the client before any request; `v2`
records require both bindings explicitly. Foundry recovery still requires the
outer `registryUrl` as specified in [13](13-known-foundry.md#portable-recovery-document).

### Unified Registration

The `v1` registration contract below follows
[merged PR #2631](https://github.com/Identity-Digital/dnsid/pull/2631)
(commit `4d9c7b6789b29fb47a6266f1c9f8df16590bf776`). It adds GI/root selectors
and authoritative publication configuration. Existing supported selectors and
managed Live creation remain available; protocol verification is unchanged.
Implementation trackers remain at their reviewed baselines.

Registry workflows are operator/control-plane operations. `RegistryConfig` contains registry control-plane settings such as `registryUrl`. `VerifyDomain` must continue to verify external identities from the signed DNSid record and the record's `su` endpoint, not from `RegistryConfig.registryUrl`. In pseudocode, `config.identity` refers to the manager's `IdentityConfig`.
Registry settings are owned by `RegistryClient`, not `DnsidConfig`. Configuring
this control-plane client MUST NOT approve its registrants or populate the
verifier's `trustedEntities` allowlist. Registry-backed dynamic acceptance
is outside the initial SDK acceptance surface.

`RegistryConfig` fields:

| Field | Type | Required | Description |
|---|---|---|---|
| `registryUrl` | string | no | Base URL of the DNSid registry for managing the local identity's own registration and status publication workflows. Never used by `VerifyDomain` to validate external identities. HTTPS is required except for plain HTTP to a literal loopback host (`localhost`, `127.0.0.1`, `[::1]`); userinfo, query, and fragment are rejected. For `v1`, the `RegistryClient` constructor MAY default it to the local `dnsid local` registry (`http://127.0.0.1:7755`) when absent; hosted deployments and `v2` must set it explicitly. Populated from `DNSID_REGISTRY_URL` per [12](12-configuration-loading.md#environment-variables). |
| `api` | `"v1"` or `"v2"` | no | [Management API](#management-apis), default `v1`. Populated from `DNSID_REGISTRY_API`. |

During the Internet-Draft period, registry and SDK releases publish the same
latest fully supported submitted numbered selector, initially
`dnsid-draft-01`. Registries MUST NOT publish `DNSid1`, dated selectors, or an
unsubmitted draft selector. When publication advances after a new IETF
submission, the observed DNS record must contain that expected numbered selector.

Registry publication has two distinct authority models. The selected model is
determined by who controls the accountable-entity key referenced by `ek`, not
merely by who operates the DNS hosting service:

| Publication authority | `sg` signer | SDK responsibility |
|---|---|---|
| Client-controlled | The SDK's accountable-entity key provider | Validate and sign registry-prepared canonical content, then submit the signature. |
| Registry-managed | The registry's accountable-entity signer | Register the operational public key, complete required lifecycle authorization, and wait for the registry to sign and publish. |

The operational key referenced by `ku` MUST NOT sign a draft 01 `sg`. An SDK MUST
NOT silently substitute the operational key when an entity key is unavailable,
and MUST NOT ask a registry-managed identity to produce a client signature.

#### `PublishClientControlledRecord(registryClient: RegistryClient) -> PublishedRecord`

Publishes a DNSid TXT record when the SDK controls the accountable-entity key.
The registry supplies or confirms the canonical record content to be signed;
`PublishClientControlledRecord` signs that canonical byte sequence with the
current active entity key and returns the DNS publication result. Before
signing, the SDK MUST parse and validate the registry-supplied canonical content
as a [`DnsIdTxtRecord`](07-protocol-data-types.md#dnsidtxtrecord), resolve its
profile, confirm that the profile is publishable by this SDK and matches
`config.identity.publishProfile` (default `dnsid-draft-01`), and confirm
that all profile-known tags match exactly the unsigned record this identity would
have produced locally for the same `IdentityConfig` and active entity and agent keys. Unknown tags
present in the registry's canonical content (such as registry-managed expiry or
policy tags) are accepted as-is and included in the signed bytes without
comparison; the SDK MUST NOT strip or reorder them before signing. Because the entity signing key ID is not carried
inside the TXT record's canonical bytes, registry workflows that select or
confirm a signing key MUST return the entity signing `kid` as response metadata and the
SDK MUST compare it with the local active entity key. This prevents a registry from
tricking the SDK into signing unsupported or non-publishable profile bytes. This
helper is distinct from
[`CreateTxtRecord()`](01-core-identity-manager.md#core-methods),
which constructs and signs a local TXT record string for publication outside the
registry workflow. The registry workflow steps in the pseudocode are abstract
operations, not required public `RegistryClient` method names.

```
FUNCTION PublishClientControlledRecord(registryClient: RegistryClient) -> PublishedRecord
  registration = registryClient.GetRegistration(config.identity.domain)
  IF registration.publicationAuthority != "client" THEN
    RAISE ValidationError("registry controls accountable-entity publication")
  END

  expected = BuildUnsignedDnsIdTxtRecord(config.identity)
  profile = expected.Profile()
  signingProvider = profile.RecordSigningProvider(entityKeyProvider, keyProvider)
  signingKey = signingProvider.SigningKey()
  IF signingKey.kid == "" THEN
    RAISE ValidationError("active record-signing key missing kid")
  END

  canonicalResponse = registryClient.CanonicalRecordContent(config.identity.domain, signingKey.kid)
  IF canonicalResponse.signingKid != signingKey.kid THEN
    RAISE ValidationError("registry canonical content targets a different active signing kid")
  END
  canonical = canonicalResponse.canonical

  registryRecord = DnsIdTxtRecord.ParseUnsignedCanonical(canonical)
  registryRecord.IdentityFQDN = config.identity.domain
  registryRecord.Validate()

  registryProfile = ResolveIdentityRecordProfile(registryRecord.v)
  IF registryProfile == nil OR NOT registryProfile.PublishAllowed() THEN
    RAISE ValidationError("registry canonical content uses an unsupported DNSid publish profile")
  END
  IF registryRecord.v != expected.v THEN
    RAISE ValidationError("registry canonical content uses an unexpected DNSid version")
  END
  IF registryRecord.KnownTagsCanonical() != expected.KnownTagsCanonical() THEN
    RAISE ValidationError("registry canonical content does not match local unsigned DNSid record")
  END
  // Unknown tags in registryRecord (e.g. registry-managed expiry) are accepted
  // as-is. Sign the full canonical bytes the registry returned, not a stripped copy.

  signingKey.SignatureAlg(profile=registryProfile) // validates required alg/key binding
  sig = signingProvider.Sign(ASCIIBytes(canonical))
  RETURN registryClient.PublishSignature(config.identity.domain, registryProfile.EncodeRecordSignature(sig))
END
```

SDKs that already expose `PublishToRegistry` MAY retain it as a deprecated
compatibility alias for `PublishClientControlledRecord`. New APIs and examples
SHOULD use the authority-specific name. The alias MUST perform the same
publication-authority check; it is not an escape hatch for registry-managed
identities.

The exact known-tag comparison is intentionally fail-closed. A caller using the
product's client-controlled flow configures the SDK from the registration's
[`PublicationConfig`](#publicationconfig): the numbered publish profile, `gi`,
`ek`, `ku`, `lr`, `su`, and any supplied `cu` and `ka`. SDKs MUST preserve this
snapshot rather than guess values from the requested selectors, environment,
registry hostname, or later organization defaults. A registry without this
setup result requires the caller to supply the effective protocol configuration.
Control-plane configuration does not replace validation of canonical signing
content or verification of the published record.

#### `AwaitRegistryManagedPublication(registryClient: RegistryClient) -> PublishedRecord`

Waits for publication when the registry controls the accountable-entity key and
DNS publication. The SDK supplies the operational public key during registration
and completes any lifecycle authorization required by the selected log binding,
including operational-key consent for ISSUANCE. It does not request canonical
TXT bytes for local entity signing and does not call `PublishSignature`.

After the registry reports publication complete, the SDK resolves the published
`_dnsid` record through its configured DNS transport and validates it normally.
The returned `PublishedRecord` describes the observed DNS record and retains the
registry's raw workflow response. A registry `READY` state without an observed,
valid record is not publication success.

Publication confirmation uses the same internal protocol-evidence verification
as `VerifyDomain`, preserving configured DNSSEC, transport/log trust, status,
freshness, and applicable connection checks, but does not run counterparty
acceptance. This control-plane operation MUST NOT mutate policy, implicitly
allowlist the local entity, or expose a public acceptance-bypass option. Public
`VerifyDomain`, including calls on the local domain, continues to enforce
acceptance. The internal helper below is conceptual, not a new public API.

```
FUNCTION AwaitRegistryManagedPublication(registryClient: RegistryClient) -> PublishedRecord
  registration = registryClient.GetRegistration(config.identity.domain)
  IF registration.publicationAuthority != "registry" THEN
    RAISE ValidationError("client controls accountable-entity publication")
  END

  LOOP
    registration = registryClient.GetRegistration(config.identity.domain)
    IF registration.registryStatus IN ["REJECTED", "CANCELLED", "ERROR", "REVOKED", "RETIRED"] THEN
      RAISE RegistryWorkflowError(registration)
    END
    // v1 reports READY; v2 reports ACTIVE.
    IF registration.registryStatus IN ["READY", "ACTIVE"] AND registration.dnsPublished THEN
      BREAK
    END
    WaitAccordingToRegistryRetryPolicy()
  END

  verified = VerifyPublicationEvidence(config.identity.domain) // Protocol checks, not counterparty acceptance.
  expectedProfile = config.identity.publishProfile OR "dnsid-draft-01"
  IF verified.record.v != expectedProfile THEN
    RAISE ValidationError("published DNSid record uses an unexpected version")
  END
  RETURN PublishedRecord.FromVerifiedDomain(registration, verified)
END
```

The current product API uses registry-managed publication for managed draft 01
identities: the registry holds the entity signer and publishes automatically
after accepted lifecycle issuance. For self-managed identities, `/record`
selects the single current accountable-entity key at the registration's
[`PublicationConfig.ekUrl`](#publicationconfig), and `/signature` accepts the
bare draft 01 signature produced by that key. The operational key at `ku`
remains separate and does not sign the TXT record.

#### Registry Custody and Pins

For the Identity Digital Live product, the organization entity key is held in
registry-managed KMS custody and served under the governance domain through the
`dnsid.<gi>` CNAME arrangement. Pinning that key pins the organization's
registry-custodied key material, not a customer-held private key or the registry's
log key. Registry key replacement and record re-signing, including compromise
recovery or governance-domain changes, can invalidate relying-party pins. A
changed governance ID also requires an explicit allowlist update. The SDK
provides no automatic pin-update or rotation-notification guarantee.

These are product deployment considerations, not DNSid protocol requirements.
Relying parties using pins must arrange authenticated enrollment and coordinated
updates; see [Counterparty Acceptance](01-core-identity-manager.md#counterparty-acceptance).

### Managed Lifecycle Operation Contract

DNS, status, key hosting, registry storage, and a lifecycle log are not one
atomic system. Each managed issuance, rotation, revocation, retirement, or
migration therefore has one durable coordinator and exactly one retry owner.

```
TYPE LifecycleOperation
  identityInstanceId: string
  domain: string
  operationType: issuance | key_rotation | revocation | retirement | migration
  semanticIntent: object          // immutable after preparation
  desiredStateBySystem: map[string]any
  observedStateBySystem: map[string]any
  preparedEntryBytes?: bytes
  completedEntryBytes?: bytes
  entryHash?: string
  idempotencyKey: string          // stable recovery key on both APIs; transport metadata only on v1
  registryUrl: string
  registryApi: v1 | v2
  submissionState?: prepared | submitting | indeterminate | accepted | rejected
  acceptedIndex?: integer
  finalReference?: string
  retryOwner: string
  lastError?: RegistrySubmissionError
  convergenceState: pending | retrying | indeterminate | complete | terminal_failure
  createdAt: timestamp
  updatedAt: timestamp
END
```

On `v1`, the coordinator retries an unknown append outcome with the identical
entry bytes and idempotency key. On `v2`, it follows the outcome as in [`v2`
Submission Outcomes](#v2-submission-outcomes). Once submission may have begun,
it never regenerates timestamps, signatures, or chain metadata. On `v1`, an
idempotency key reused with different bytes is rejected. On both APIs, managed
issuance and rotation retain the existing `idempotencyKey` as the stable local
operation identifier, together with the exact signed bytes. The key MUST remain
unchanged through retries and recovery. Only `v1` sends it as transport metadata;
`v2` MUST NOT send an `Idempotency-Key` header. No additional caller parameter or
persisted operation-identifier field is required. Otherwise valid saved records
that already contain an idempotency key MUST remain recoverable without adding
another identifier or migrating the record. Interim `v2` records without an
`idempotencyKey` require explicit migration before managed recovery; automatic
migration is not provided. Making the low-level `v2` parameter optional does not
make managed persistence or its existing recovery key optional.
Expired preparations may be replaced only under [11's durable reclaimability
rules](11-c2sp-tlog-binding.md#submission-and-idempotency).

Protocol status and convergence are reported separately. Revocation can return
protocol `REVOKED` while log evidence is `pending`; issuance cannot return
protocol `ACTIVE` until bilateral ISSUANCE is accepted and the verification
resources are published. SDKs MUST NOT race a registry-owned append with a
second local append. They may sign or countersign prepared bytes only for
operations that require a client-held key, such as issuance and key rotation,
and may poll the one coordinator's operation. Registry-owned revocation is
requested through the lifecycle mutation endpoint; it is not a prepared-event
SDK flow.

For migration, the coordinator acquires an exclusive lifecycle-write lease,
persists and verifies the previous-log cutoff, appends and verifies the inbound
MIGRATION in the destination stream, then re-signs and publishes DNS with the
new `lr`. Future writes route permanently to the destination before the lease is
released. A failed DNS update retries publication against the already accepted
migration event; it does not create another event. Until DNS changes, the old
`lr` remains authoritative. Afterward, the destination `lr` returns the stitched
history.

---

### Known Foundry Create

[13: Known Foundry Create](13-known-foundry.md) defines the Identity Digital product
facade `Create(name)` and its handle, in a separate module. It is built on the low-level methods below and uses named caller-key
Live registration, never sandbox creation. Ordinary registry defaults and replay
behavior stay unchanged.

### RegistryClient

Operator-side client for DNSid registry workflows for the local identity's own managed records. `RegistryClient` is not used by `VerifyDomain` when validating external identities; protocol verification always fetches the `su` endpoint asserted in the signed TXT record.

Omitted transport configuration and an empty `TransportConfig` MUST apply the
same protected defaults: validated destinations, TLS, finite deadlines/cancellation,
redirect bounds, and streamed decoded-size limits. Authenticated registry operations
MUST reject redirects without forwarding credentials or replaying the request to
the redirect target. Only the documented literal loopback registry permits
HTTP/local access without `privateAddressHosts`.
Compressed bodies are decoded once; adapters wrapping decoded bytes MUST remove
stale encoding/length metadata. Tests cover omitted versus empty configuration,
compressed responses, and decoded-size overflow.

Registry preparation responses remain untrusted transport values until the
selected log binding parses and validates them:

```
TYPE PreparedRegistryEvent
  entryBytes: bytes       // exact response body; never decoded and re-encoded
END
```

`PreparedRegistryEvent` is not a `PreparedC2spTlogEvent`. The former preserves
untrusted registry bytes; the latter is produced only after the C2SP binding
parses those bytes against a bound log reference and validates the expected
identity, keys, signatures, log context, and chain fields.

```
FUNCTION RegistryClient(config: RegistryConfig) -> RegistryClient
  // Routes and retry rules below are v1. v2 routes and rules are in Management APIs.
  // PrepareIssuance, PrepareKeyRotation, and SubmitPreparedEvent require a
  // transport idempotencyKey on v1; on v2 it is optional, ignored, and never sent.
  // Managed coordinators retain their own durable operation identity on both APIs.
  // RegisterAgent on v2 rejects a nonempty key.

RegistryClient.registryUrl: string   // read-only; the base URL in use
RegistryClient.api: "v1" | "v2"      // read-only; the selected management API

RegistryClient.RegisterAgent(input: AgentRegistrationInput,
                             idempotencyKey?: string) -> AgentRegistration
  // v1: POST {baseUrl}/api/v1/agent. Accept only HTTP 201.
  // If supplied, send idempotencyKey as the Idempotency-Key header, not JSON.
  // v2: POST {baseUrl}/v2/agent. Require domain; accept HTTP 201 or 200.
  // Reject a nonempty idempotencyKey locally. No automatic creation retries.
  // Preserve creation facts before reading authenticated agent detail to obtain
  // publicationAuthority. See PublicationConfig and Registration Replay and Recovery.
  // Foundry Create/Active in 13 uses RegisterLiveAgent instead of this ordinary flow.

RegistryClient.ListAgents(options?: ListAgentsOptions) -> AgentListResponse
  // GET {baseUrl}/api/v1/agent on v1; GET {baseUrl}/v2/agent on v2.
  // Omitted options request the first page with the server's default limit.
  // See Agent Listing for wire mappings and pagination semantics.

RegistryClient.GetOrganizationOnboarding() -> OrganizationOnboardingResponse
  // GET {baseUrl}/api/v1/org/onboarding with an organization API key or admin session.
  // Explicit account read; no agent creation or constructor/loader side effects.
  // Use the configured transport policies, deadline, and cancellation budget.

RegistryClient.GetRegistration(domain: string) -> AgentRegistration
  // GET {baseUrl}/api/v1/agent/{domain}/status using an owning-organization
  // session credential or organization API key. Live responses can contain a
  // proof nonce. SDKs MUST NOT retry a failed authenticated read anonymously.
  // This management route is distinct from the record's public su endpoint.

RegistryClient.RegisterLiveAgent(input: LiveAgentRegistrationInput,
                                 idempotencyKey: string) -> LiveProvisioningResponse
  // POST {baseUrl}/api/v1/agent with tier="live" and managed=true.
  // Send idempotencyKey as the required Idempotency-Key header. The request
  // supplies public_key, omits domain, zone_id, governance_domain, and root_domain,
  // and omits environment or sets it to production.
  // Only HTTP 202 is decoded as LiveProvisioningResponse,
  // never AgentRegistration; Live provisioning has not completed at this point.
  // While status is challenge_pending, domain is parsed from the validated
  // challenge transcript so it can address the proof routes. Otherwise domain
  // comes from the response `domain` field when present (see Live Provisioning Types).

RegistryClient.SubmitLiveProof(domain: string, request: LiveProofRequest,
                               idempotencyKey: string) -> LiveProofResponse
  // POST {baseUrl}/api/v1/agent/{domain}/proof. request.requestId must equal
  // idempotencyKey. The signature is unpadded base64url over the exact bytes
  // obtained by base64url-decoding the latest registration or reissue response's
  // challengeMessage. The current product adapter accepts only HTTP 202 and
  // rejects private JWK members before network I/O.

RegistryClient.ReissueLiveProof(domain: string, requestId: string,
                                publicKeyJwk: Ed25519 JWK,
                                idempotencyKey: string) -> LiveProofReissueResponse
  // POST {baseUrl}/api/v1/agent/{domain}/proof/reissue with JSON body
  // { "request_id": requestId }. requestId must equal idempotencyKey.
  // publicKeyJwk is the same public key submitted during registration; it is
  // local validation context and MUST NOT be serialized into the request body.
  // The SDK rejects invalid or private key material before network I/O and
  // rejects a replacement transcript unless keyId equals this key's RFC 7638
  // thumbprint. This operation only replaces an expired, unused proof challenge
  // and accepts only HTTP 202. Its replacement challengeMessage supersedes every
  // earlier one.

RegistryClient.CanonicalRecordContent(domain: string, signingKid: string) -> CanonicalRecordContentResponse
  // POST {baseUrl}/api/v1/agent/{domain}/record with JSON body { "signingKid": signingKid }.
  // Registry returns the exact unsigned Canonical() string it wants this identity to sign,
  // plus the signing kid it associated with the request. The SDK MUST validate both
  // before signing; this response is not trusted input. In the current product
  // API, caller signing through this endpoint is the client-controlled flow.
  // Registry-managed draft 01 publication does not use this operation.

RegistryClient.PublishSignature(domain: string, sig: string) -> PublishedRecord
  // POST {baseUrl}/api/v1/agent/{domain}/signature with JSON body { "signature": sig }.
  // sig MUST be encoded according to the selected publication profile. The
  // current product's self-managed route requires a bare draft 01 entity-key
  // signature.
  // Registry publishes or returns the signed DNSid TXT record after the SDK signs
  // the registry-provided canonical content. The response's publication status is
  // control-plane workflow state, not protocol AgentStatus.
  // Registry-managed draft 01 publication is automatic and does not call this operation.

RegistryClient.PrepareIssuance(domain: string,
                               idempotencyKey?: string) -> PreparedRegistryEvent
  // GET {baseUrl}/api/v1/agent/{domain}/tlog/issuance/prepare with no
  // request body. Send idempotencyKey as the Idempotency-Key header.
  // The registry uses the authenticated identity's previously registered
  // operational public key and returns the exact partially signed canonical JCS
  // entry bytes as the response body. Treat the body as untrusted input.
  // Parse the entry with the bound log implementation against the reference in
  // its signed lr field, independently reproduce signedBytes, verify the domain,
  // governance identity, accountable-entity key and signature, local operational
  // public key, log context, and seq=0, then add only the operational signature.
  // A retry uses the same idempotency key and receives byte-identical prepared
  // content unless durable server state permits reclaiming an expired preparation
  // under 11: Submission and Idempotency. Submission uses exact persisted completed bytes.

RegistryClient.PrepareKeyRotation(domain: string, request: KeyRotationPreparationRequest,
                                  idempotencyKey?: string) -> PreparedRegistryEvent
  // POST {baseUrl}/api/v1/agent/{domain}/tlog/key-rotation/prepare.
  // Send idempotencyKey as the Idempotency-Key header and encode request using the
  // wire fields previous_key_id and public_key.
  // Treat the returned envelope as untrusted input. Parse it with the bound log
  // implementation against the identity's verified log reference, independently reproduce signedBytes, verify the domain,
  // previous key, new key, log context, and stream-chain fields, then add the
  // previous-key authorization and every binding-owned signature.

RegistryClient.RevokeAgent(domain: string, agentId: string, reason: RegistryRevocationReason) -> LifecycleResponse
  // POST {baseUrl}/api/v1/agent/{domain}/revoke with JSON body
  // { "agent_id": agentId, "reason": reason }.
  // The registry persists REVOKED before scheduling cleanup and transparency-log
  // convergence. The SDK MUST NOT prepare or append a second REVOCATION event.
  // If scheduling fails after persistence, the registry returns a retryable error.
  // Retries carry the immutable agent ID because the domain may have been
  // re-registered. The same identity and reason schedule one durable coordinator;
  // a different reason is a conflict.

RegistryClient.RetireAgent(domain: string, agentId: string) -> LifecycleResponse
  // POST {baseUrl}/api/v1/agent/{domain}/retire with JSON body
  // { "agent_id": agentId }. The immutable agent ID prevents a retry from
  // retiring a replacement identity registered under the same domain. The
  // registry owns RETIREMENT append and convergence; the SDK MUST NOT append one.

RegistryClient.CancelAgent(domain: string, agentId?: string) -> LifecycleResponse
  // POST {baseUrl}/api/v1/agent/{domain}/cancel with no body. Applies only
  // before the ISSUANCE is submitted; afterwards, revoke or retire. The v1 route
  // takes no agent ID, so it cannot protect a replacement registration. v2
  // requires agentId and sends it as stream_id.

RegistryClient.SubmitPreparedEvent(domain: string, entryBytes: bytes,
                                   idempotencyKey?: string,
                                   search?: SubmissionSearch) -> SubmissionResult
  // POST {baseUrl}/api/v1/agent/{domain}/tlog/events with entryBytes as the exact
  // application/json request body and idempotencyKey as the Idempotency-Key header.
  // Submits the exact complete canonical bytes. A timeout or indeterminate result
  // is retried with the same bytes and idempotency key.
  // v1 ignores search. On v2, see SubmissionSearch and v2 Submission Outcomes.
  // A non-2xx response is normalized to a typed indeterminate/rejected
  // SubmissionResult or raises RegistrySubmissionError after preserving the
  // registry error code and retry classification. It is not reduced to a generic
  // HTTP error and is never reported as an accepted result.
```

For the three low-level prepared-event operations above, `v1` requires an
idempotency key of 1 to 200 UTF-8 bytes without leading or trailing whitespace.
This is the product server's
[`tlogIdempotencyKey` validation](https://github.com/Identity-Digital/dnsid/blob/4d9c7b6789b29fb47a6266f1c9f8df16590bf776/internal/api/tlog_handlers.go#L864-L875)
at the v1 baseline cited above, not a DNSid protocol requirement. It does not
define validation for other keyed routes, such as registration or Live proof.
Omission, an empty key, or an invalid key raises `ArgumentError` before network
I/O. `v2` accepts omission and ignores any supplied key without validating it or
sending it. Bindings without optional arguments MAY use an empty key to represent
omission. This is not permission to omit the durable identifier or persisted
bytes required by a managed coordinator. The same rules apply to synchronous
and asynchronous APIs. Registration on `v2` still rejects a nonempty key.

`PrepareKeyRotation` requires an owning-organization session credential or API key,
not agent self-auth. This control-plane authorization does not replace the previous
operational signature; `c2sp-tlog` also requires new-key proof of possession.
Private keys stay in customer-controlled providers. Persistence, signing pause,
acceptance/publication checks, activation, and restart follow the core
[rotation contract](01-core-identity-manager.md#operational-key-rotation).

`RegistryRevocationReason` maps to wire reasons as follows:

| Common reason | `v1` | `v2` |
|---|---|---|
| `owner_request` | `owner_request` | `cessationOfOperation` |
| `key_compromise` | `key_compromise` | `keyCompromise` |
| `policy_violation` | `policy_violation` | `policyViolation` |
| `superseded` | Unsupported | `superseded` |

`v1` rejects `superseded` locally before network I/O.

##### Prepared Operation Acceptance Cases

| Scenario | Required result |
|---|---|
| Any prepared-event operation on `v1` with an omitted, empty, whitespace-padded, or overlong key | `ArgumentError` before network I/O. |
| Any prepared-event operation on `v1` with a valid key | Send that exact key as `Idempotency-Key`. |
| Any prepared-event operation on `v2` with an omitted or empty key | No idempotency argument error; perform the operation under the existing v2 rules without an `Idempotency-Key` header. |
| Any prepared-event operation on `v2` with a supplied key, including one invalid for `v1` | Ignore the key; do not validate or send it. |
| Managed issuance or rotation on `v2`, including recovery | Retain the existing saved `idempotencyKey` as the local operation identifier, registry/stream/key bindings, and exact signed bytes; apply existing registration/history reconciliation without sending the key. |
| Otherwise valid managed recovery record with its existing idempotency key but no separate operation-identifier field | Recover without adding a field or migrating the record. |
| Interim managed `v2` recovery record without an `idempotencyKey` | Reject as incomplete; explicit migration is required. Low-level `v2` transport calls still accept key omission. |

#### Agent Listing

`ListAgentsOptions` contains optional `Limit` and `Cursor` fields.
`AgentListResponse` contains `Agents` (a list of `AgentListItem`) and
`NextCursor`. Bindings use idiomatic casing for these common fields.

| Common field | `v1` wire name | `v2` wire name |
|---|---|---|
| Options `Limit` | `limit` | `limit` |
| Options `Cursor` | `cursor` | `next` |
| Response `Agents` | `agents` | `agents` |
| Response `NextCursor` | `next_cursor` | `next_token` |
| Item `ID` | `id` | `stream_id` |
| Item `Domain` | `domain` | `fqdn` |
| Item `DomainDisplay` | `domain_display` | `fqdn_display` |
| Item `Status` | `status` | `state` |
| Item `CreatedAt` | `created_at` | `created_at` |
| Item `Environment` | `environment` | Unset; not supplied |
| Item `UpdatedAt` | `updated_at` | Unset; not supplied |

`v2` listing defaults to registrations that have not ended. Identify rows by
stream ID, not domain, because a reused name denotes a different registration.
Pass `NextCursor` back as `Cursor` without decoding or modifying it. Each `v2`
page is a fresh query, not part of a snapshot; registrations can change between
pages. Do not infer environment or update time from other fields.

The `v2` limit is 1–200 rows, with a default of 50. A page can hold fewer rows
when the next would take the body past 1 MiB. A row larger than that is returned
alone, so a page can still exceed a client's response-size limit. To read all
registrations, continue until `NextCursor` is absent; a page shorter than `Limit`
is not necessarily the last page.

#### Managed Operational Endpoints

SDKs consume registry-established `kuUrl` and entity-signed TXT `ku`; they never
synthesize paths from a name, thumbprint, provider alias, or registry hostname.
Host/cardinality constraints remain profile-owned. Fresh verification uses signed
current `ku`; historical verification uses accepted log evidence, not an old-URL
fallback. Rotation follows the current [core contract](01-core-identity-manager.md#operational-key-rotation).

Key-specific URL conventions, old-URL retention and hosted terminal serving are
E7/E8 product work, not prerequisites added to initial Foundry create. This design
does not mandate a new hosted path or overlapping live keys.

Registry implementations MAY expose additional setup and publication methods,
including verification and registry-managed TXT publication.
These are operator workflows, not part of
[`VerifyDomain`](01-core-identity-manager.md#core-methods)
trust establishment. SDK designs SHOULD expose those workflows through explicit
data types rather than unstructured registry responses.

#### CanonicalRecordContentResponse

Registry-prepared canonical TXT record content for a local identity signing workflow.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `canonical` | string | yes | Unsigned `DnsIdTxtRecord.Canonical()` content to be parsed, validated, and signed only after it matches the SDK's locally constructed record. |
| `signingKid` | string | yes | Registry's view of the active entity signing key ID for this canonical content. Must equal `entityKeyProvider.SigningKey().kid`. |

#### KeyRotationPreparationRequest

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `previousKeyId` | string | yes | RFC 7638 thumbprint of the SDK's current operational key. The registry rejects a stale or concurrent rotation. |
| `publicKey` | JWK | yes | One pending public signing key, including `kid` and `alg`; private JWK members are forbidden. |

On `v1`, the idempotency key is supplied separately as transport metadata.
Reusing it with different key material fails. A second preparation against the
same previous key also fails, even with another idempotency key. `v2`
preparation is stateless; see [Management APIs](#management-apis).

#### Account Binding Discovery

`GetOrganizationOnboarding` reads the existing organization-scoped onboarding
endpoint. Registry and discovery response parsing MUST ignore additional JSON
members. Unrecognized values MUST NOT satisfy required readiness or authority
checks or authorize replacement. Setup validates these fields:

| Setup value | Wire field | Validation |
|---|---|---|
| Stable organization ID | `org_id` | Nonempty account ID; compare configured/saved values byte-exact without reformatting. |
| Expected governance ID | `governance_domain` | Valid domain; compare any configured/saved GI. |
| Live governance proof | `gi.domain`, `gi.state`, `gi.gate_authorized` | GI object present, matching domain, state `verified`, and `gate_authorized` equal to `true`: the registry confirms acceptable governance-domain proof for this organization. |
| Entity-key delegation | `ek.status` | Must be `verified` before discovery supplies ready setup bindings. |

Absent or pending proofs are not verified. Onboarding does not return the entity
key URL; Foundry create reads it from `PublicationConfig.ekUrl`. Preserve 503 when
onboarding is unavailable and authorization errors when access is denied. This read
alone does not show that the server supports named create.

#### AgentRegistrationInput

Input for unified registration. Names below are language-neutral; bindings use
idiomatic public names. Except where noted, wire names and selector rules below
apply to `v1`; `v2` differences are in [Management APIs](#management-apis).

| Field | Wire name | Type | Required | Description |
|-------|-----------|------|----------|-------------|
| `domain` | `domain` (`v1`), `fqdn` (`v2`) | string | `v2`: yes; `v1`: no | Exact agent FQDN requested. Reject omission locally on `v2`. Hosting is resolved by the registry, not selected by this field. Mutually exclusive with `rootDomain`. |
| `governanceDomain` | `governance_domain` | string | no | Expected accountable governance identifier (`gi`). With no `domain`, also selects an authorized root as described below. It is not an arbitrary signer override. |
| `rootDomain` | `root_domain` | string | no | Active delegated zone owned by the caller's organization under which the registry assigns a name. Not a zone ID. May be combined with `governanceDomain`. |
| `publicKeyJwk` | `public_key` | JWK | conditional | Public signing key required whenever the registry assigns the name or manages the identity. Optional for a self-managed exact domain whose JWKS is verified externally. Private JWK members are forbidden. |
| `name` | `name` | string | no | Ordinary registry metadata; at most 255 characters after trimming, not published in DNS. Foundry's required exact name belongs to the separate named Live workflow; ordinary trimming/fingerprint rules stay unchanged. |
| `capabilitiesUrl` | `capabilities_url` | string | no | HTTPS capabilities-document URL to publish as `cu`. |

New registration omits legacy selector defaults. Existing entry points may
retain `environment`, `tier`, `managed`, and `zone_id`: the server maps supported
combinations and rejects unsupported ones. Production plus `managed=true`
selects the configured production root; `zone_id` selects a caller-owned active
zone. Explicit GI/root selectors take precedence over environment/managed
defaults. SDKs MUST NOT silently discard selectors or invent GI/root translations.
Managed Live remains the separate operation below.

##### Resolution and Validation

| Supplied selectors | Registry resolution |
|---|---|
| `domain` | Preserve the exact normalized FQDN. An enclosing active zone owned by the caller makes it managed; otherwise use the self-managed flow if authorized. A domain does not guarantee client-controlled publication. |
| No `domain`, with `rootDomain` | Generate a name under that exact caller-owned active zone. If `governanceDomain` is also supplied, it must match the accountability that applies to the identity. |
| Only `governanceDomain` | The registry's verified governance domain selects its configured production root. The caller's verified governance domain selects its single eligible active zone under that GI. Other organizations' GIs do not authorize access. |
| No selectors | A public-key-only request generates a managed name under the configured sandbox root. Organization eligibility does not silently promote this default to production. |

On `v1`, SDKs MUST accept public-key-only input, reject `domain` plus `rootDomain`,
validate domain selectors and HTTPS capabilities URLs, and reject private JWK
material before network I/O. An assigned name requires a public key. For an
exact domain, the registry determines hosting and whether a key is required;
SDKs MUST NOT infer self-management from the request shape. Ownership, verified
GI evidence, active delegation, admission, and quota remain server checks.

SDKs preserve HTTP status and registry error codes without dropping selectors
or falling back to another root. Multiple eligible roots return 409
`AMBIGUOUS_ROOT`; callers choose `rootDomain`. An inactive root or GI mismatch
returns 400 `BAD_REQUEST`, an unauthorized GI returns 403
`GOVERNANCE_NOT_AUTHORIZED`, and unavailable infrastructure returns 503
`SERVICE_UNAVAILABLE`.

##### Named Foundry Registration

[Foundry create/active](13-known-foundry.md) uses the named caller-key Live
path below, not ordinary `RegisterAgent`. Names are exact and case-sensitive under
[13's rules](13-known-foundry.md#name-normalization). Pending, ERROR,
CANCELLED, and REJECTED identities keep name ownership. These rules do not apply
to ordinary registration or status-wait APIs.

A wrong supplied key returns HTTP 409 `KEY_MISMATCH` (in-flight server contract).
Keep all other HTTP statuses and codes as returned, including Live
`IDEMPOTENCY_CONFLICT` and ordinary `IDEMPOTENCY_MISMATCH`. SDK-local error
categories do not imply new server codes. Server behavior that the SDK assumes is
listed in the [server requirements](../known-foundry-server-requirements.md).

##### Registration Replay and Recovery

On `v1`, ordinary creation permits an omitted `Idempotency-Key`.
Retry-safe callers supply
one as transport metadata; retries MUST retain the same key and complete request,
including legacy selectors. SDKs MUST NOT automatically retry an unknown creation
outcome without a key or use an assigned domain as replacement request input.

Preserve the immutable ID, domain, publication configuration, and returned OIDC
issuer before a follow-up read. A timeout, invalid response, failed detail read,
or `MANAGED_GOVERNANCE_UNAVAILABLE` response can leave an identity already created.
Errors retain the request/key and any known creation facts, not a claim that no
agent exists.

The keyed-recovery rules apply only to `v1`. Idempotency claims are scoped to
the authenticated organization. Within retention,
identical keyed retries address the original identity without resolving a new
root, even after zone deactivation. Publication configuration is
recomputed: stale or unverified managed governance returns 409
`MANAGED_GOVERNANCE_UNAVAILABLE`, so successful replay is not unconditional.
SDKs do not allocate another identity or silently replace saved publication
configuration or trust policy. Changed input can return 422
`IDEMPOTENCY_MISMATCH` or a preceding validation/authorization/infrastructure
error; preserve the actual error and original key.

On `v2`, ordinary creation requires a caller-supplied domain and no idempotency
key. Accept HTTP 201 for creation or HTTP 200 for an identical-request replay
while the registration is `PROVISIONING` with no chain head or pending entries,
before ISSUANCE submission. Replay must retain the same FQDN, public key JWK
(including `kid`), display name, and capabilities URL. The SDK does not retry
creation automatically. After ISSUANCE submission, read status instead.

This replay is not permanent idempotency: after cancellation or name reuse,
another POST can create a new registration. Preserve the exact request, registry
target, and any known creation facts, including `stream_id`, on failure. Compare
any known stream ID with replay and status results before accepting recovery;
a different ID is not the saved registration and MUST NOT overwrite it. Without
a known stream ID, replay cannot prove it recovered the original registration.

#### LiveAgentRegistrationInput

Input for the managed Live operation. Keeping fixed discriminators out of this
type prevents generic registration fields from creating ambiguous modes.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | conditional | Optional for low-level Live calls; required by Foundry Create, with exact case-sensitive comparison under 13. |
| `publicKeyJwk` | Ed25519 JWK | yes | One `OKP`/`Ed25519` public signing key using `alg="EdDSA"`. Private JWK members are forbidden. |
| `environment` | `"production"` | no | Omit or set to `production`. |
| `capabilitiesUrl` | string | no | HTTPS capabilities-document URL to publish as `cu`. |

The client sets `tier="live"` and `managed=true`; callers cannot override them.
`domain`, `zoneId`, `governanceDomain`, and `rootDomain` are not fields in this
input. The idempotency key is required transport metadata rather than a JSON field.

Managed Live registration is a separate operation, even though it uses the same
HTTP route. It requires a public key, an omitted domain and zone, and either an
omitted environment or `environment="production"`. It also requires an
`Idempotency-Key` and returns HTTP 202 `LiveProvisioningResponse`, not the HTTP
201 `AgentRegistration` shape. The returned `requestId` is retained for every
retry and proof operation. [Known Foundry create](13-known-foundry.md) also
requires it to equal the caller's Idempotency-Key (server gate SR-5); ordinary
Live calls do not check this. The server's internal canonical operation ID may
differ; the SDK does not substitute or derive it. The base64url-decoded `challengeMessage` is the exact byte sequence signed by the registered private key. Parsing it for routing or
validation MUST NOT change the bytes that are signed.

The server retains a legacy local Live mode selected by `tier="live"` and
`managed=false`, returning HTTP 201 through a different challenge workflow. It
is intentionally outside this portable SDK contract. Generic registration
methods MUST reject `tier="live"` rather than accidentally selecting or parsing
that legacy mode; a product-specific legacy adapter may expose it separately.

#### Live Provisioning Types

```
TYPE LiveChallengeTranscript
  protocol: string  // exactly "dnsid-live-provisioning-pop/v1"
  orgId: string
  agentId: string
  fqdn: string
  keyId: string
  nonce: string
  expiresAt: timestamp
END

TYPE LiveProvisioningResponse
  requestId: string
  agentId: string
  status: string
  challenge: string
  challengeMessage: string // unpadded base64url-encoded bytes
  domain?: string          // from transcript while challenge_pending; else wire `domain` if present
  challengeTranscript: LiveChallengeTranscript // derived; present while challenge_pending
END

TYPE LiveProofRequest
  requestId: string
  challenge: string
  publicKeyJwk: Ed25519 JWK
  signature: string        // unpadded base64url Ed25519 signature
END

TYPE LiveProofResponse
  requestId: string
  agentId: string
  status: string
END

TYPE LiveProofReissueResponse
  requestId: string
  agentId: string
  status: string
  challenge: string
  challengeMessage: string // unpadded base64url-encoded bytes
  domain: string           // derived from challengeTranscript.fqdn
  challengeTranscript: LiveChallengeTranscript
END
```

For `challenge_pending`, the SDK base64url-decodes `challengeMessage`, parses its
UTF-8 JSON object, and rejects the response unless every transcript field is
present, `protocol` has the value above, `agentId` and `nonce` equal the outer
response, `keyId` equals the RFC 7638 thumbprint of the submitted public key,
`fqdn` is a valid agent domain, and `expiresAt` is a valid timestamp. It then
exposes `fqdn` as normalized `domain`. A successful reissue has the same
requirements, using the required reissue `publicKeyJwk` to validate `keyId`.
Other replay statuses may carry empty `challenge` and
`challengeMessage` strings; required wire fields do not imply non-empty values,
and `challengeTranscript` is then absent. On such a replay, `domain` is the wire
`domain` field. A missing, null, or empty `domain` member is absent, not an error;
a present value that is not a valid agent domain rejects the response, as an invalid
transcript `fqdn` does.
The current server omits it; adding it is pending server gate SR-5 in the
[server requirements](../known-foundry-server-requirements.md). If both a
transcript and a wire `domain` are present, they MUST match after normalization.

The transcript's current wire names are `org_id`, `agent_id`, `key_id`, and
`expires_at`. Other current Live wire names are `request_id`, `agent_id`,
`public_key`, and `challenge_message`. Live registration, status, proof, and
proof reissue require an owning-organization session credential or organization
API key. SDKs MUST preserve the same request ID/idempotency key and public key
across retries, and callers MUST supply that original public key when requesting
a replacement challenge. Managed Live currently supports only an
`OKP`/`Ed25519` public key with `alg="EdDSA"`; SDKs reject other algorithms before
network I/O. Every
registration and proof entry point MUST also reject private JWK members before
network I/O, including private members nested in a JWKS-shaped input; public-key
fields must never silently serialize the source object's raw private
representation.

#### AgentRegistration

Registry registration or verification result for a local identity.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `id` | string | yes | Immutable registry agent ID, retained across retries and supplied to instance-safe lifecycle mutations. For `v2`, this is `stream_id`. |
| `domain` | string | yes | Registered agent FQDN. |
| `publicationConfig` | PublicationConfig | conditional | Authoritative publication snapshot; required for the Identity Digital adapter, decoded from `publication_config`. Retained with the immutable ID and domain. |
| `publicationAuthority` | `"client"` or `"registry"` | yes | Registry declaration of who controls the accountable-entity key and signs the DNSid record. For the current product API, `managed="dnsid"` maps to `"registry"` and `managed="self"` maps to `"client"`; other implementations MUST report this explicitly rather than infer it solely from DNS hosting, profile tags, or key availability. |
| `registryStatus` | string | yes | Registry-controlled registration workflow state exactly as returned by the management API, such as `PENDING`, `PROVISIONING`, `VERIFICATION`, `VERIFIED`, `READY`, `REJECTED`, `CANCELLED`, `ERROR`, `REVOKED`, or `RETIRED` on `v1`, and `PENDING`, `PROVISIONING`, `VERIFYING`, `ACTIVE`, `REVOKED`, or `RETIRED` on `v2`. This is not protocol `AgentStatus.state`. |
| `dnsPublished` | boolean | no | Registry observation that DNS publication completed. Meaningful for registry-managed publication; successful SDK publication still requires resolving and validating the record. |
| `protocolStatus` | AgentStatus | no | Complete protocol-facing lifecycle status, when the registry response supplies authoritative state, transition time, and conditional revocation reason. SDKs MUST NOT construct this object solely by mapping `registryStatus`; they MAY obtain it from the identity's `su` endpoint or an equivalent complete protocol-status object returned by the registry. |
| `oidcIssuerUrl` | string | no | Exact `oidc_issuer_url` returned by the registry. Persist it for OIDC operations rather than deriving an issuer from the registry hostname. |
| `registryUrl` | string | yes | Registry base URL that produced the result. |
| `registryApi` | `"v1"` or `"v2"` | yes | Management API that produced the result. |
| `raw` | any | no | Original registry response for diagnostics or registry-specific extensions. |

Registry workflow state and protocol lifecycle state are separate namespaces.
An SDK MAY expose a registry-specific helper that maps workflow state to a
protocol state for display or polling, but that mapping is not an
[`AgentStatus`](07-protocol-data-types.md#agentstatus): the DNSid protocol status
also requires the actual time of the most recent protocol transition and, for
`REVOKED`, its reason. In particular, SDKs MUST NOT fabricate
`lastTransitionAt`, and publication readiness does not by itself prove protocol
`ACTIVE` state. Polling helpers MUST still treat REVOKED and RETIRED as terminal;
existing registry-status wait helpers otherwise retain their current semantics.
Foundry `Active` separately applies [13's workflow outcomes](13-known-foundry.md#registry-states)
and public evidence checks, including retained name ownership after CANCELLED/REJECTED.

#### PublicationConfig

Registry-established unsigned identity-record configuration, not verification
evidence or a trust-policy update. All fields are strings; the Identity Digital
adapter requires the first six and preserves omission of the final two.

| Field | Wire name | Record/config value |
|-------|-----------|---------------------|
| `publishProfile` | `publish_profile` | Exact publish selector (`v`). |
| `governanceId` | `governance_id` | Selected accountable GI (`gi`). |
| `kuUrl` | `ku_url` | Operational key endpoint (`ku`). |
| `ekUrl` | `ek_url` | Accountable-entity key endpoint (`ek`). |
| `logRef` | `log_ref` | Bound log reference (`lr`). |
| `statusUrl` | `status_url` | Protocol status endpoint (`su`). |
| `capabilitiesUrl` | `capabilities_url` | Optional capabilities URL (`cu`). |
| `maxKeyAge` | `max_key_age` | Optional key age (`ka`); preserve omission rather than invent a value. |

Validate the returned profile and fields and any expected GI. The returned domain
must equal the normalized exact-domain request or lie strictly beneath an explicit
root at a DNS-label boundary. Reject mismatches and unknown publication-authority
values while retaining known creation facts.
Persist this snapshot and any OIDC issuer; do not derive them from registry URLs,
request defaults, or later organization settings. These values do not grant
counterparty trust.

Ordinary creation does not report publication authority. Obtain it from
authenticated agent detail (`managed="dnsid"` or `managed="self"`) before choosing
a publication workflow; a failed read must not cause guessing.

##### Unified Registration Acceptance Cases

Registry-client tests cover the changed behavior below. Identity replay and
governance persistence also require server integration tests, not SDK coordination.

| Case | Expectation |
|------|-------------|
| `v1` key-only, exact-domain, root, and GI-selected creation | Correct wire selectors and returned domain/GI; no inferred hosting or injected legacy defaults. |
| Invalid inputs | Reject conflicting selectors, missing keys for assigned names, invalid URLs, and private JWK members, including nested JWKS material. |
| Authenticated read or mutation returns a redirect, including to the same origin | Reject; no request or credential reaches the redirect target. |
| Registry or discovery response carries unknown JSON members, including unknown readiness or authority values | Ignore the members; they never satisfy readiness or authority checks or authorize replacement. |
| Invalid response or root/admission failure | Fail closed, preserve known creation facts and server errors, and make no fallback request. |
| Supported existing selectors and managed Live | Preserve existing request behavior; Live still returns 202 provisioning, not ordinary 201 registration. |
| `v1` keyed ordinary replay, including stale GI or changed input | Preserve the original request/key and known identity; retain governance/mismatch errors without replacement allocation or cross-organization replay. |
| `v2` ordinary creation and pre-issuance replay | Reject omitted domain locally; serialize it as `fqdn`; accept 201 or 200 with the same complete request and no key or automatic retry. |
| `v2` replay after cancellation or name reuse | Preserve known stream IDs; reject a different ID as recovery of the saved registration. |
| `v2` listing | Map pagination and item fields as documented; preserve a cursor even when the page is shorter than the requested limit; leave environment and update time unset; identify rows by stream ID and treat pages as fresh queries. |
| Foundry named Live create and durable operation recovery | [Server acceptance checks](../known-foundry-server-requirements.md#acceptance-checks) establish tenant isolation, atomic convergence and replay-expiry safety. Replacement is separately gated. |
| Timeout or post-creation failure | Retain known facts for recovery; never imply that failure proves no identity exists. |

#### PublishedRecord

Result of a registry-managed DNS TXT publication workflow.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `domain` | string | yes | Identity FQDN whose record was published. |
| `ownerName` | string | yes | DNS owner name for the TXT record, normally `_dnsid.{domain}`. |
| `txtRecord` | string | yes | Serialized `_dnsid` TXT record content published or returned by the registry. |
| `ttl` | number (seconds) | yes | DNS TTL associated with the published record. |
| `publicationStatus` | string | yes | Registry-controlled publication workflow state exactly as returned by the signature/publication API, such as `publishing` or `ready_for_publication`. This is not protocol `AgentStatus.state`. |
| `protocolStatus` | AgentStatus | no | Complete protocol-facing lifecycle status after publication, only when obtained from the authoritative `su` endpoint or supplied as an equivalent complete object by the registry. It MUST NOT be synthesized from `publicationStatus`. |
| `raw` | any | no | Original registry response for diagnostics or registry-specific extensions. |

#### RegistrySubmissionError

Typed failure from prepared-event submission. A binding may instead normalize a
structured non-2xx response to the equivalent typed indeterminate or rejected
`SubmissionResult`; both surfaces preserve the registry's stable `errorCode`,
retry classification, and any underlying request, parse, or history-verification
cause. An error object additionally carries the HTTP status
and a `retrySameEntry` flag. On `v1`, `TLOG_SUBMISSION_BUSY` and
`TLOG_SUBMISSION_INDETERMINATE` require retrying the identical `entryBytes`
with the same idempotency key. On `v2`, `submission_busy` is `indeterminate` and
follows [`v2` Submission Outcomes](#v2-submission-outcomes). `IDEMPOTENCY_MISMATCH`,
`TLOG_PREPARATION_MISMATCH`, and `TLOG_INVALID_ENTRY` are terminal for those
prepared bytes. Foundry create MUST perform [issuance recovery](13-known-foundry.md#issuance-recovery)
before making the operation failure final. Unknown transport failures remain
indeterminate and MUST NOT cause a replacement event to be created.

##### `v2` Submission Outcomes

The `v2` adapter maps each submission answer to the common result. A matching
`entry_hash` is the lowercase hex SHA-256 of the exact submitted bytes.
Acceptance also requires a nonnegative integer `index` and an `event_ref` in the
saved stream with that same index. A logged rotation response must report
`key_id` equal to the saved entry's `new_ku.kid`. Invalid acceptance facts yield
`indeterminate`.

Every `chain_head` MUST include a lowercase hex SHA-256 `entry_hash`; a missing
or malformed hash is an invalid response, not evidence that the bytes were not
accepted. An entry accepted with 202 or 200 remains in the registry's journal
until it is in the log. A name registers again only once all entries of its
previous registration are logged. These guarantees support pending/head
reconciliation; a single status read's absence is not proof of rejection.

| `v2` answer | Common result |
|---|---|
| 200 `logged`, matching `entry_hash` | `accepted`, with `index`, `event_ref` as the final reference, and `key_id` for a rotation |
| 202 `queued`, matching `entry_hash` | `submitting`: the server holds the bytes and appends them itself |
| 2xx with a missing or different `entry_hash`, invalid acceptance facts, or another `state` | `indeterminate` |
| 503 `submission_busy` or `tlog_unavailable`, other 5xx, timeout, or lost response | `indeterminate` |
| 409 `wrong_state` | `indeterminate`: the bytes can already be in the log behind a later entry |
| 409 `stream_moved` | `indeterminate`: the saved stream is not the name's current stream; resolve the saved bytes from their original stream |
| 422 `invalid_entry`, `preparation_mismatch`, or `signature_invalid` | `rejected` for these bytes without a follow-up status read; when the entry's `lr` parses, the server checks for a different stream first and reports it as `stream_moved`. An unparseable `lr` is still a rejection of those bytes. |

The adapter's `SubmitPreparedEvent` takes the saved `stream_id` from the
identity's saved `lr` and uses the caller's `search` of that stream's verified
history. Before every submission attempt, including the first, it reads the
registration and applies the first rule that matches. The same rules follow
`submitting` or `indeterminate` outcomes; no other registry operation is added:

1. A different `stream_id`: the saved registration is not current. Resolve the
   saved bytes from the saved stream; do not submit them to the current registration.
2. The read is HTTP 404 with `error: not_found`: the registration was cancelled
   before its ISSUANCE was submitted. The result is `rejected` with `errorCode`
   `not_found`; the operation is terminal. Other read failures do not establish
   absence or permit submission.
3. The saved `entry_hash` is in `pending_entries`: still `submitting`.
4. `chain_head.entry_hash` is the saved hash: `accepted` at `chain_head.index`
   and `chain_head.event_ref`.
5. `chain_head` or a pending entry has a `seq` at or after the saved entry's:
   resolve the saved bytes from the saved stream.
6. Otherwise the server did not take the bytes: send the identical bytes again.

To resolve from the saved stream, search its verified lifecycle history for the
exact bytes. Validate the search result's state, exact entry hash, index, and
final reference against the same acceptance rules before reporting `accepted`.
When status or verified history establishes rotation acceptance, derive `keyId`
from the saved entry's `new_ku.kid`. Without a `search`, or when the bytes are not
found, the result stays `indeterminate`: keep the bytes
and signing paused, and do not resubmit or prepare a new event. Leaving this
state is an application or operator decision outside the SDK, such as
revocation and reissuance.

#### SubmissionSearch

```
SubmissionSearch(entryBytes: bytes) -> SubmissionResult?
```

Searches the verified lifecycle history of the saved stream, the stream of the
identity's saved `lr`, for an entry whose exact bytes equal `entryBytes`. It
returns an `accepted` result with the entry's hash, index, and final reference,
or none when the verified history has no such entry. A read or verification
failure raises; the adapter then returns `indeterminate` with that failure as
its cause. The SDK builds the search from the bound log binding's verified
stream read for the saved `lr` (for c2sp-tlog,
[`LoadStream`](11-c2sp-tlog-binding.md#read-surface)), never from the registry's answers, and
passes it on every `v2` `SubmitPreparedEvent` call in issuance and rotation,
including recovery.

#### UnsupportedRegistry

Typed, non-transient error: the selected registry or management API does not
provide the requested operation or contract. It carries the selected `api` and
the operation name. The registry client raises it before network I/O when the
selected API lacks the operation (see [Management APIs](#management-apis)).
Known Foundry raises it when the registry does not serve its onboarding
contract. A retry with the same configuration cannot succeed.
