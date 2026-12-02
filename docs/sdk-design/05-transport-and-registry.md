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
  configuration. It does not apply to injected fetchers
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

### Management Contract Selection

SDKs support two explicit registry management contracts. These are operator API
profiles, not DNSid protocol versions or a claim that one replaces the other.

| `RegistryConfig.api` | Management prefix | Contract |
|---|---|---|
| `v1` (default when omitted) | `/api/v1` | Identity Digital DNSid API, including its local registry. |
| `v2` | `/v2` | [Open DNSid Server](https://github.com/dnsid-ai/server) API. |

Unknown values fail at construction with `ArgumentError`. Selection does not
probe routes, follow redirects, or fall back after 404, 405, authorization,
validation, or transport failures. The configured base URL excludes the management
prefix; adapters join it with the selected prefix and the operation path from
[Operation Routes](#operation-routes) once. The `v2`
[contract version check](#v2-contract-version) is a fail-closed guard, not
selection: it never changes the API, a route, or the supported operations.
Selection MUST NOT rewrite public `ku`, `ek`, `su`, capabilities or log URLs,
change `v=` or `lr`, infer an OIDC issuer, or select verification trust.

Keep one registration/result model and the existing log binding. Each management
adapter owns request encoding, response decoding, supported operations, error
classification, and recovery rules. A fixed table for these two profiles is
sufficient; no runtime capability-discovery protocol or caller-defined capability
flags are required. SDK wrappers and injected clients MUST supply the effective
management contract to managed workflows. An optional method whose absence
silently means `v1` is insufficient. Validate required confirmation dependencies
before allocating keys, preparing events, or making mutations.

#### `v2` Contract Version

The open server is pre-1.0 and changes its contract between minor versions:
contract `0.3.0` moved both prepare routes and removed the record, signature,
and reject routes of `0.2.0`. Under `/v2`, an unknown route answers 404
`not_found`, the same code as an unknown agent, so route drift cannot be told
apart from a missing registration. This design describes `v2` contract `0.3.0`
(server commit `f254d47`).

The server serves its contract at unauthenticated `GET {registryUrl}/openapi.json`;
`info.version` names the contract it speaks. Each SDK release lists the exact `v2`
contract versions its adapter implements. Before the first `/v2` request a client
makes, the adapter reads this document once:

- without credentials, under the same transport policy, redirect rejection,
  deadline, and decoded-size limit as management calls;
- a version that is not listed, a missing or malformed `info.version`, or a 4xx
  answer (a server older than `0.3.0` has no such route) returns
  `UnsupportedRegistry` naming the served version, before any management request,
  preparation, or key generation;
- a 5xx answer or transport failure is returned as that failure, and the next
  call reads again;
- a match is kept for the lifetime of that client. A resumed operation builds a
  new client and checks again.

The document is not trust input. It never selects `v1`, enables an operation,
or changes a route; it only stops an adapter from speaking a contract it does
not implement. `v1` has no such check. A version failure is not a submission
outcome: a saved operation stays unresolved, keeps its bytes, and is not marked
terminally failed.

#### Operation Routes

Adapters build each path from this table. They MUST NOT derive a `v2` path from
a `v1` path by replacing the prefix; the routes differ.

| Operation | `v1` | `v2` (contract `0.3.0`) |
|---|---|---|
| `RegisterAgent` | `POST /api/v1/agent` | `POST /v2/agent` |
| `GetRegistration` | `GET /api/v1/agent/{domain}/status` | `GET /v2/agent/{domain}/status` |
| `CanonicalRecordContent` | `POST /api/v1/agent/{domain}/record` | None; `UnsupportedRegistry` |
| `PublishSignature` | `POST /api/v1/agent/{domain}/signature` | None; `UnsupportedRegistry` |
| `PrepareIssuance` | `GET /api/v1/agent/{domain}/tlog/issuance/prepare` | `GET /v2/agent/{domain}/prepare/issuance` |
| `PrepareKeyRotation` | `POST /api/v1/agent/{domain}/tlog/key-rotation/prepare` | `POST /v2/agent/{domain}/prepare/key-rotation` |
| `SubmitPreparedEvent` | `POST /api/v1/agent/{domain}/tlog/events` | `POST /v2/agent/{domain}/tlog/events` |
| `RevokeAgent`, `RetireAgent`, cancel | Product routes below | Routes exist; disabled under [Registration Instance Safety](#registration-instance-safety) |
| Unregister | `DELETE /api/v1/agent/{domain}` | None; `UnsupportedRegistry` |

`{domain}` is one percent-encoded path segment. Product-only operations
(onboarding, Live, proof, verification, challenge) have only `v1` routes.

`v2` wire rules for contract `0.3.0`:

- Every error is `{error, message}`; `error` is the stable code the adapter
  classifies. Preserve the HTTP status, the code, and the message.
- The contract defines no `Idempotency-Key`. The `v2` adapter does not send it
  on any request. A key passed to a common method stays the SDK's local operation
  identifier.
- Creation answers HTTP 201 with `id`, `domain`, `publication_config`, and
  `issuance_entry`, the prepared ISSUANCE bytes in standard base64 (not base64url).
- A submission answers 202 `submitting` or 200 `accepted`, always with
  `entry_hash`, the lowercase hex SHA-256 of the exact submitted bytes; `accepted`
  adds `index`, `lr` (the final event reference), and `key_id` for a rotation.
  There is no `error_code` member and no other state.
- Management detail carries `chain_head` with `type`, `index`, `event_id`, and
  `lr` (the final event reference), and `chain_record_status`. Both are
  untrusted hints under
  [11](11-c2sp-tlog-binding.md#proof-backed-submission-confirmation).
- Every timestamp is UTC with whole seconds.

#### Supported Operations

This table describes the reviewed contracts (`v2` contract `0.3.0`), not future
server features. An unsupported operation returns a typed `UnsupportedRegistry`
error identifying the contract and operation before network I/O or key
generation. It MUST NOT silently discard input or substitute a different workflow.

Every SDK surface raises the same `UnsupportedRegistry` type for this condition,
including product modules such as Foundry. A module MAY raise a subtype that adds
context, but a caller that catches the core type catches every unsupported-contract
failure.

| Operation or guarantee | `v1` | `v2` |
|---|---|---|
| Ordinary creation | HTTP 201; optional keyed replay | HTTP 201; no keyed replay; omitted domain allocates a name |
| Registration inputs | Selectors and metadata described below | Domain, public key, name, capabilities URL; managed publication only |
| GI/root/zone/tier/environment selectors and nonempty metadata | Supported as documented below | Reject locally: server ignores these fields |
| Registration authority | Read management detail | Read management detail; anonymous access permitted only for explicitly configured loopback use |
| Account onboarding, Live/proof, Foundry, client signature publication, audit/operational administration, remote verification | Product operations as documented | Unsupported by this adapter |
| List, detail, issuance preparation, rotation preparation, event submission | Supported | Supported |
| Canonical record read (`/record`) | Supported | Unsupported: no route in `0.3.0`; the registry signs managed records |
| Revoke, retire, cancel | Existing product behavior | Disabled until atomic registration-instance protection exists |
| Unregister | Existing product behavior | Unsupported: no route |
| Issuance preparation | GET; durable keyed preparation | GET; deterministic from registration until issued; reserves nothing |
| Rotation preparation | Durable keyed reservation | Stateless POST; calls in different seconds may differ; reserves nothing |
| Submission recovery | Durable keyed result replay | Exact-byte journal acknowledgment, then proof-backed observation |
| OIDC | Separate issuer/profile | No issuer in the reviewed server; not a protocol or permanent adapter prohibition |

For `v2`, an operational public key is required even with an exact domain.
Omission of `managed` or `managed=true` selects registry publication;
`managed=false` is unsupported. Preserve the name as metadata, not a replay or
ownership identifier. Unknown response members are ignored; unknown authority or
readiness values never satisfy checks. Credentials are operator authorization,
not lifecycle signatures. Non-loopback deployments require explicit credentials;
a failed authenticated request never falls back to anonymous access.

#### Registration Instance Safety

A management `id` is opaque and is not universally immutable. The `v2` server
uses the FQDN as both `id` and `domain`, reuses it after termination, and assigns
a fresh C2SP stream. Save the registry URL, explicit resolved API, returned ID,
domain, original `publicationConfig.logRef`, publication snapshot, and key bindings
as one registration context. For C2SP workflows, the original stream distinguishes
same-name registrations; the FQDN or public key alone does not.

A destructive mutation or retry MUST name an immutable instance or carry an
expected-instance condition that the server checks atomically with the mutation.
A preflight status read cannot remove the replacement race. Until `v2` offers
such a condition, revoke, retire, cancel, and unregister remain unsupported even
on a first attempt. Do not emulate them with direct log appends. Adding this
server guarantee is required for full lifecycle management with both APIs.

In `v2` contract `0.3.0`, revoke takes only `{reason}` with one of the
specification's four codes (`keyCompromise`, `policyViolation`, `superseded`,
`cessationOfOperation`); cancel and retire take no body; no route carries an
instance condition; and there is no unregister route. The condition SDKs need is
the original stream from the saved `publicationConfig.logRef`, checked by the
server in the same transaction as the mutation. The FQDN, a status preflight, or
an `id` that equals the FQDN does not meet it.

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
| `registryUrl` | string | no | Base URL, without the management prefix, for managing the local identity's registration and publication. Never used by `VerifyDomain` to validate external identities. HTTPS is required except for plain HTTP to a literal loopback host (`localhost`, `127.0.0.1`, `[::1]`); userinfo, query, and fragment are rejected. With `v1`, the constructor MAY default to `http://127.0.0.1:7755` when absent. `v2` requires an explicit URL. Populated from `DNSID_REGISTRY_URL` per [12](12-configuration-loading.md#environment-variables). |
| `api` | `"v1"` or `"v2"` | no | Management contract, default `v1`. Populated from `DNSID_REGISTRY_API`. It changes management behavior, not protocol verification or trust. |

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

Every management read during publication waiting MUST retain and compare the
original registration-instance binding. A later same-name registration is not
completion of this operation. Public confirmation also checks the saved domain,
publication configuration, and expected operational key or its verified successor;
a valid record for another registration is not success.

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
    IF registration.registryStatus == "READY" AND registration.dnsPublished THEN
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
  operationId: string
  identityInstanceId: string      // immutable ID or original stream binding, not a reusable FQDN
  registryUrl: string
  registryApi: v1 | v2
  confirmationMode: keyed_replay | proof_observation
  domain: string
  operationType: issuance | key_rotation | revocation | retirement | migration
  semanticIntent: object          // immutable after preparation
  desiredStateBySystem: map[string]any
  observedStateBySystem: map[string]any
  preparedEntryBytes?: bytes
  completedEntryBytes?: bytes
  entryHash?: string
  idempotencyKey?: string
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

Persist the resolved management target and confirmation mode before submission.
Resume MUST validate them against injected clients and saved registration context;
changed deployment configuration cannot move an operation to another URL, API,
account, or stream. Restoring proof observation is mandatory when saved state
requires it. Credentials remain separate secrets and may be refreshed for the
same authorized context.

Records and snapshots written before management selection existed have no
`registryApi`, `registryUrl`, or `confirmationMode`. An empty string counts as
absent. Such a record is `v1` with `keyed_replay`, because `v1` was the only
contract when it was written. Its URL is not inferred:

- A standalone issuance or rotation record resumes only after the caller supplies
  the target through an explicit recovery input, not from current environment or
  file settings. The SDK writes that target into the record before any request,
  and later resumes validate against it.
- A record inside an enclosing document that already holds a validated registry
  URL, such as a Foundry recovery document, takes the URL from that document.
- A publication snapshot without `registryApi` is `v1`; it binds to the target of
  the `v1` client that waits on it. A `v2` client rejects it.

A record that names a target never falls back to these rules.

An unknown append outcome is recovered under the selected adapter's rules using
only the identical saved entry bytes. `v1` retains the same idempotency key;
`v2` does not gain replay guarantees from that header. After a `v2` journal
acknowledgment, the registry owns append recovery and the SDK observes rather
than posts again. Before acknowledgment, reconcile first; an exact-byte retry is
permitted if the outcome remains unknown, never a new event or direct append.
Once submission may have begun, never regenerate timestamps, signatures, or chain
metadata. Expired `v1` preparations may be replaced only under
[11's durable reclaimability rules](11-c2sp-tlog-binding.md#submission-and-idempotency).
Stateless preparation does not grant permission to replace possibly submitted bytes.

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
the redirect target. The same rule applies to anonymous loopback management calls,
including when a caller supplies the HTTP client. Caller middleware MUST NOT
replay unkeyed creation automatically. Only the documented literal loopback registry permits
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
  // Resolve api once. managementBase = registryUrl + selected management prefix.
  // Paths come from Operation Routes; managementBase marks a path both APIs share.
  // v2 checks the contract version before its first request.
  // The operation signatures below are common SDK names. The detailed product
  // workflows, keyed replay, and organization authorization describe v1 unless
  // qualified by Management Contract Selection.

RegistryClient.RegisterAgent(input: AgentRegistrationInput,
                             idempotencyKey?: string) -> AgentRegistration
  // POST {managementBase}/agent. Accept only HTTP 201.
  // v1: send a supplied idempotencyKey as a header, not JSON. v2: reject it.
  // Preserve creation facts before reading management detail to obtain
  // publicationAuthority. See PublicationConfig and Registration Replay and Recovery.
  // Foundry Create/Active in 13 uses RegisterLiveAgent instead of this ordinary flow.

RegistryClient.GetOrganizationOnboarding() -> OrganizationOnboardingResponse
  // GET {baseUrl}/api/v1/org/onboarding with an organization API key or admin session.
  // Explicit account read; no agent creation or constructor/loader side effects.
  // Use the configured transport policies, deadline, and cancellation budget.

RegistryClient.GetRegistration(domain: string) -> AgentRegistration
  // GET {managementBase}/agent/{domain}/status. v1 requires an owning-organization
  // session credential or organization API key; v2 uses operator authorization,
  // with anonymous access only for configured loopback use. Live responses can contain a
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
  // v1 only: POST {baseUrl}/api/v1/agent/{domain}/record with JSON body
  // { "signingKid": signingKid }. v2: UnsupportedRegistry before network I/O.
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
                               idempotencyKey: string) -> PreparedRegistryEvent
  // v1: GET {baseUrl}/api/v1/agent/{domain}/tlog/issuance/prepare with no request
  // body and the Idempotency-Key header. v2: GET {baseUrl}/v2/agent/{domain}/prepare/issuance
  // with no body and no Idempotency-Key; it provides no keyed preparation replay.
  // The registry uses the authenticated identity's previously registered
  // operational public key and returns the exact partially signed canonical JCS
  // entry bytes as the response body. Treat the body as untrusted input.
  // Parse the entry with the bound log implementation against the reference in
  // its signed lr field, independently reproduce signedBytes, verify the domain,
  // governance identity, accountable-entity key and signature, local operational
  // public key, log context, and seq=0, then add only the operational signature.
  // A v1 retry uses the same idempotency key and receives byte-identical prepared
  // content unless durable server state permits reclaiming an expired preparation
  // under 11: Submission and Idempotency. Submission uses exact persisted completed bytes.

RegistryClient.PrepareKeyRotation(domain: string, request: KeyRotationPreparationRequest,
                                  idempotencyKey: string) -> PreparedRegistryEvent
  // v1: POST {baseUrl}/api/v1/agent/{domain}/tlog/key-rotation/prepare with the
  // Idempotency-Key header. v2: POST {baseUrl}/v2/agent/{domain}/prepare/key-rotation
  // with no Idempotency-Key; it reserves nothing at preparation.
  // Encode request using wire fields previous_key_id and public_key.
  // Treat the returned envelope as untrusted input. Parse it with the bound log
  // implementation against the identity's verified log reference, independently reproduce signedBytes, verify the domain,
  // previous key, new key, log context, and stream-chain fields, then add the
  // previous-key authorization and every binding-owned signature.

RegistryClient.RevokeAgent(domain: string, agentId: string, reason: RegistryRevocationReason) -> LifecycleResponse
  // v1 only: POST {baseUrl}/api/v1/agent/{domain}/revoke with JSON body
  // { "agent_id": agentId, "reason": reason }. v2: UnsupportedRegistry until
  // Registration Instance Safety is met.
  // The registry persists REVOKED before scheduling cleanup and transparency-log
  // convergence. The SDK MUST NOT prepare or append a second REVOCATION event.
  // If scheduling fails after persistence, the registry returns a retryable error.
  // Retries carry the immutable agent ID because the domain may have been
  // re-registered. The same identity and reason schedule one durable coordinator;
  // a different reason is a conflict.

RegistryClient.RetireAgent(domain: string, agentId: string) -> LifecycleResponse
  // v1 only: POST {baseUrl}/api/v1/agent/{domain}/retire with JSON body
  // { "agent_id": agentId }. v2: UnsupportedRegistry, as for RevokeAgent. The immutable agent ID prevents a retry from
  // retiring a replacement identity registered under the same domain. The
  // registry owns RETIREMENT append and convergence; the SDK MUST NOT append one.

RegistryClient.SubmitPreparedEvent(domain: string, entryBytes: bytes,
                                   idempotencyKey: string) -> SubmissionResult
  // POST {managementBase}/agent/{domain}/tlog/events with entryBytes as the exact
  // application/json request body. v1 sends Idempotency-Key; v2 does not send it.
  // Recover only the same complete canonical bytes under the adapter's rules;
  // v2 journal acknowledgment requires proof observation, not another POST.
  // A non-2xx response is normalized to a typed indeterminate/rejected
  // SubmissionResult or raises RegistrySubmissionError after preserving the
  // registry error code and retry classification. It is not reduced to a generic
  // HTTP error and is never reported as an accepted result.
```

For `v1`, `PrepareKeyRotation` requires an owning-organization session credential
or API key; `v2` uses its configured operator authorization. Neither uses agent
self-auth as a substitute for management authorization. This control-plane authorization does not replace the previous
operational signature; `c2sp-tlog` also requires new-key proof of possession.
Private keys stay in customer-controlled providers. Persistence, signing pause,
acceptance/publication checks, activation, and restart follow the core
[rotation contract](01-core-identity-manager.md#operational-key-rotation).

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

For `v1`, the idempotency key is supplied separately as transport metadata.
Reusing it with different key material fails. A second preparation against the
same previous key also fails, even with another idempotency key. `v2` does not
reserve a slot at preparation; it enforces the predecessor and key bindings
atomically when admitting the signed bytes.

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
idiomatic public names and serialize the exact JSON wire names shown. Selector
resolution below describes `v1`; `v2` accepts only the subset in
[Supported Operations](#supported-operations).

| Field | Wire name | Type | Required | Description |
|-------|-----------|------|----------|-------------|
| `domain` | `domain` | string | no | Exact agent FQDN requested. Hosting is resolved by the registry, not selected by this field. Mutually exclusive with `rootDomain`. |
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

SDKs MUST accept public-key-only input, reject `domain` plus `rootDomain`,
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

For `v1`, ordinary creation permits an omitted `Idempotency-Key`. Retry-safe callers supply
one as transport metadata; retries MUST retain the same key and complete request,
including legacy selectors. SDKs MUST NOT automatically retry an unknown creation
outcome without a key or use an assigned domain as replacement request input.

Preserve the immutable ID, domain, publication configuration, and returned OIDC
issuer before a follow-up read. A timeout, invalid response, failed detail read,
or `MANAGED_GOVERNANCE_UNAVAILABLE` response can leave an identity already created.
Errors retain the normalized exact request, key if applicable, registry URL,
resolved API, and any known creation facts, not a claim that no agent exists.
Preserve these before a follow-up read, including when response validation fails.

For `v2`, reject a nonempty creation idempotency key locally. A timeout or failed
read is not permission to create again. If a domain and original stream survived,
reconcile read-only detail and verified issuance evidence against the saved
operational key and registration context. Reject follow-up detail that identifies
another stream, even when ID and domain match. If the assigned-domain response
was lost completely, report an unresolved outcome; do not infer ownership from a
name, list order, matching key alone, or a later `agent_exists` error. Neither the
SDK nor its HTTP middleware automatically retries unkeyed creation.

Idempotency claims are scoped to the authenticated organization. Within retention,
identical keyed retries address the original identity without resolving a new
root, even after zone deactivation. Publication configuration is
recomputed: stale or unverified managed governance returns 409
`MANAGED_GOVERNANCE_UNAVAILABLE`, so successful replay is not unconditional.
SDKs do not allocate another identity or silently replace saved publication
configuration or trust policy. Changed input can return 422
`IDEMPOTENCY_MISMATCH` or a preceding validation/authorization/infrastructure
error; preserve the actual error and original key.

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
| `id` | string | yes | Opaque registry agent ID. Immutable for `v1`; reusable FQDN for `v2`. Not sufficient by itself for instance-safe mutations across adapters. |
| `domain` | string | yes | Registered agent FQDN. |
| `publicationConfig` | PublicationConfig | conditional | Authoritative publication snapshot; required for both adapters, decoded from `publication_config`. Retain the original stream binding with ID and domain. |
| `publicationAuthority` | `"client"` or `"registry"` | yes | Registry declaration of who controls the accountable-entity key and signs the DNSid record. For the current product API, `managed="dnsid"` maps to `"registry"` and `managed="self"` maps to `"client"`; other implementations MUST report this explicitly rather than infer it solely from DNS hosting, profile tags, or key availability. |
| `registryStatus` | string | yes | Registry-controlled registration workflow state exactly as returned by the management API, such as `PENDING`, `PROVISIONING`, `VERIFICATION`, `VERIFIED`, `READY`, `REJECTED`, `CANCELLED`, `ERROR`, `REVOKED`, or `RETIRED`. This is not protocol `AgentStatus.state`. |
| `dnsPublished` | boolean | no | Registry observation that DNS publication completed. Meaningful for registry-managed publication; successful SDK publication still requires resolving and validating the record. |
| `protocolStatus` | AgentStatus | no | Complete protocol-facing lifecycle status, when the registry response supplies authoritative state, transition time, and conditional revocation reason. SDKs MUST NOT construct this object solely by mapping `registryStatus`; they MAY obtain it from the identity's `su` endpoint or an equivalent complete protocol-status object returned by the registry. |
| `oidcIssuerUrl` | string | no | Exact `oidc_issuer_url` returned by the registry. Persist it for OIDC operations rather than deriving an issuer from the registry hostname. |
| `registryUrl` | string | yes | Registry base URL that produced the result. |
| `registryApi` | `"v1"` or `"v2"` | yes | Resolved management contract, including `v1` when defaulted. Persist with the result for recovery. |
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
evidence or a trust-policy update. All fields are strings; both management
adapters require the first six and preserve omission of the final two.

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
management detail (`managed="dnsid"` or `managed="self"`), authenticated except
for explicitly configured `v2` loopback access, before choosing
a publication workflow; a failed read must not cause guessing.

##### Unified Registration Acceptance Cases

Registry-client tests cover the changed behavior below. Identity replay and
governance persistence also require server integration tests, not SDK coordination.

| Case | Expectation |
|------|-------------|
| Key-only, exact-domain, root, and GI-selected creation | Correct wire selectors and returned domain/GI; no inferred hosting or injected legacy defaults. |
| Invalid inputs | Reject conflicting selectors, missing keys for assigned names, invalid URLs, and private JWK members, including nested JWKS material. |
| Authenticated read or mutation returns a redirect, including to the same origin | Reject; no request or credential reaches the redirect target. |
| Registry or discovery response carries unknown JSON members, including unknown readiness or authority values | Ignore the members; they never satisfy readiness or authority checks or authorize replacement. |
| Invalid response or root/admission failure | Fail closed, preserve known creation facts and server errors, and make no fallback request. |
| Supported existing selectors and managed Live | Preserve existing request behavior; Live still returns 202 provisioning, not ordinary 201 registration. |
| Keyed ordinary replay, including stale GI or changed input | Preserve the original request/key and known identity; retain governance/mismatch errors without replacement allocation or cross-organization replay. |
| Foundry named Live create and durable operation recovery | [Server acceptance checks](../known-foundry-server-requirements.md#acceptance-checks) establish tenant isolation, atomic convergence and replay-expiry safety. Replacement is separately gated. |
| Timeout or post-creation failure | Retain normalized request, URL/API, and known facts for recovery; never imply that failure proves no identity exists. |
| Both APIs, including wrapped/injected clients | Same common result and prepared-event validation boundary; effective contract is explicit, never inferred from a concrete class. |
| Unknown API, `v2` without URL, unsupported selectors/operations | Fail locally without probes, mutation, fallback, or key generation. |
| `v2` lost assigned-domain creation response | Unresolved; no second creation or ownership inference from list/name/key alone. |
| Same `v2` ID/domain, different stream on detail read or resume | Do not adopt the replacement or retarget saved operations. |
| Same-name replacement races revoke/retire/cancel/unregister | Reject locally until atomic expected-instance protection exists on the server. |
| `v2` acknowledgment, crash, then resume | Preserve exact bytes/hash and proof-observation mode; no second POST after acknowledged journaling. |
| Lost submission response, later head, `wrong_state`, or missing management status | Verify exact saved bytes in the original stream; no false rejection or acceptance from management hints. |
| Matching logical event ID, changed signatures, or invalid inclusion/history | Not acceptance of saved bytes; signing/activation remains blocked. |
| Changed registry URL/API on resume | Binding error before a recovery request; configuration cannot move the operation. |
| Unchanged checkpoint during repeated confirmation polls | Reuse bounded authenticated evidence; do not scan the whole log on each poll. |
| `v1` and `v2` preparation and submission | Each uses its own route from [Operation Routes](#operation-routes); no `v2` request carries `Idempotency-Key`. |
| `v2` server serves an unlisted, missing, or unreadable contract version | `UnsupportedRegistry` (or the transport error) before any management request, preparation, or key generation; saved operations stay unresolved. |
| `v2` canonical record read, signature publication, or unregister | `UnsupportedRegistry` before network I/O. |
| Each `v2` submission outcome in [the classification table](#v2-submission-outcomes), for issuance and rotation | The saved state and resume behavior in the table; the same result for both workflows. |
| Saved record or snapshot without `registryApi`/`registryUrl` | Treated as `v1`; no URL taken from current settings; standalone records need explicit recovery input. |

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
`SubmissionResult`; both surfaces preserve the registry's stable `errorCode`
and retry classification. An error object additionally carries the HTTP status
and a `retrySameEntry` flag. Registry adapters recognize both
`TLOG_SUBMISSION_BUSY` and `submission_busy` as busy submissions. Either code,
or `TLOG_SUBMISSION_INDETERMINATE`, permits recovery only with the identical
`entryBytes`, retaining the same key where the adapter supports it. An acknowledged
`v2` submission is observed without reposting, as defined in
[11](11-c2sp-tlog-binding.md#proof-backed-submission-confirmation). `IDEMPOTENCY_MISMATCH`,
`TLOG_PREPARATION_MISMATCH`, and `TLOG_INVALID_ENTRY` are terminal for those
prepared bytes. Foundry create MUST perform [issuance recovery](13-known-foundry.md#issuance-recovery)
before making the operation failure final. Unknown transport failures remain
indeterminate and MUST NOT cause a replacement event to be created. Adapters
preserve the raw HTTP status and code and classify their own code vocabulary;
SDK coordinators MUST NOT scatter case-folded product-code comparisons. In `v2`,
`wrong_state` can follow successful inclusion after the head advances; reconcile
saved-stream evidence before treating it as rejection. No evidence by the deadline
means unresolved, not accepted and not proof that the entry was never journaled.

##### `v2` Submission Outcomes

The `v2` adapter classifies every outcome of `SubmitPreparedEvent` as below.
Managed issuance and rotation use the same classification. "Unknown" means the
bytes may be journaled: keep them, keep signing or activation blocked, reconcile
through [proof-backed confirmation](11-c2sp-tlog-binding.md#proof-backed-submission-confirmation),
and retry only the identical bytes, which the server answers idempotently.

| Outcome | Saved state | Next step |
|---|---|---|
| 202 `submitting` with `entry_hash` equal to the SHA-256 of the saved bytes | `submitting` (acknowledged) | Observe through proof; never POST again. |
| 200 `accepted` with matching `entry_hash` | `submitting` with the receipt kept as a locator | Verify the occurrence through proof before activation; the receipt alone is not acceptance. |
| Any 2xx with a missing or different `entry_hash`, an unknown `state`, or a body that does not parse | `indeterminate` | Unknown; never `rejected`. |
| 409 `submission_busy` | `indeterminate` | Not journaled by this request; retry the identical bytes. |
| 409 `wrong_state` | `indeterminate` | Unknown: the entry can already be in the log behind a later head. Reconcile; never `rejected` by itself. |
| 422 `invalid_entry`, `preparation_mismatch`, or `signature_invalid` | `rejected` | Terminal for these bytes; the server refused them before journaling. |
| 404 `not_found` | `indeterminate` | Unknown; it is not evidence that the bytes were not accepted. |
| 401 or 403 | Unchanged | Authorization error; no anonymous retry. |
| 503 `tlog_unavailable`, other 5xx, timeout, or lost response | `indeterminate` | Unknown. |
| Any other 4xx code | `indeterminate` | Unknown, with the code preserved, until the adapter table names it. |

An SDK-local validation failure of a 2xx response, such as an entry-hash
mismatch, is an unknown outcome and never a rejection. `UnsupportedRegistry`,
contract-version, configuration, and authorization errors leave a saved operation
unresolved; none of them marks it terminally failed or permits new bytes.
