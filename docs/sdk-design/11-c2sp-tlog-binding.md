# C2SP Transparency Log Binding

This document incorporates the breaking pre-1.0 correction to `c2sp-tlog`:
logical event identity and predecessor chaining exclude signatures. The method
name, envelope `v:1`, and bundle `@v1` remain unchanged; there is no second
method or old-format fallback. Deploy corrected readers, writers, monitors, and
bundle producers together and retire incompatible clients. Preserve existing
streams whose complete histories verify under the corrected contract, including
already-conforming public ISSUANCE-only histories; no re-signing or reference
change is needed for those histories. Terminal histories remain terminal.
Nonconforming histories cannot be continued under these rules: retain their
bytes/proofs as historical evidence and use fresh streams for new conforming
histories. Inventory histories and reconcile outstanding submissions before
cutover; never replace bytes that may already have been appended. Do not run
incompatible and corrected writers concurrently on the same stream or rely on
old readers rejecting the corrected format.

This document defines the language-agnostic SDK design for the DNSid
`c2sp-tlog` lifecycle-log binding. It specializes the shared abstractions in
[`06-log-bindings.md`](06-log-bindings.md) and does not change the shared
`LogEvent` model.

The authoritative DNSid wire contract is the
[C2SP TLog Method Specification](../log-method-extensions/c2sp-tlog-log-method.md),
copied unchanged from `log-method-extensions/c2sp-tlog-log-method.md` in the
DNSid specification repository at revision `1cd7119c901012f3dc15e09d2f6e2c847d2831ed`.
This immutable source includes reference syntax, event mappings, and the complete
bundle schema/signature/freshness rules. The SDK mapping
below does not replace that method specification. The focused corrected-contract
checks are documented under [conformance](conformance/README.md#c2sp-event-identity).
Earlier signed `fixtures/c2sp-*.json` and cross-SDK matrix results predate this
correction and are not evidence of compliance with it; their replacement and
full SDK integration validation are required before release. Implementations MUST also follow the exact C2SP
specification versions pinned by the DNSid Log Method Registry — those base
specifications are public at [c2sp.org](https://c2sp.org). The SDK design below
defines how those protocol requirements are exposed safely and consistently
across language bindings.

## Responsibilities

The binding answers:

> How does an SDK prepare, sign, submit, retrieve, and verify DNSid lifecycle
> events carried by a C2SP tiled transparency log?

The binding owns:

- parsing and canonicalizing `c2sp-tlog` references;
- mapping shared `LogEvent` values to C2SP DNSid event envelopes;
- signed method context and lifecycle-stream chain metadata;
- split lifecycle signing without sharing private keys;
- canonical entry serialization and safe append submission;
- C2SP checkpoints, tiles, entry bundles, inclusion proofs, policies, and
  witness cosignatures; and
- complete-stream verification and reconstruction in C2SP log-index order.

It does not own DNS publication, registry business state, C2SP log or witness
private keys, or application-layer signatures.

## Standards and Versioning

The exact dependency pins from method §1.1 are:

- [tlog-checkpoint@v1.0.0](https://c2sp.org/tlog-checkpoint@v1.0.0)
- [tlog-tiles@v0.1.0](https://c2sp.org/tlog-tiles@v0.1.0)
- [tlog-proof at `ab17a74116563005f908b9167e6421cc929a5c2b`](https://github.com/C2SP/C2SP/blob/ab17a74116563005f908b9167e6421cc929a5c2b/tlog-proof.md)
- [tlog-policy at `1896a5aea5559b3203d275d0206d872f59348cf5`](https://github.com/C2SP/C2SP/blob/1896a5aea5559b3203d275d0206d872f59348cf5/tlog-policy.md)
- [tlog-witness@v1.0.0](https://c2sp.org/tlog-witness@v1.0.0)
- [tlog-cosignature@v1.0.1](https://c2sp.org/tlog-cosignature@v1.0.1)
- [tlog-mirror at `d0fe789122c75b903bfc1680b0b8b8dc570f0db3`](https://github.com/C2SP/C2SP/blob/d0fe789122c75b903bfc1680b0b8b8dc570f0db3/tlog-mirror.md)
- [signed-note@v1.0.0](https://c2sp.org/signed-note@v1.0.0)

Production SDK releases MUST identify the exact versions they implement. They
MUST NOT silently reinterpret entries, checkpoints, proofs, policies, or
cosignatures according to a different C2SP revision. Compatibility with a later
revision is an explicit policy decision and requires interoperability tests.

## Reference and Binding Context

The method name is exactly `c2sp-tlog`. Its reference has this form:

```text
c2sp-tlog:<scope>:<log-prefix>#<stream-id>
```

The parser follows the method specification exactly, including splitting the
remainder at the final raw `#`, canonical URL validation, scope validation, and
checkpoint-origin derivation. It returns a bound reference:

```
TYPE C2spTlogReference
  scope: string              // public, testnet, or private-*
  logPrefix: URL
  logOrigin: string          // checkpoint origin derived from logPrefix
  streamId: string
  lr: string                 // complete canonical reference, without @index
END
```

For version 1, `streamId` identifies one identity instance. Writers generate at
least 128 bits of cryptographically secure randomness and encode it as unpadded
base64url. The bare FQDN is invalid because it cannot distinguish a replacement
after revocation or retirement. The binding MUST still compare every event's
signed `fqdn`, `stream_id`, and complete `lr` with the identity instance being
verified; `streamId` is not an authorization boundary.

The opaque stream ID is protocol machinery, not a human-facing discovery key.
Deployments SHOULD expose a stable FQDN-based lookup for the current portable
bundle, such as `GET /streams/<fqdn>`. For the standard SDK bundle source, the
URL is exactly `{log-prefix}/streams/{url-path-escaped-normalized-fqdn}?format=bundle`,
derived only after `sg` authenticates the complete `lr`. It is never derived
from registry configuration or an unauthenticated record. Replacing a
terminated identity changes the signed bundle's `lr`, but not that lookup URL.
The resolver selects the current identity instance from authoritative state and
MUST NOT merge events from an older stream that reused the same FQDN. Historical
lookup by opaque stream ID is deployment-specific.

A `C2spTlogBinding` is constructed with one bound `C2spTlogReference`. Its
canonicalization, preparation, append, and read operations MUST reject an event
or entry whose signed context does not match that reference.

A final event reference appends `@<index>` to the complete bound reference:

```text
c2sp-tlog:<scope>:<log-prefix>#<stream-id>@<index>
```

`index` is a canonical non-negative decimal integer with no leading zeroes
unless it is exactly `0`. Parsing a final reference removes the final `@index`
only after the method reference and stream fragment have been parsed.

## Shared Interface Mapping

`C2spTlogBinding` implements the shared `LogReader` contract. It implements the
shared `Log` write contract only for events whose complete signed method
metadata can be derived internally without ambiguity.

For ISSUANCE in every scope, the binding can derive `seq=0`, so the generic
`Canonical(event)` and `WriteEvent(event)` flow MAY be supported. For later
events, the previous logical event ID, sequence, and state hash are required
before signing. Generic `Canonical(event)` and `WriteEvent(event)` MUST fail
before signing or appending unless the binding has an authoritative,
concurrency-safe way to derive and reserve that metadata. Callers otherwise use
the prepared-event API below.

The binding MUST NOT add C2SP context, chain, checkpoint, proof, or receipt
fields to the shared `LogEvent` type. On verified reads it returns ordinary
`LogEvent` values in increasing C2SP log-index order.

## Event Envelope

A complete entry is:

```text
JCS(event including top-level sigs)
```

Every version 1 envelope contains:

| Field | Requirement |
|---|---|
| `v` | Integer `1`. |
| `kind` | String `dnsid.lifecycle`. |
| `type` | Supported DNSid lifecycle event type. |
| `fqdn` | Normalized DNSid FQDN. |
| `ts` | Whole Unix epoch seconds represented as a safe JSON integer. |
| `sigs` | Top-level lifecycle-signature object; required on a complete entry. |

The binding maps event-specific lifecycle fields according to the DNSid method
specification. Version 1 supports `ISSUANCE`, `KEY_ROTATION`, `REVOCATION`,
`RETIREMENT`, `MIGRATION`, and `DELEGATION`. An unsupported event type fails
preparation and direct parsing. During a global-log scan, an unrelated,
unsupported, malformed, cross-context, or signature-invalid candidate is
ignored when it cannot be authenticated and bound to the selected FQDN's
lifecycle. An authenticated event with an invalid chain or lifecycle transition
is fatal as described under Stream Completeness and Logged State.

Complete entry bytes MUST be canonical JCS, contain no repeated JSON member
names, and be between 1 and 65,535 bytes inclusive. Parsers MUST reject alternate
JSON encodings even when they decode to the same value.

Unknown signed envelope fields MUST be preserved during prepared-event parsing,
canonicalization, signature collection, and verification. They remain covered
by lifecycle signatures but have no SDK semantics unless a supported extension
defines them. Converting a prepared envelope to `LogEvent` and back is therefore
not a safe way to collect another signature.

## Signed Context and Stream Chain

In every scope, every event includes these signed fields:

| Field | Required value |
|---|---|
| `method` | `c2sp-tlog` |
| `log_origin` | Origin derived from the bound `log-prefix`. |
| `stream_id` | Stream ID from the bound reference. |
| `lr` | Complete bound `c2sp-tlog` reference without an entry index. |

Define logical event identity independently of complete entry bytes:

```text
signedBytes = JCS(event without top-level sigs)
eventId = base64url-no-pad(SHA-256(ASCII("dnsid-c2sp-event-v1") || 0x00 || signedBytes))
```

The separator is one zero byte, with no trailing newline. `eventId` is derived
metadata; top-level `event_id` is prohibited in signed envelopes. Hashes use
canonical unpadded base64url of exactly 32 bytes. Unknown signed fields remain
hashed. Different signatures can change complete-entry leaf hashes without
changing event identity; different signed payloads remain distinct even if
their requested effect is the same. Equal IDs with unequal signed bytes fail
as an integrity error. Signers still sign `signedBytes`, not the ID.

Stream-chain rules apply in every scope:

| Event position | Required fields | Prohibited fields |
|---|---|---|
| First ISSUANCE or inbound MIGRATION | `seq=0` | `prev_event_id`, `prev_state_hash`, `prev_index`, `prev_leaf_hash` |
| Every later applied event | `seq`, `prev_event_id`, `prev_state_hash` | `prev_index`, `prev_leaf_hash` |

For later events, `seq` is the previous logical event's sequence plus one and
`prev_event_id` is its derived ID. `prev_state_hash` is:

```text
base64url-no-pad(SHA-256(ASCII("dnsid-c2sp-state-v1") || JCS(previous computed state)))
```

The existing state hash has no separator or trailing newline; only the event-ID
hash above includes the zero-byte separator.

Exact entry bytes, leaf hashes, indexes, and proofs remain inclusion evidence,
not lifecycle identity. Never normalize signatures before Merkle verification.

The version 1 computed state is exactly this JSON object, with the shown member
names and uppercase status values:

```json
{
  "fqdn": "agent.example",
  "status": "ACTIVE",
  "entity_thumb": "<RFC 7638 thumbprint>",
  "operational_thumb": "<RFC 7638 thumbprint>"
}
```

ISSUANCE initializes `ACTIVE` state. Verified inbound MIGRATION imports the
previous history's FQDN, governance identity, entity key, active operational
key, and `ACTIVE` state before computing the destination genesis state.
KEY_ROTATION replaces `operational_thumb`. REVOCATION and RETIREMENT replace
`status` with `REVOKED` and `RETIRED`, respectively. DELEGATION leaves this
state unchanged. An outbound MIGRATION is not valid in a C2SP stream; migration
out is represented only by the destination method's inbound event. SDKs MUST
hash this exact state rather than a language-native object or the lifecycle
event itself.

```
TYPE C2spChain
  sequence: integer
  previousEventId?: string
  previousStateHash?: string
END
```

The binding MUST recompute and compare every chain value. Merely checking that a
hash field is non-empty is insufficient. Chain fields help detect missing or
reordered middle events but do not prove that the verifier has seen the latest
event; fresh complete logged-state verification still requires completeness and
freshness, and never replaces a fresh protocol-status response.

## Lifecycle Signatures

All lifecycle signatures cover exactly:

```text
JCS(event after removing the top-level sigs member)
```

Adding or replacing a signature MUST NOT change those signed bytes.

| Event | Envelope signatures | SDK signer roles |
|---|---|---|
| `ISSUANCE` | `sigs.ae`, `sigs.op` | `Entity`, `OperationalCountersignature` |
| `KEY_ROTATION` | `sigs.prev_op`, `sigs.new_op` | `PreviousOperational`, binding-owned `NewOperational` |
| `REVOCATION` | `sigs.ae` | `Entity` |
| `RETIREMENT` | `sigs.ae` | `Entity` |
| `MIGRATION` | `sigs.ae` | `Entity` |
| `DELEGATION` | `sigs.ae` | `Entity` |

```
ENUM C2spSignerRole
  Entity
  OperationalCountersignature
  PreviousOperational
  NewOperational
END
```

The first three roles reuse their shared DNSid meanings. `NewOperational` is
owned by this binding and is used only for the new-key proof of possession on
`KEY_ROTATION`.

`sigs.prev_op` is the base DNSid rotation authorization. `sigs.new_op` is an
additional C2SP-binding proof of possession and MUST NOT replace or weaken the
previous-key authorization.

A completed `sigs` object contains exactly the required roles; each signature
object contains exactly `kid` and unpadded base64url `sig`. Every required role
must verify before a new payload is considered authenticated. Missing/invalid
countersignatures cannot create a contradiction. Both valid high-S and low-S
ES256 signatures are accepted; signature canonicalization is not the replay
boundary.
Before signing or verification, the binding validates that:

- each key is a public signing JWK with a supported `alg` and non-empty `kid`;
- each signature's `kid` equals the `kid` of the key that the role and verified
  history select. A `kid` never selects a key, and different keys may share one;
- embedded key material and declared thumbprints agree;
- current accountable-entity and operational keys are distinct by RFC 7638
  thumbprint; and
- every signature verifies over the same prepared signed bytes.

DNSid lifecycle signatures are distinct from C2SP checkpoint signatures and
witness cosignatures. Log-infrastructure signatures remain outside the DNSid
event envelope.

## Prepared Event Model

The method-specific prepared form preserves signed fields that do not belong in
the shared `LogEvent`:

```
TYPE PreparedC2spTlogEvent
  reference: C2spTlogReference
  envelope: JSON object       // includes all known and unknown signed fields;
                              // sigs may be absent or partial before completion
  signedBytes: bytes          // JCS(envelope without top-level sigs)
  eventId: string             // locally derived; unchanged by adding signatures
  requiredSignatures: []C2spSignerRole
  predecessorReservation?: C2spPredecessorReservation
END

TYPE C2spPredecessorReservation
  streamRevision: string    // opaque compare-and-swap value
  sequence: integer
  previousEventId: string
  previousStateHash: string
END
```

`PreparedC2spTlogEvent` is immutable apart from adding a role signature. An SDK
MAY model it functionally rather than exposing mutable state. It MUST NOT expose
a way to alter signed fields while retaining existing signatures.

Language bindings provide equivalent operations:

```
INTERFACE C2spTlogBinding
  ReservePredecessor(expectedOperationalThumbprint?: string) -> C2spPredecessorReservation
  PrepareEvent(event: LogEvent,
               reservation?: C2spPredecessorReservation) -> PreparedC2spTlogEvent
  ParsePreparedEvent(bytes: bytes,
                     reference: C2spTlogReference) -> PreparedC2spTlogEvent
  SignPreparedEvent(prepared: PreparedC2spTlogEvent,
                    role: C2spSignerRole,
                    keyProvider: KeyProvider) -> PreparedC2spTlogEvent
  EntryBytes(prepared: PreparedC2spTlogEvent) -> bytes
  WritePreparedEvent(prepared: PreparedC2spTlogEvent,
                     idempotencyKey: string) -> LogRef
END
```

These names are illustrative; language bindings use idiomatic naming while
preserving the operations and invariants.

`ReservePredecessor` reads verified authoritative stream state and acquires a
single-use compare-and-swap reservation for that revision. The optional
thumbprint makes key-rotation staleness explicit. Deployments may perform this
operation in their registry coordinator rather than inside a local SDK object,
but they preserve the same result and precondition. This local direct-write
contract does not require every management API to acquire a reservation during
preparation. Managed split-signing may parse a stateless server preparation and
submit it to a coordinator that atomically enforces the exact predecessor at
journal admission. It MUST NOT pass that envelope to a raw direct appender.

### PrepareEvent

Preparation:

1. validates the shared lifecycle event and supported type;
2. maps it to the version 1 C2SP envelope;
3. derives and validates signed reference context;
4. for genesis, derives `seq=0`; otherwise requires an authoritative,
   concurrency-safe predecessor reservation and derives the stream-chain fields
   from it;
5. removes any caller-supplied signatures unless they can be proven to cover the
   resulting envelope;
6. computes `signedBytes` and `eventId`; and
7. reports all base and binding-owned required signer roles.

Preparation does not append and does not require any private key.
Caller-supplied chain values without an authoritative reservation are rejected.
The reservation is method-owned coordination state, not signed wire content.
A parsed envelope alone does not recreate a reservation. Before append, the
binding must either retain the reservation or resolve the same durable
reservation from the idempotency record; otherwise it fails before writing.

### ParsePreparedEvent

Prepared bytes received from another process are untrusted. Parsing MUST:

- reject duplicate members, malformed JSON, unsupported envelope versions and
  event types, unsafe integers, malformed keys, malformed signatures, and
  unsupported signature-envelope shapes;
- require the received representation to be canonical JCS;
- validate the complete bound context and chain shape;
- preserve unknown signed fields;
- reconstruct `signedBytes` by removing only the top-level `sigs`, and derive
  `eventId` locally rather than trusting server-supplied metadata; and
- validate every existing signature before allowing another role to sign.

Validating an existing signature on a later lifecycle event can require the
accepted entity or operational key from prior stream state. The binding MUST
obtain that key from already verified state or require it as explicit trusted
verification context. A language binding MAY therefore make signing
asynchronous or accept a cancellation/network context; it MUST NOT treat a
`kid` in the prepared envelope as a trust anchor.

A signer MUST NOT sign a server-supplied `signedBytes` field without parsing the
envelope and independently reproducing those bytes.

### SignPreparedEvent

Signing validates that the supplied provider's selected public key matches the
event key required for the role by RFC 7638 thumbprint. It then signs
`prepared.signedBytes` and adds only the requested signature object. It MUST
reject an unsupported role, missing role key, key mismatch, algorithm mismatch,
or attempt to replace a different valid signature without explicit caller
authorization.

An accountable-entity process may hold only the entity provider. An operational
process may hold only the operational provider. Neither process needs access to
the other's private key.

### EntryBytes

Serialization requires every signature listed in `requiredSignatures`, verifies
all of them, inserts the complete `sigs` object, and returns exact canonical JCS
entry bytes. It does not append.

### WritePreparedEvent

This is a safe high-level append operation. Before append it MUST validate:

- canonical complete entry encoding and size;
- bound method, origin, stream, reference, and FQDN;
- supported event type and all lifecycle fields;
- required key metadata, thumbprints, algorithms, signer roles, and signatures;
- exact stream-chain values against authoritative prior state; and
- the predecessor reservation's compare-and-swap precondition.

It then appends the exact validated entry bytes without changing or
reserializing signed content. A raw appender that skips lifecycle authorization
validation is an internal transport primitive, not the public safe write API.
If another event advanced the stream after preparation, append fails with a
terminal stale-preparation result before any bytes enter the log.

## Split ISSUANCE Flow

[Known Foundry create](13-known-foundry.md#durable-setup) reuses this
binding-owned issuance flow with SDK-provided storage/adapters.

Delegated issuance commonly places the accountable-entity key at a registry or
governance service and the operational key at the agent. The SDK flow is:

1. The operational side supplies its public `ku` key and requested identity
   context to the authenticated accountable-entity service.
2. The service validates the request, constructs ISSUANCE with `gi`, historical
   `ek` and `ku` public material, public signed context, and `seq=0`.
3. The service prepares the C2SP envelope and adds `sigs.ae`.
4. The operational SDK parses the partially signed prepared envelope as
   untrusted input. It validates FQDN, `gi`, `ek`, its own `ku`, `lr`, origin,
   stream, `seq=0`, canonical encoding, and `sigs.ae`.
5. The operational SDK adds `sigs.op` over the identical `signedBytes`, then verifies
   every signature in the completed entry, including its own, before persisting it.
   A failed check keeps the prepared bytes and sends nothing; countersigning retries.
6. The fully signed canonical entry is durably persisted, then submitted through
   the selected management adapter. A `v1` submission uses its durable idempotency
   key; `v2` journals exact bytes and the adapter sends no idempotency header.
7. The service revalidates both signatures and all context, persists the exact
   entry bytes, and appends them unchanged.
8. The service returns an accepted result, or a journal acknowledgment such as
   `v2` HTTP 202 `submitting`. The latter requires observation until inclusion is
   verified; it has no assigned index or final `LogRef` yet.

The initial challenge or registration signature is not a substitute for
`sigs.op`; it generally covers different bytes. The service MUST NOT reuse the
accountable-entity key as the operational key, synthesize `sigs.op`, or require
custody of the operational private key.

## Split KEY_ROTATION Flow

A managed operational-key rotation keeps both private keys at the agent and uses
the registry only to prepare authoritative stream metadata, publish the managed
`ku` endpoint, and append the completed event:

1. The agent generates one pending new operational key and retains the current
   previous key.
2. The agent requests preparation with the previous-key thumbprint, new public
   JWK, and a durable idempotency key.
3. The registry checks that the identity permits rotation, both keys are valid
   and distinct, and the previous thumbprint matches its authoritative state.
4. The registry prepares `KEY_ROTATION` with authoritative stream-chain metadata.
   `v1` durably reserves the predecessor and saves the envelope/key bindings;
   `v2` preparation is stateless and reserves nothing. For `v2`, atomic admission
   at submission rejects stale chain fields and keys against the pending journal
   as well as the stored head. Neither strategy permits two accepted successors.
5. The SDK parses the envelope as untrusted input and independently verifies its
   FQDN, log context, chain, timestamp, previous thumbprint, and complete new JWK.
6. The SDK adds `sigs.prev_op` with the previous key and `sigs.new_op` with the
   pending new key over the identical `signedBytes`.
7. The registry revalidates canonical encoding, predecessor continuity, both
   signatures, permitted lifecycle state, and key bindings, then durably owns the
   exact submitted bytes. A pending predecessor is not a substitute for the SDK's
   verified lifecycle checks.
8. The registry converges the sole live `ku` key and internal active-key record
   under expected-previous-key protection.
9. The registry appends the exact persisted completed bytes unchanged. Server
   publication/append order is adapter-owned: `v2` finishes the log entry before
   switching the served operational key. SDKs MUST NOT assume publication leads
   append or that a journal acknowledgment means either has completed.
10. After publication and append converge, the agent activates the new private
    key for application signing and supersedes the previous key.

Steps 8 and 9 cannot be one atomic transaction. The durable submission record
therefore remains recoverable after process failure, and the registry reconciles
pending records without relying on the caller. If publication leads append,
current continuity verification fails closed until the append completes. The agent
MUST persist the exact completed entry and pause application signing before
submission can cause publication. It remains paused until acceptance is bound to
those bytes and local activation is durably recorded. The SDK requires durable
persistence and signing-control dependencies and resumes from their recorded
state as defined by the core
[managed rotation recovery contract](01-core-identity-manager.md#managed-rotation-recovery-contract).
Loss or suspected compromise of the previous key uses revocation and reissuance,
never an administrative signature substitute.

## Submission and Idempotency

C2SP standardizes verification resources, not DNSid event submission. A
deployment-specific submission adapter MAY be exposed through `RegistryClient`
or another operator client, but its SDK contract is typed and explicit:

```
PrepareIssuance(domain, idempotencyKey) -> PreparedRegistryEvent
PrepareKeyRotation(domain, previousKeyId, newPublicKey, idempotencyKey) -> PreparedRegistryEvent
SubmitPreparedEvent(domain, entryBytes, idempotencyKey) -> SubmissionResult
```

The common registry client does not expose prepared `REVOCATION` or
`RETIREMENT`: a managed registry owns those status transitions, entity
signatures, and append retries, and the SDK invokes its lifecycle mutation
instead. Operator-specific clients may expose prepared later-event APIs when a
client-held entity key makes split signing necessary, but those APIs are not
part of the portable `RegistryClient` contract. Every event after genesis still
requires atomic predecessor enforcement and exact-byte submission. A durable
preparation reservation is one strategy; stateless preparation followed by
atomic admission against the journal/head is another.

`PreparedRegistryEvent` is the untrusted transport container defined by the
registry design: exact `entryBytes`. The SDK passes them to `ParsePreparedEvent`
with a bound reference. For issuance, the reference is the strict parse of the
entry's signed `lr`. For later events, it is the identity's verified reference
from stream state. Only the resulting validated
`PreparedC2spTlogEvent` may be countersigned. This type boundary prevents an
authenticated registry response from being mistaken for a binding-validated
event.

For `v1`, `PrepareIssuance` uses
`GET {baseUrl}/api/v1/agent/{domain}/tlog/issuance/prepare` with no request body
and sends the supplied idempotency key as the `Idempotency-Key` header.
For `v2` (contract `0.3.0`), the route is `GET {baseUrl}/v2/agent/{domain}/prepare/issuance`
with no `Idempotency-Key`; its response is deterministic for the unissued
registration, not a keyed reservation. The registration's `issuance_entry`
(standard base64) is another untrusted source of the same prepared bytes, not a
different signing flow. `v2` rotation preparation uses
`POST {baseUrl}/v2/agent/{domain}/prepare/key-rotation`, writes nothing, and can
return different timestamps on later calls. Routes come from
[05: Operation Routes](05-transport-and-registry.md#operation-routes). Persist the
selected preparation and completed bytes locally; do not depend on keyed replay.

The `v2` contract calls prepared entries opaque and names their current encoding
an implementation detail. The SDK does not relax this boundary for that reason:
it parses and validates every prepared entry with this binding before signing,
adds only its own signatures without re-encoding, and fails closed on bytes it
cannot parse. A future encoding needs a binding or profile update, not a bypass.
The service derives the operational public key from the authenticated identity's
previously registered key and returns exact partially signed canonical entry
bytes. The SDK treats that response as
untrusted and verifies it against the expected domain, governance identity,
accountable-entity key, local operational key, log context, and `seq=0` before
countersigning. Other operator APIs may gather issuance inputs differently, but
MUST expose the same prepared-event validation boundary rather than asking the
SDK to trust server-supplied signed bytes.

The service authenticates and authorizes preparation and submission. Submission
accepts already prepared canonical entry bytes and MUST NOT add, remove, or
rewrite signed fields.

The `v1` idempotency mapping is durable:

- the same identity, idempotency key, and entry-byte hash returns the original
  submission state or accepted result;
- reuse of the key with different bytes is rejected; and
- retries after timeout or process restart reuse the identical persisted bytes.

Logical event deduplication is not submission idempotency. An equal `eventId`
never permits replacing durable bytes with a different signature or accepting
a receipt whose exact entry hash does not match the submitted bytes.

The adapter preserves structured failure semantics. A non-2xx response becomes
a typed `indeterminate`/`rejected` `SubmissionResult` or a typed
`RegistrySubmissionError`, never a generic failure or a successful result. Both
representations retain the registry error code and whether the same bytes are
retryable. Busy, indeterminate, timeout, and unknown transport outcomes recover
only the identical persisted entry, retaining the same key for `v1`. `v2`
acknowledged journal entries are observed without reposting, under
[Proof-Backed Submission Confirmation](#proof-backed-submission-confirmation). Validation,
preparation mismatch, and idempotency mismatch failures are terminal for that
prepared entry. In [Known Foundry create](13-known-foundry.md#issuance-recovery),
the SDK MUST recover and verify any accepted ISSUANCE before making the operation
failure final; a different valid signature from another replica can identify the
accepted entry without matching the losing submission's hash. Its receipt MUST NOT
be treated as acceptance of the losing bytes. Unresolved submission remains
recoverable. An SDK MUST NOT turn an unclassified failure into a fresh rotation
or issuance attempt.

For `v1`, preparation state includes an expiry and the reserved prior-stream revision.
Only an expired preparation that is durably known never to have entered
submission may be atomically replaced. `submitting`, `indeterminate`, and
`accepted` records are never reclaimed or regenerated.
Concurrent stream advancement causes a deterministic stale-preparation error
rather than silent chain-field replacement. The assigned index and final event
reference are append results and are not retroactively inserted into the signed
entry. `v2` has no preparation lease to reclaim. A new preparation is allowed
only when the SDK durably knows the old bytes never entered submission, or after
an explicit recovery decision backed by authoritative non-acceptance evidence.
An absent current head, a later `wrong_state`, or a scan that has not found the
entry yet is not such evidence.

```
TYPE SubmissionResult
  state: prepared | pending | submitting | indeterminate | accepted | rejected
  entryHash: string
  index?: integer
  logRef?: LogRef
  errorCode?: string
END
```

The current product returns `SubmissionResult` for successful accepted or
replayed submissions and uses structured non-2xx errors for busy, rejected, and
indeterminate outcomes. Other adapters may return the full state union directly,
but callers apply the same retry rules in either representation. A successful
HTTP response with `pending` or `submitting` is incomplete, not acceptance.
The SDK preserves the exact signed entry bytes and idempotency key for retries
and MUST NOT activate a new key or advance local state as accepted on that basis.
On every accepted response, including the first attempt, the SDK verifies `entryHash`
against the exact submitted bytes before activating a new key or advancing local
state.

If an authorized event with invalid chain fields is nevertheless included, the
stream is in terminal verification failure. Neither the registry nor an SDK
resubmits corrected bytes or appends a corrective successor; historical
inclusion of the valid prefix may still be reported separately.

### Proof-Backed Submission Confirmation

`v2` submission returns HTTP 202 `submitting` with the SHA-256 `entry_hash` of
the exact journaled bytes. Validate that hash and persist the acknowledgment.
The registry now owns append recovery; SDK resumes poll evidence without
resubmitting. Before acknowledgment, a lost response remains indeterminate:
reconcile the saved stream first, then permit only exact-byte resubmission if
needed. Never create another entry, regenerate signatures, or append directly.
`wrong_state` after head advancement can describe an entry already included;
it does not establish non-acceptance. Preserve the error and reconcile.

A managed `v2` issuance or rotation requires proof-backed confirmation configured
before preparation or key generation. The dependency is a proof-verifying reader
bound to the saved registration's exact `lr`, using independently accepted log
and witness policy and the existing trusted-checkpoint store. Before any request,
compare the reader's bound `lr` with the operation's saved log reference; a
different stream, including the current stream of a same-name replacement, is an
`ArgumentError`. Persist the mode and registration target with the operation;
restore and validate them on resume. Do not infer required confirmation from the
concrete class of an injected registry client.

The same mechanism MAY strengthen `v1` recovery. `v1` supplies no `chain_head`, so
an SDK that accepts proof observation for `v1` locates the entry from the accepted
result's index or a bounded search of the saved stream. An implementation that
cannot do so rejects proof observation for `v1` at configuration time, before
preparation; it never leaves an accepted `v1` submission waiting for a hint that
will not come.

The `v2` adapter classifies submission outcomes under
[05: `v2` Submission Outcomes](05-transport-and-registry.md#v2-submission-outcomes).
A `v2` 200 `accepted` receipt is a locator: verify that occurrence before
activation, as for any other hint.

Confirmation accepts an occurrence only after it verifies:

- the original FQDN, stream, log origin, signed context, and expected key bindings;
- inclusion of the exact saved entry bytes at the reported index, under accepted
  checkpoint, witness, timestamp, and consistency policy; and
- authorized lifecycle history connecting those bytes to the original ISSUANCE.

Equal logical `eventId` with different signature bytes is not acceptance of the
saved submission. Return the verified occurrence's index and final reference,
plus the hash of its exact bytes. Historical acceptance alone does not prove
current publication or authorize an old key after a later rotation or same-name
replacement. Issuance still requires public readiness checks; rotation still
requires current publication verification and durable activation before unpausing.

Management `chain_head` is an untrusted locator. In `v2` contract `0.3.0` it
carries `type`, `index`, `event_id`, and `lr`, where `lr` is the final event
reference `<lr>@<index>`. A `chain_head` that is absent, partial, or malformed is
ignored as a hint; it does not make the management read fail and is not evidence
about the submission. Use a matching saved result or head as a fast lookup,
then verify the occurrence and its history. If the head has advanced, is absent,
or belongs to a replacement registration, search only the saved stream through
the existing verified history/bundle source or a bounded scan. Never rebind to
current management `publication_config.log_ref`. Status is an optional hint:
its absence or failure MUST NOT prevent an independent valid log proof from
confirming historical inclusion, and it never authorizes retrying authentication
anonymously or bypassing current publication checks.

Polling requires a finite deadline/cancellation budget and bounded attempts,
bytes, and history work. Reuse authenticated evidence within those bounds;
unchanged checkpoints SHOULD NOT trigger repeated whole-log scans. Reused
evidence is limited to entries verified against an authenticated checkpoint,
counts against the same byte budget, and is discarded when the checkpoint changes.
It is scoped to confirmation: readers used for ordinary verification do not gain
a cache of entries, verified or not, from this rule. Do not require
a whole-log scan once per poll or introduce a new indexing service for this
feature. A bounded full scan is a fallback for deployments without usable hints
or bundles, not the only confirmation path. Invalid proofs never establish
acceptance. Missing evidence, budget exhaustion, and deadlines retain unresolved
state and the signing/activation block; they do not justify replacement bytes.

## Destination-Only Migration

The C2SP binding records only inbound MIGRATION as genesis of a fresh
identity-instance stream. Migration out of C2SP is represented by the
destination method's inbound event; the old C2SP stream receives no outbound or
terminal MIGRATION event.

To rebuild an inbound migration, the binding:

1. requires MIGRATION to be the first applied destination event, with `seq=0`
   and no previous-chain fields;
2. requires `new_lr` to equal the bound destination reference, `prev_lr` to
   differ, and `prev_ref` to be a final reference belonging to `prev_lr`;
3. recursively verifies the previous method's history through `prev_ref`, with
   cycle detection and configured recursion, history-size, and response-size
   limits;
4. requires the imported logged state to be `ACTIVE`;
5. verifies the MIGRATION accountable-entity signature with the historical
   entity key established by the imported history;
6. imports the FQDN, governance identity, entity public key, active operational
   public key, and thumbprints; and
7. returns one stitched history containing the previous history, the MIGRATION
   event exactly once, then later verified destination events.

`prev_ref` is the signed cutoff: entries appended later to the old stream are
not part of the migrated history. Migration preserves logged `ACTIVE` state and
key continuity. It cannot import `REVOKED` or `RETIRED` history and does not
create a replacement identity.

For a C2SP source, `prev_ref` must identify a fully signature-valid occurrence
of the final applied logical event through its exact index. A later copy is
allowed, but every logical event and conflict through that cutoff must be
verified. The first destination successor names the MIGRATION `eventId`, not
a source index or leaf. This is ordinary migration of conforming histories,
not an upgrade path for pre-correction development streams.

## Read Surface

The standard C2SP tiled-log read surface remains the supported log contract:

```text
GET <log-prefix>/checkpoint
GET <log-prefix>/tile/<level>/<tile>[.p/<width>]
GET <log-prefix>/tile/entries/<bundle>[.p/<width>]
```

An SDK source fetches checkpoints, tiles, and entry bundles with bounded
responses, safe redirects, and deployment-appropriate authentication. Entry
bundles are sequences of big-endian uint16 length-prefixed entries and are
verified against corresponding level-zero tile hashes before their contents are
trusted.

Server-specific JSON entry wrappers are optional diagnostics and MUST NOT be
required by the portable reader.

The binding exposes a source abstraction so deployments can provide a direct
tile scanner, mirror, archive, portable bundle, or indexed source without
changing verification logic:

```
TYPE C2spProvenEntry
  index: integer
  entryBytes: bytes
  inclusionProof: bytes
  checkpoint: bytes
END

TYPE C2spStreamEvidence
  entries: []C2spProvenEntry
  checkpoint: bytes
  completenessMode: string
  completeThroughSize?: integer
END

INTERFACE C2spTlogSource
  FetchCheckpoint(reference: C2spTlogReference) -> bytes
  ReadEntry(reference: C2spTlogReference, index: integer) -> C2spProvenEntry
  LoadStream(reference: C2spTlogReference, fqdn: string) -> C2spStreamEvidence
END

TYPE TrustedC2spCheckpoint
  origin: string
  treeSize: integer
  rootHash: bytes
  witnessTime: timestamp
END

INTERFACE TrustedC2spCheckpointStore
  Load(origin: string) -> TrustedC2spCheckpoint?
  CompareAndSwap(
    origin: string,
    expected: TrustedC2spCheckpoint?,
    candidate: TrustedC2spCheckpoint
  ) -> bool
END

OPTIONAL INTERFACE C2spConsistencyProofSource
  FetchConsistencyProof(
    reference: C2spTlogReference,
    fromSize: integer,
    toSize: integer
  ) -> []bytes
END
```

The interface names above are pseudocode. A binding MAY instead expose a
store operation that holds a lock or transaction across a verification callback
and advancement, provided it gives the same atomicity and contention behavior.

`C2spTlogSource` returns untrusted evidence. The binding, not the source,
performs canonical entry, proof, checkpoint, policy, signature, chain, and
completeness verification. A source MUST NOT be treated as complete merely
because it implements `LoadStream`.

A global-log scanner distinguishes an invalid entry candidate from failure to
obtain a trustworthy complete view. Non-DNSid entries, entries for another
FQDN, unsupported versions or event types, invalid lifecycle signatures, and
entries that fail method-context or per-entry inclusion validation are omitted
from the selected stream. They do not abort reconstruction. Failure to fetch or
authenticate the checkpoint, tiles, entry bundles, witness policy, or the
source's asserted completeness remains fatal. Sources MAY prefilter invalid
candidates to avoid poisoning, but the binding still validates every returned
entry and MUST NOT trust that prefilter as verification.

Omission cannot hide a fully authenticated new payload with an invalid chain
or transition. Resolve signer authority and suppress logical replays using the
rules under Stream Completeness and Logged State, including historical
predecessor authority and terminal histories. Do not treat structurally
parseable signed chain errors as encoding noise before authenticating them.

## Checkpoint, Proof, and Policy Verification

Before returning a verified event, the reader:

1. obtains a C2SP policy from a source accepted independently of the log;
2. parses the signed checkpoint and requires its origin to match the bound
   reference;
3. verifies the accepted log signature and witness quorum;
4. verifies checkpoint consistency with previously trusted state when one
   exists;
5. verifies the entry index, RFC 6962/SHA-256 leaf hash, inclusion proof, and
   checkpoint root;
6. verifies canonical DNSid entry encoding and lifecycle signatures; and
7. enforces timestamp, context, stream-chain, and lifecycle rules.

For `public` scope, policy requires independent witnesses. A policy fetched from
`<log-prefix>/dnsid-policy` is advisory unless its digest, signing key,
distribution channel, registry entry, or another trust anchor is accepted by
local policy. The file uses the official line-oriented C2SP `tlog-policy`
format with `log`, `witness`, `group`, and `quorum` directives, not
deployment-specific JSON.

C2SP `tlog-proof@v1` is the portable single-entry proof format. Optional `extra`
data has no security semantics unless independently authenticated. Witness
cosignatures are checkpoint note signatures, not DNSid event signatures.

The official line-oriented policy grammar permits a `witness` directive to
omit its URL when the policy is consumed only by a verifier:

```text
witness <name> <verifier-key> [<witness-url>]
```

The URL is a transport hint for software that contacts the witness. It is not
part of witness-key trust and a verification-only parser accepts both forms.

Append-only consistency state is scoped by checkpoint origin. After checkpoint
signature and witness-policy verification, a reader loads the previously
trusted checkpoint for that origin. A smaller tree is a rollback and fails. An
equal-size tree MUST have the same root. For a larger tree, the reader verifies
the old prefix root from a verified complete scan, an RFC 6962 consistency
proof from an explicit source, or the trusted-size root computed from
candidate-authenticated hash tiles, under
[the selection rules below](#checkpoint-consistency-evidence-selection).
It then atomically advances
the store with `CompareAndSwap`; on a lost race it reloads and repeats the
consistency check against the newer trusted checkpoint. A reader MUST NOT split
verification and advancement into separate non-atomic writes.

An in-memory store protects only the lifetime of that store instance. Creating
a new empty store loses remembered trust even without a process restart.
Deployments that require rollback resistance across restarts inject durable
storage. A first checkpoint for a genuinely unseen origin is trust-on-first-use
unless the store was seeded out of band; this does not replace independent
policy and key trust. Storage failure is not first contact. The
[store contract](#trusted-checkpoint-store-contract) and
[diagnostic rules](#checkpoint-failure-diagnostics) apply to both raw scans and
bundle verification.

The binding derives verifiable time from accepted timestamped quorum signatures.
`eventTime` is the signed event `ts` used for lifecycle snapshots and key age.
`includedBy` is the minimum timestamp among the signatures used to satisfy the
checkpoint quorum. `checkpointFreshnessTime` is the `includedBy` value for the
checkpoint used as fresh complete evidence. `eventTime` MUST NOT be later than
`includedBy` plus allowed clock skew. Fresh complete logged-state and
non-revocation evidence require `checkpointFreshnessTime` to satisfy local
freshness policy. If no accepted `includedBy` can be established,
timestamp-based checks fail closed.

### Checkpoint Consistency Evidence Selection

Stream completeness and checkpoint consistency are separate requirements. A
stream bundle establishes the accepted complete lifecycle for one identity
through its checkpoint; its signature and event inclusion proofs do not prove
that the checkpoint extends previously trusted global-log history. Witness
quorum verification does not remove the reader's consistency requirement.

After authenticating the candidate checkpoint, apply these rules in order:

1. With no trusted checkpoint for a genuinely unseen origin, apply the existing
   first-contact policy; no consistency proof is required.
2. Reject a smaller candidate as `LOG_ROLLBACK`. For an equal-size candidate,
   require the same root or fail with `LOG_FORK`; no consistency proof is needed.
   Growth from a valid empty trusted tree also needs no consistency proof or
   hash-tile reads.
3. For a larger candidate with a nonempty trusted tree, if lifecycle
   verification has already obtained a verified complete scan through the
   candidate size, reuse it to verify both the candidate root and the trusted
   prefix root. Do not call a proof source or fetch hash tiles to duplicate that
   check.
4. Otherwise, use an explicitly configured `C2spConsistencyProofSource` when
   one is supplied.
5. Otherwise, a built-in standard-resource network reader MUST verify
   consistency from C2SP hash tiles as described below. This is the default for
   both preferred- and required-bundle verification, not an opt-in optimization.

An accepted size-0 checkpoint MUST carry the RFC 6962 empty-tree root,
`SHA-256` of the empty byte string. The same requirement applies to stored
trusted checkpoints. Trust remains keyed by checkpoint origin, not identity
or stream. Every path
retains the store's atomic advancement and lost-race re-verification rules.

The built-in tile reader computes the candidate root and the root at the
trusted size from the same tiles. It MUST authenticate every tile it uses
against the policy-accepted candidate size and root before it compares the
trusted-size root with the trusted root. Right-edge tiles of the candidate tree
are authenticated by reproducing the candidate root. Any other tile is
authenticated by hashing its own entries and comparing the result with its
entry in the parent tile, up to a right-edge tile. The reader MUST NOT use the trusted
root as input to that authentication. A stock RFC 6962 consistency verifier does so when
the trusted size is a power of two, and then cannot separate invalid tiles from
inconsistent history. The reader reads standard
`tile/<level>/<tile>[.p/<width>]` resources with fixed height 8: a full tile has
256 SHA-256 hashes and is 8,192 bytes. Responses MUST have the exact requested
width. Per attempt, reads MUST NOT exceed two tiles per tile level of the
candidate tree plus the full-tile retries below; a reader never reads all
entries or all level-zero tiles. Full tiles MAY be cached only after
authentication, keyed by full URL. Tile reads use the same bounded safe resource fetcher,
candidate tree-size limit, cancellation, and overall verification budget as
other log evidence; the aggregate entry-byte cap is not a hash-tile limit.

C2SP lets a log delete a partial tile once the corresponding full tile exists. On
HTTP `404` for a partial tile, the reader fetches that full tile once, keeps the
required prefix, and authenticates it against the candidate root. A reader MAY
also treat HTTP `403` as a missing partial tile for object stores that conceal
object absence. Another missing response or any other failure fails the attempt
without a raw scan.

Failure of an explicit proof source or the built-in tile path MUST NOT trigger
a complete-log scan or switch consistency sources. Preserve fetch failures and
classify invalid evidence under the [diagnostic rules](#checkpoint-failure-diagnostics).
Lower-level custom readers that genuinely lack both a proof source and tile
capability MAY use the existing missing-evidence fallback: in preferred-bundle
mode only, obtain a complete scan and verify both roots before advancement.
Required-bundle mode fails instead. A failed available capability is not missing
capability; built-in standard-resource readers MUST NOT use this fallback.

### Trusted Checkpoint Store Contract

Verification MUST check continuity against the exact state that it replaces.
An exact-state comparison includes origin, tree size, root hash, and witnessed
time; an absent expected checkpoint matches only an unseen origin. A failed
comparison MUST NOT write anything. The verifier reloads and checks continuity
against the winning state before another attempt. A lock/transaction-based
binding instead performs the check and advancement under the same lock or
transaction. Two conflicting extensions MUST NOT both succeed against the same
previous state.

Store inputs and persisted records MUST have a nonempty matching origin, a
nonnegative tree size exactly representable by the binding, a 32-byte SHA-256
root, and a valid witnessed timestamp representing an unambiguous instant.
Encoded fields MUST be validated without permissive decoding or numeric
rounding. Invalid caller input is an argument error; invalid persisted state is
`CHECKPOINT_STORE_ERROR`. Returned checkpoints and diagnostic roots MUST be
immutable or defensively copied so callers cannot change stored trust.

Cancellation and lock waiting share the invocation's remaining verification
budget. An abort observed before the irreversible publication operation MUST
prevent publication, including after waiting for a lock or flushing staged
bytes. A store MUST NOT merely return cancellation while a queued write
continues. Once publication has started, cancellation or an I/O error can leave
an indeterminate outcome: report failure, reconcile stored state, and never
assume the old checkpoint remains installed. A failed verification MUST NOT
return success because storage failed.

Locks MUST exclude competing writers for the entire protected operation.
Elapsed lock age alone MUST NOT authorize stealing a lock from a live or paused
writer. Recovery and release MUST NOT remove a successor's lock. Unexpected lock
inspection or removal errors MUST surface as storage failures, not an unbounded
retry loop.

### Durable Checkpoint Storage

Built-in durable adapters are optional. Any supplied durable adapter MUST meet
the store contract across every thread and process sharing its namespace, and
MUST acknowledge success only after a durable commit. A crash during replacement
must leave either the previous complete checkpoint or the replacement, never a
partial record. Bindings document supported storage/locking assumptions,
contention bounds, initialization, backup, and recovery procedures; no common
file format, database engine, or SDK dependency is required.

Initializing a new trust namespace MUST be an explicit action, distinct from
opening an existing store. Missing, unreadable, corrupt, or unsupported existing
storage MUST fail closed as `CHECKPOINT_STORE_ERROR`; verification MUST NOT
recreate it, discard records, or substitute an empty/in-memory store. A missing
component of previously recorded trust is storage loss, not an unseen origin.
An adapter MUST document how it distinguishes new origins from missing existing
state. No adapter can protect against arbitrary replacement of its entire
storage by a party that controls that storage; deployments MUST protect the
namespace and retain independently controlled recovery evidence.

Backups MUST NOT silently restore an older verifier baseline. Keep checkpoint
trust and its evidence archive outside the rollback boundary of the service
being verified. Opening or restoring storage does not authorize a break in
continuity; a necessary trust replacement follows the procedure below.

### Authorized Checkpoint Re-baselining

A continuity failure describes an observation, not its cause. A stale replica,
replay, authorized log restore, or attack can all produce rollback. An announced
restore, valid log signatures, a retry, or a process restart MUST NOT reset trust.
Re-baselining explicitly accepts a break in continuity; it does not prove the
replacement extends the old history.

Administrative replacement is separate from verification. Bindings MAY provide
an explicit method, permit an administrative exact-state compare-and-swap, or
require deployment-owned tooling. No reset method is added to the required
store interface, and no binding is required to permit downgrades through its
ordinary store update API. Recovery MUST:

1. Stop and drain, or fence, verification and lifecycle writers for the affected
   origin across all processes sharing the store.
2. Preserve the old trusted tuple, observed signed checkpoints, witness evidence,
   failed consistency evidence, and incident logs. A size/root/time tuple alone
   is not a signed evidence archive.
3. Obtain independently authenticated authorization from the deployment's
   recovery authority for the exact origin, old checkpoint, replacement, and
   trust policy. Retain the approver, incident/evidence reference, reason for the
   continuity break, and authorization time. A claim from the failing log is
   insufficient; an SDK audit-field argument does not authenticate an operator.
4. Independently verify the replacement's origin, log signature, witness quorum,
   and freshness under the authorized policy, and bind it to the exact approved
   size/root/time tuple. Ordinary checkpoint acceptance alone does not authorize
   rollback. Check recovered lifecycle state separately; replacing checkpoint
   trust does not repair lost issuance, rotation, or revocation history.
5. Replace only the exact reviewed old tuple. A stale expected value, storage
   error, or uncertain commit stops recovery for reconciliation, not an automatic
   reload/retry. Require durable acknowledgment when using a durable store, and
   read back the replacement before resuming. If the store prohibits replacement,
   explicitly initialize and seed a separate namespace and switch fenced consumers to it; do not erase
   the old namespace to return to first-contact trust.
6. Discard affected cached results and retained verified objects, rebuild readers
   and registries as needed, and complete fresh identity/lifecycle verification
   before resuming workflows.

Retain an audit record linking both tuples, authorization/evidence references,
and replacement time. It MAY be an external archive rather than an SDK-owned
table, but authorization must be recorded before replacement and the outcome
reconciled afterward. Preserve this evidence and monitor the new history.

## Stream Completeness and Logged State

A valid inclusion proof establishes that one entry exists. It does not establish
that all events for an FQDN were returned. The binding therefore separates:

- historical inclusion of a particular event; and
- fresh complete logged-state verification.

Fresh logged-state, non-revocation, and retirement decisions require a complete
stream view through a fresh accepted checkpoint. Operational continuity requires
a complete verified view through the current key but does not become current
protocol status. Supported
completeness modes are those defined by the method specification, including
full scan, trusted or monitored index, committed index, mirror/archive, and a
verified `dnsid-c2sp-stream-bundle@v1`. An untrusted index plus individual
inclusion proofs is not sufficient to prove absence of a later event.

A completeness assertion covers the first fully valid occurrence of each
logical event and every authenticated conflict under the authority rules below.
Later copies and unauthenticated noise may be omitted, but neither signed
forks nor the first fully valid occurrence may be omitted to change the result
or ordering. Scanners and trusted-index bundles must agree.

A `dnsid-c2sp-stream-bundle@v1` parser preserves and validates its signed
`fqdn`, `lr`, checkpoint, policy hash, complete-through tree size,
completeness mode, event entries and proofs, computed logged state, expiry, and
bundle signature. The reader requires the expected normalized FQDN and exact
complete `lr`; values selected by the bundle itself are not sufficient.
Accepted bundle verifier keys and the policy document are supplied independently
of the log origin and bundle. The discovery object
`{log-prefix}/dnsid-bundle-signer`, when present, is never a trust anchor.
Multiple accepted bundle verifier keys MAY overlap during a coordinated signer
rotation. Accepting the bundle signer and its asserted completeness mode is a
local policy decision; the reader still verifies the checkpoint and witness
quorum, every supplied C2SP proof, and lifecycle signatures/chain under the
candidate rules below, plus computed state, freshness, and signed expiry.
`state.event_count` counts applied logical events, not entry copies. The wire
summary is `state.logged_state`; SDKs expose it as `loggedState`, never as
protocol status.

The reader applies logical events in first fully verified occurrence order,
never sorting by `seq` or `ts`. Before returning stitched history to the shared
reducer, it applies the method's candidate rules:

1. Establish canonical encoding, inclusion, and exact signed context. Invalid
   global-log candidates cannot introduce state or keys. Accepted checkpoint,
   consistency, bundle inclusion, and completeness failures remain fatal.
2. If the canonical signed payload already identifies an applied event, ignore
   its lifecycle effect before rechecking current-key or terminal authority.
   Signature variants, including invalid-signature copies, cannot undo earlier
   authorization, reset key age, advance sequence, or move first-applied index.
3. For a new payload naming an applied predecessor, resolve all signer roles
   from that predecessor's verified post-state, including now-superseded keys.
   Otherwise use current verified state solely to recognize authenticated
   malformed-chain candidates. Initial ISSUANCE/MIGRATION retains bilateral
   or verified imported authority; later ISSUANCE cannot bootstrap a different
   entity key. Never trust a candidate `kid` or unverified predecessor.
4. Require every role signature for a new authenticated payload. Missing or
   invalid signatures, including stripped countersignatures, are noise and
   cannot reserve a logical ID.
5. Fully authenticated new payloads must continue the exact current logical
   predecessor, sequence, and state hash and satisfy timestamp and lifecycle
   rules. Signed forks, distinct duplicate genesis, and new post-terminal
   transitions are fatal, not omitted to recover earlier ACTIVE state.

Retain applied IDs, signed bytes, and post-states within configured history
limits. All copies consume input/scan limits even when deduplicated. A successor
cannot be applied before its predecessor. Structurally parseable signed chain
errors are checked after authentication, not hidden as encoding noise.

Ignoring an unauthenticated candidate never establishes completeness. Every
supplied bundle inclusion proof still verifies against its exact complete entry
bytes, even for ignored copies. An invalid lifecycle signature with a valid
inclusion proof is not itself an invalid Merkle proof. A direct `ReadEvent`
or exported proof claiming a valid signed occurrence must verify all of that
occurrence's signatures under historical authority; an ignored invalid-signature
copy cannot be returned as a valid standalone signed event or migration cutoff.

Failure of the accepted checkpoint, policy, witness quorum, or completeness
evidence is fatal rather than a candidate omission. REVOCATION and RETIREMENT
are terminal, and an unauthenticated event cannot introduce a key that
authorizes later events. Historical inclusion and the valid prefix before an
authenticated contradiction MAY still be reported separately.

If completeness, accepted-checkpoint freshness, chain continuity, or required
historical key material cannot be established, fresh complete logged-state verification fails
closed. Historical inclusion MAY still be reported separately. A fresh logged
`ACTIVE` result never replaces the fresh `ACTIVE` response required from `su`.

## Scope and Trust Policy

| Scope | Transport and trust expectations |
|---|---|
| `public` | HTTPS, independently anchored policy, accepted log signature, independent witness quorum, durable public read surface, and complete logged-state mechanism. |
| `testnet` | Out-of-band local trust anchors; HTTP and self-witnessing may be accepted only by explicit local policy. |
| `private-*` | Out-of-band endpoints, credentials, trust anchors, witness policy, and completeness guarantees for the declared verifier population. |

SDK defaults MUST NOT label a self-witnessed deployment `public`. Log keys,
witness keys, accountable-entity keys, and operational keys are separate roles.

## Trust Profiles

A DNSid C2SP trust profile is versioned, independently distributed JSON that
binds one exact log scope and prefix to its C2SP policy and accepted stream-bundle
signers:

```json
{
  "version": 1,
  "scope": "public",
  "log_prefix": "https://log.example",
  "tlog_policy": "log log.example+...\nwitness ...\nquorum ...\n",
  "bundle_verifier_keys": ["dnsid-stream-bundle+...+..."]
}
```

Version 1 has exactly these members. `scope` and `log_prefix` use the same
canonical rules as an `lr`; the policy MUST parse as the pinned C2SP policy
revision and its log key name MUST equal the checkpoint origin derived from
`log_prefix`; `bundle_verifier_keys` contains one or more signed-note Ed25519
verifier-key strings whose underlying public keys are distinct from each other
and from every checkpoint log or witness key. Their signed-note key IDs MUST
also be unique within the profile so a bundle `kid` selects exactly one key.
Unknown versions, members, duplicate JSON members, duplicate keys or key IDs,
malformed policy or keys, overlapping key roles, and mismatched origins fail
closed. Runtime limits, freshness, fallback, and checkpoint persistence are
local application policy and are not profile members.

An official service profile is selected explicitly and shipped through a
versioned SDK or release/configuration channel. SDKs MUST also accept a
caller-supplied profile in the same format. They MUST NOT infer a profile from
an identity's `lr`, or automatically trust a profile, policy, or signer fetched
from the log origin. A copy served at the log origin, including
`dnsid-bundle-signer`, is discovery and deployment diagnostics only.

`bundle_verifier_keys` is an array so a profile can accept old and new signers
during rotation. The operator distributes `[old, new]` before changing the
active signer and removes `old` only after the compatibility window. A client
that did not receive the transition fails closed after cutover. Automatic
root-key update requires a separately designed signed-metadata system and is
not part of this profile.

## Verification Convenience Factory

Bindings that provide both `c2sp-tlog` verification and a built-in bounded
standard-resource scanner MUST expose an idiomatic convenience factory for the
ordinary verification setup. The factory returns a `LogRegistry` with the
`c2sp-tlog` method registered, or an equivalent value directly accepted by the
binding's verification-only `IdentityManager` initializer:

```
TYPE C2spScanLimits
  maxTreeSize?: integer              // default 1,000,000 entries
  maxCheckpointBytes?: integer       // default 1,048,576 bytes
  maxEntryBundleBytes?: integer      // default 16,777,472 bytes
  maxTotalEntryBytes?: integer       // default 268,435,456 bytes
END

TYPE C2spResourceFetchGuarantees
  httpsOnly: boolean
  rejectsRedirects: boolean
  validatesAllResolvedAddresses: boolean
  connectsToValidatedAddress: boolean
  boundsResponseDuringRead: boolean
END

INTERFACE C2spBoundedResourceFetcher
  FetchBounded(url: string, maxBytes: integer) -> bytes
  SecurityGuarantees() -> C2spResourceFetchGuarantees
END

TYPE C2spTlogVerificationOptions
  trustProfile?: C2spTlogTrustProfile
  policyDocument?: bytes
  policyUrl?: string
  maxPolicyBytes?: integer
  resourceFetcher?: C2spBoundedResourceFetcher
  transport?: TransportConfig
  scanLimits?: C2spScanLimits
  trustedCheckpointStore?: TrustedC2spCheckpointStore
  checkpointMaxAge?: duration
  allowedClockSkew?: duration
  bundleVerifierKeys?: []bytes
  maxBundleLifetime?: duration
  maxStreamBundleBytes?: integer
  maxStreamBundleEvents?: integer
  requireStreamBundle?: boolean
END

CreateC2spTlogVerificationRegistry(options: C2spTlogVerificationOptions) -> LogRegistry
```

Names are illustrative. A language binding may call the bounded resource
fetcher a transport and may express cancellation, deadlines, durations, and
capability declarations idiomatically, but it preserves the same behavior.

Exactly one of `trustProfile`, `policyDocument`, and `policyUrl` is required.
When `trustProfile` is selected, direct bundle verifier keys MUST NOT also be
supplied; its exact scope and log prefix constrain every reader created by the
factory. `policyDocument` is already trusted caller input. `policyUrl` is an explicitly caller-selected
absolute HTTPS trust-policy location. The factory MUST NOT infer a policy URL
from an unverified identity record, its `lr`, or its log prefix. In particular,
the advisory `<log-prefix>/dnsid-policy` location does not become a trust anchor
through discovery. Testnet and deployment tooling SHOULD export the policy URL
as separate trusted configuration, including any non-default port, rather than
asking an application to reconstruct it from `lr`.

The effective bundle verifier keys come from the selected trust profile or the
direct `bundleVerifierKeys` option. When that set is empty, the factory uses the
standard bounded raw scanner. When one or more independently trusted verifier
keys are supplied, the factory uses stream bundles as the preferred evidence source for ordinary
reader operations. `maxBundleLifetime` is then required and positive; bundle
byte and event limits retain finite SDK defaults. `requireStreamBundle` requires
at least one verifier key and disables raw-scan fallback. This mode is useful for
deployment validation and environments where an unexpectedly unavailable bundle
endpoint must be visible as failure.

The default raw-scan ceiling is one million entries and 256 MiB of aggregate
entry bytes per scan, not a cheap lookup. Operators SHOULD reuse verification
registries, transports, and checkpoint stores, observe fallback frequency and
bytes/time spent, and lower existing limits or require bundles where predictable
cost matters. `requireStreamBundle` disables evidence fallback, not the bounded
`ReadEvent` discovery scan described below. All resources and migration hops
remain inside the invocation's [overall budget](README.md#verification-resource-budgets).
No new indexing service or telemetry API is required by this guidance.

The bundle source derives the exact endpoint from the authenticated bound
reference, fetches it with the same bounded resource fetcher, requires `200 OK`,
rejects redirects, and verifies the expected FQDN and exact `lr` in addition to
the full bundle contract above. In preferred mode it MAY fall back to the raw
scanner only for HTTP `404`, `408`, `429`, or `5xx`, when a transport or body
read fails with an explicitly transient error before a complete response body
is obtained. An otherwise valid bundle that advances a stored checkpoint uses
the built-in hash-tile path, not a complete raw scan. A hash-tile or explicit
proof-source failure MUST NOT trigger bundle availability fallback. An
interrupted or truncated body read is availability failure; a completely read
body that is truncated or malformed bundle evidence is invalid evidence. Redirects, other
HTTP statuses, unsafe destinations, response-limit violations, rollback,
equal-size root conflicts, an invalid supplied consistency proof, and any
completely obtained body that is malformed, expired, policy-mismatched,
unknown-signer, signature-invalid, incomplete, or otherwise invalid fail closed
instead of silently downgrading to a scan. `requireStreamBundle` disables
availability fallback, but does not disable hash-tile consistency reads. The
lower-level custom-reader missing-capability exception is defined only under
[consistency evidence selection](#checkpoint-consistency-evidence-selection).
Audit and testnet callers can continue to select raw scanning by omitting
bundle verifier keys.

A final event reference contains an opaque stream ID, not the identity FQDN
needed for the standard bundle URL. A `ReadEvent` implementation MAY use the raw
scanner only to discover the referenced event's FQDN, but it MUST then rebuild
the event's complete lifecycle through the preferred or required bundle source
and require the referenced logical event to appear in that verified history
before returning it. A fully signature-valid later copy may resolve to an
already applied event, but the requested occurrence's exact index and proof
must still verify and be retained; do not substitute the first copy's evidence. This discovery read is not bundle fallback; `requireStreamBundle`
still prohibits returning evidence when that bundle fetch or verification
fails.

`transport` and `resourceFetcher` are mutually exclusive; supplying both is an
`ArgumentError`. When no resource fetcher is supplied, the SDK constructs one
from `transport` (or an empty `TransportConfig`) that applies `dnsServer`,
`caBundlePath`, and `privateAddressHosts` exactly as the core HTTPS fetcher does
([05: Private Address Hosts](05-transport-and-registry.md#private-address-hosts)),
and that:

- rejects URL credentials and fragments;
- rejects redirects rather than following them;
- resolves and rejects every disallowed destination address, then connects to
  an address that was actually validated so DNS rebinding cannot bypass the
  check;
- bounds the decoded response while reading it, not after buffering it;
- requires HTTP status `200 OK`; and
- supports cancellation or finite deadlines so a resource read cannot wait
  indefinitely.

The policy response is limited by `maxPolicyBytes`, which defaults to 1 MiB.
The factory then parses the official `tlog-policy` format. Unsafe destinations,
redirects, oversized responses, invalid options, and malformed policy documents
are deterministic non-transient failures. A genuine timeout or unavailable
remote endpoint may be transient.

A supplied resource fetcher is trusted caller infrastructure, but it MUST expose
a bounded fetch operation and explicitly report the guarantees above. The
factory validates those guarantees before accepting it for `policyUrl` or a
`public` log and rejects insufficient capabilities as early as the language's
factory model permits. It also checks the returned byte length defensively;
that check does not replace bounding during the read. A testnet fetcher may
implement an explicit hostname-scoped private or loopback allowlist, with the
same semantics as `privateAddressHosts`, while still validating every
resolution and connecting to the validated address. Transports
that cannot provide the stated guarantees, including intentionally redirecting
or plain-HTTP private transports, remain available through the lower-level
composition API rather than weakening the safe factory. The same fetcher
instance is used for the policy and standard log resources so custom DNS, TLS,
proxy, credential, and timeout behavior does not diverge between them.

C2SP standard-resource geometry is fixed, not a resource-limit option. A full
entry bundle contains 256 entries; only the final bundle may be partial. Each
entry is at most 65,535 bytes and has a two-byte length prefix, so the default
maximum bundle response is exactly:

```text
256 * (2 + 65,535) = 16,777,472 bytes
```

A caller may choose a lower `maxEntryBundleBytes` to reject unusually large
logs, but MUST NOT configure a different entries-per-bundle value. All supplied
limits are positive integers. `maxTotalEntryBytes` independently limits the
aggregate scan, so accepting a tree size does not promise acceptance of every
possible tree of that size.

`allowedClockSkew` defaults to zero and MUST be non-negative.
`checkpointMaxAge`, when supplied, MUST be positive and configures the local
freshness policy used by fresh complete logged-state and non-revocation checks.
When it is absent, historical inclusion, bilateral binding, and operational
continuity may still be verified, but `VerifyNonRevocation` and any operation
requiring fresh logged-state evidence fail closed. C2SP policy files do not set
this application-local freshness decision. A reader MAY answer `VerifyNonRevocation`
from the complete lifecycle snapshot it already verified for binding and
continuity while that snapshot's checkpoint is within `checkpointMaxAge` and any
bundle validity; otherwise it MUST acquire new evidence. A second fetch adds no
freshness guarantee beyond `checkpointMaxAge`.

The factory registers the parsed policy and built-in complete scanner and
defaults to a process-lifetime in-memory trusted-checkpoint store when no store
is supplied. One store instance is shared by every reader created from the
returned registry. Documentation MUST identify the default as
restart-ephemeral and direct deployments needing rollback protection across
restarts to inject durable storage.

The factory eagerly validates mutually exclusive options, ranges, URL shape,
fetcher capabilities, policy retrieval, and policy syntax. Validation that
depends on a later `lr`, such as whether the policy covers its checkpoint
origin, fails when that reader is constructed or first used, before evidence is
accepted.

This convenience API does not replace the lower-level composition surface.
Bindings continue to expose policy parsing, custom source/scanner construction,
method registration, and checkpoint-store injection for private transports,
portable bundles, mirrors, archives, and other advanced deployments.

## DNSid-Managed Trust

Bindings MUST expose a separately named, opt-in convenience factory for
verification against the reviewed trust roots of DNSid-managed DNSid
logs. Calling this factory is an application trust decision; it is product
convenience, not DNSid or C2SP protocol authority. The generic verification
factory above never selects these roots when caller trust is omitted.

The initial managed catalog is:

| Scope | Canonical log prefix | Embedded trust |
|---|---|---|
| `public` | `https://log.dev.dnsid.ai` | One reviewed `dnsid-c2sp-tlog-trust-profile@v1` document. |
| `public` | `https://log.dnsid.ai` | One reviewed `dnsid-c2sp-tlog-trust-profile@v1` document. |

Both initial entries prefer verified stream bundles and use hash tiles for
checkpoint advancement. Raw scanning is permitted only under the bundle
availability fallback rules above, not after a consistency-path failure.

The catalog is private SDK data, not a new wire format. Each entry contains an
ordinary trust profile or policy document supported by the generic factory.
SDK releases vendor reviewed snapshots from the maintained product source; SDK
builds and runtime verification MUST NOT download, discover, or rewrite managed
trust material. A profile, policy, signer, or update advertised by a log origin
is not trusted unless a later SDK release or explicit caller configuration
independently accepts it.

The managed factory parses the complete `c2sp-tlog` `lr` and dispatches on
exactly:

```text
(scope, canonical log_prefix)
```

The parser MUST first enforce the ordinary reference grammar and canonical URL
rules. Selection MUST NOT use prefix, suffix, hostname-substring, environment
label, policy-origin inference, or fallback to another catalog entry. Unknown
selectors, wrong scopes, deceptive hostnames, and malformed or noncanonical
references fail closed. In the ordinary `IdentityManager` flow this selection
occurs only after `sg` authenticates the record containing `lr`.

For each catalog entry, the implementation constructs an ordinary generic
verification registry and registers one outer exact-dispatch factory. It reuses
the selected registry's bound reader rather than implementing verification a
second time. One supplied or default resource fetcher and one checkpoint store
are shared across all catalog entries. Catalog construction MUST parse and
validate every embedded document, require each profile selector or policy origin
to agree with its catalog selector, and reject duplicate selectors.
Caller-supplied trust MUST NOT be merged into this managed catalog.

The language-agnostic surface is:

```
TYPE DnsidManagedVerificationOptions
  resourceFetcher?: C2spBoundedResourceFetcher
  trustedCheckpointStore?: TrustedC2spCheckpointStore
END

CreateDnsidManagedVerificationRegistry(options?: DnsidManagedVerificationOptions) -> LogRegistry
```

Names, asynchronous construction, and cancellation are language-idiomatic. The
managed options expose only shared infrastructure: a bounded safe resource
fetcher, a trusted checkpoint store, and any idiomatic cancellation signal.
Callers needing different trust, freshness, limits, or bundle requirements use
the generic verification factory.

With no options, the managed factory uses the generic safe fetcher and scan
limits plus these fixed defaults:

- checkpoint maximum age: 10 minutes;
- maximum stream-bundle lifetime: 10 minutes;
- allowed clock skew: zero;
- verified stream bundles preferred for profile-backed entries, with hash-tile
  consistency proofs for checkpoint advancement and raw scanning only under
  the bundle availability fallback rules above;
- policy-only entries use the bounded raw scanner directly; and
- one in-memory checkpoint store shared by every catalog entry and reader from
  that managed registry.

An invalid or untrusted bundle never triggers raw fallback. The default store is
registry-lifetime and normally retained for process lifetime, but it is
restart-ephemeral. Long-running deployments that require rollback resistance
across restarts SHOULD inject durable storage and reuse the managed registry
rather than constructing one per verification.

## Errors

Bindings use the shared SDK error taxonomy and distinguish at least:

- malformed reference or entry;
- unsupported profile, event, algorithm, or C2SP version;
- canonicalization failure;
- missing or invalid lifecycle signature;
- signer-role key mismatch;
- context or chain mismatch;
- stale preparation or idempotency conflict;
- append rejection or indeterminate submission;
- invalid checkpoint, proof, policy, or witness quorum;
- incomplete stream history; and
- stale logged-state evidence.

Parse, option, unsafe-destination, redirect, response-limit, canonicalization,
signature, context, and chain errors are non-transient. A retry cannot repair
those errors without changing input or configuration. Genuine network outages,
timeouts, pending submissions, and unavailable checkpoints may be transient.
An indeterminate direct append result is retried with the same idempotency key and exact
entry bytes, never by regenerating timestamps or signatures.

### Checkpoint Failure Diagnostics

Bindings MUST expose machine-readable checkpoint failure classifications that
map to the [stable categories](conformance/README.md#stable-error-categories).
Class and field names are binding-idiomatic; typed kinds MAY provide the mapping
instead of a literal category field. Message matching is not a supported API.

| Category | Condition |
|---|---|
| `LOG_ROLLBACK` | The policy-accepted candidate has a smaller tree size than trusted state. |
| `LOG_FORK` | The policy-accepted candidate has the same tree size but a different root. |
| `LOG_INCONSISTENT` | A larger policy-accepted candidate has an invalid explicitly supplied consistency proof, the trusted-size root computed from candidate-authenticated hash tiles differs from the trusted root, or a verified complete scan reproduces the candidate root but contradicts the trusted prefix root. |
| `CHECKPOINT_STORE_ERROR` | Trusted storage is unavailable, malformed, lost, or refuses the operation. |

Before using a complete scan as consistency evidence, verify that its required
candidate prefix is contiguous and reproduces the candidate root. Missing leaves,
invalid indexes, or failure to reproduce that root is `INVALID_EVIDENCE`, not
`LOG_INCONSISTENT`. Only after that check can a contradiction with the trusted
prefix establish `LOG_INCONSISTENT`. Invalid supplied consistency evidence MUST
NOT be treated as missing evidence or trigger raw fallback.

For the built-in hash-tile path, malformed tile lengths or failure to
reproduce the candidate root is `INVALID_EVIDENCE`, not `LOG_INCONSISTENT`.
Only after tile authentication can a trusted-size root mismatch establish
`LOG_INCONSISTENT`. Tile retrieval failures retain their transport
classification, including after a full-tile retry; none permits raw
fallback or a trust reset.

Continuity diagnostics MUST carry the origin, trusted and observed tree sizes,
both root hashes, and an underlying cause when one exists. These values remain
available through public verification wrappers. If a binding exposes a split-view
flag, it is true only for the equal-size root conflict; false does not imply the
failure is safe or that recovery is authorized. No classification establishes
malice or legitimate recovery.

Bindings MUST separately identify missing consistency capability/evidence without
message matching. It MAY trigger only the lower-level custom-reader
[missing-capability fallback](#checkpoint-consistency-evidence-selection). If surfaced,
it is a non-transient configuration/evidence failure, not a fork or an invalid
proof; it does not require a new shared category. Fetch errors, cancellation,
and storage failures MUST retain their causes and MUST NOT be relabeled
`LOG_INCONSISTENT`. Retrieval failures retain their transport retry classification.
The four categories above are non-transient and fail closed without replacing
trusted state or substituting empty trust. A post-publication storage failure
can have an indeterminate outcome as described in the store contract; earlier
valid advances in a multi-checkpoint operation need not be rolled back.

## Conformance and Interoperability

Each SDK implementation provides tests for:

- reference parsing and origin derivation;
- canonical signed bytes and complete entry bytes for every supported event;
- duplicate-member and non-canonical JSON rejection;
- required context and exact logical predecessor chain validation in every scope;
- ES256 high-S/low-S variants before and after originals, independently re-signed
  identical payloads, stripped/invalid countersignatures, and successors that
  remain valid when a copy appears before the original;
- different leaf hashes with equal logical IDs, unchanged key age/sequence on
  replay, signed extension/timestamp differences, historical-key forks, and
  genuinely new post-terminal conflicts;
- first-occurrence completeness and logical event counts agreeing between
  scanners and bundles, with invalid supplied proofs still fatal;
- exact signed migration cutoffs, valid later-copy cutoffs, recursive/cyclic or
  unavailable source history, and destination MIGRATION predecessor IDs;
- all signer-role success and failure cases;
- split ISSUANCE across independent accountable-entity and operational
  providers;
- KEY_ROTATION with both `prev_op` and `new_op`;
- exact-byte idempotent append and crash recovery;
- checkpoint, inclusion proof, consistency, witness quorum, and policy failures;
- the [consistency evidence selection and hash-tile scenarios](conformance/README.md#c2sp-checkpoint-continuity-and-storage),
  including scan reuse before an explicit source, per-level tile-request
  bounds, full-tile recovery, candidate authentication before the trusted-root
  comparison at power-of-two trusted sizes, and no scan fallback after
  proof-source or tile failures;
- complete versus incomplete stream behavior;
- factory rejection of zero or multiple policy sources, malformed HTTPS URLs,
  redirects, unsafe destinations, oversized policy responses, invalid fetcher
  capabilities, and invalid limits;
- the fixed 256-entry bundle geometry and exact 16,777,472-byte default maximum;
- one checkpoint store shared across readers and restart-ephemeral default-store
  behavior;
- the [checkpoint continuity and storage scenarios](conformance/README.md#c2sp-checkpoint-continuity-and-storage),
  including diagnostic fields through public wrappers, contention, cancellation,
  and authorized replacement; durable-adapter cases apply when one is provided;
- configured checkpoint freshness and clock skew, including fail-closed
  non-revocation when freshness is absent or stale;
- factory-to-`IdentityManager` verification from raw standard C2SP resources;
- factory-to-`IdentityManager` verification through the authenticated
  `{log-prefix}/streams/{fqdn}?format=bundle` endpoint, including exact FQDN and
  `lr` binding, signer rotation overlap, required-bundle mode, bounded reads,
  permitted availability fallback, hash-tile advancement in preferred- and
  required-bundle modes, the lower-level custom-reader missing-capability
  exception, and no fallback after invalid bundle bytes or consistency-path
  failures;
- trust-profile conformance covering exact scope/prefix binding, multiple
  bundle verifier keys for rotation, caller-supplied profiles, and rejection of
  unknown or duplicate members, malformed or colliding keys, bundle/checkpoint
  key-role overlap, and policy-origin mismatch;
- managed-catalog selection covering exact development and production
  selectors, wrong scopes, unknown and deceptive prefixes, and malformed or
  noncanonical references; and
- shared published vectors accepted and rejected identically by every SDK.

Factory integration tests use a maintained local or hermetic fixture rather
than requiring a mutable public example domain. Documentation may additionally
name a maintained public verification target, but examples using placeholders
MUST explain how to provision or locate a compatible target.

At least one interoperability test MUST prepare and accountable-entity-sign an
ISSUANCE in one SDK, operationally countersign it in another SDK, append it
without changing the entry, and verify it from raw C2SP checkpoint, tile, and
entry-bundle resources in every supported SDK.
