# DNSid C2SP TLog Method Specification

Local draft amendment: Section 4.1 adds explicit advertised-log trust and updates
the related policy, bundle-key, and assurance rules. This copy is based on DNSid
specification revision `1cd7119c901012f3dc15e09d2f6e2c847d2831ed` and is no longer
an unchanged mirror. The amendment requires upstream specification agreement
before release. Existing TXT, lifecycle-entry, checkpoint, and bundle encodings
are unchanged.

This is the corrected pre-1.0 `c2sp-tlog` contract. The method name, envelope
`v:1`, and `dnsid-c2sp-stream-bundle@v1` remain unchanged. Signature-independent
event identity and predecessor chaining replace the earlier development rules;
this is a breaking correction, not a backward-compatible clarification.

Deploy corrected readers, writers, monitors, and bundle producers together and
retire incompatible clients. Preserve an existing stream if its complete history
verifies under this corrected contract; a public ISSUANCE-only history can
already conform without changing signed bytes, keys, or references. Preservation
does not permit successors to a terminal history. A nonconforming history MUST
NOT be continued under these rules; retain its bytes/proofs as historical
evidence and use a fresh stream for a new conforming history. No log reset,
history rewrite, old-format fallback, or upgrade migration is required or defined.

Inventory histories and reconcile outstanding submissions before cutover.
Never replace exact submission bytes that may already have been appended.
Deployments MUST NOT run incompatible and corrected writers concurrently on
the same stream or rely on old readers rejecting corrected histories: the
unchanged method/version labels do not distinguish the earlier rules.

## 1. Introduction

This document defines a DNSid lifecycle log method that uses a C2SP-compatible transparency log as an append-only verifiable log for DNSid lifecycle events.

A C2SP transparency log provides a Merkle-tree-backed append-only log, signed checkpoints, inclusion proofs, and optional witness cosignatures over checkpoints. DNSid lifecycle events are recorded as log entries so that verifiers can reconstruct lifecycle history associated with a DNSid identity and verify that particular lifecycle events were included in a log state accepted by local policy.

This document defines the DNSid log method named `c2sp-tlog`.

Version 1 strengthens the base lifecycle-event model with signed method and
identity-instance context, a signed predecessor chain, new-operational-key proof
of possession, complete-stream evidence rules, and fatal handling of
authenticated contradictions. These method requirements supplement rather than
replace the base event authorizations.

This method is intended to support public Internet-scale deployments, consortium deployments, and local-only testnet deployments. Production deployments are expected to use third-party witness cosignatures and durable log storage. Local-only testnet deployments MAY use locally generated trust anchors and local witnesses, subject to verifier policy.

### 1.1. C2SP Profile Version

This specification profiles these C2SP versions and revisions:

| Specification | Pinned version or revision |
|---|---|
| `tlog-checkpoint` | `https://c2sp.org/tlog-checkpoint@v1.0.0` |
| `tlog-tiles` | `https://c2sp.org/tlog-tiles@v0.1.0` |
| `tlog-proof` | C2SP source revision `ab17a74116563005f908b9167e6421cc929a5c2b` |
| `tlog-policy` | C2SP source revision `1896a5aea5559b3203d275d0206d872f59348cf5` |
| `tlog-witness` | `https://c2sp.org/tlog-witness@v1.0.0` |
| `tlog-cosignature` | `https://c2sp.org/tlog-cosignature@v1.0.1` |
| `tlog-mirror` | C2SP source revision `d0fe789122c75b903bfc1680b0b8b8dc570f0db3` |
| `signed-note` | `https://c2sp.org/signed-note@v1.0.0` |

The source revisions identify the named Markdown file in the C2SP/C2SP
repository at that commit. Implementations MUST implement these pinned versions
and revisions. A verifier MAY accept a later C2SP version only when local policy
determines that it is compatible with this profile.

## 2. Method Name

The DNSid log method name is:

```text
c2sp-tlog
```

The method name is case-sensitive and MUST be encoded exactly as `c2sp-tlog` in the DNSid `lr` tag. Verifiers MUST NOT treat other casings, such as `C2SP-TLOG` or `c2sp-TLog`, as equivalent.

## 3. `lr` Reference Syntax

The `lr` value for this method identifies a verification scope, a C2SP tiled-log URL prefix, and a DNSid event stream identifier.

```text
lr=c2sp-tlog:[scope]:[log-prefix]#[stream-id]
```

ABNF:

```abnf
c2sp-tlog-lr = "c2sp-tlog:" scope ":" log-prefix "#" stream-id

scope         = "public" / "testnet" / private-scope
private-scope = "private-" 1*(ALPHA / DIGIT / "-")

log-prefix    = uri-reference-no-fragment
stream-id     = 1*( unreserved / pct-encoded / "." / "-" / "_" / "~" )

; uri-reference-no-fragment is an absolute URI conforming to RFC 3986
; whose fragment component is absent.
;
; unreserved and pct-encoded are defined by RFC 3986.
```

The `scope` component identifies the verification scope of the log deployment.

- `public` identifies a public log intended for unauthenticated Internet-scale verification.
- `testnet` identifies a local, development, or non-production deployment whose trust anchors and witness policy are obtained out of band unless the verifier explicitly selects Section 4.1.
- Values beginning with `private-` identify private or consortium deployments whose trust anchors, log endpoints, and witness policy are obtained out of band unless the verifier explicitly selects Section 4.1. Access credentials remain out-of-band configuration.

For `public` scope, `log-prefix` MUST be an `https` URI. For `testnet` and `private-*` scopes, `log-prefix` SHOULD be an `https` URI, but MAY be an `http` URI when permitted by local policy.

A parser MUST parse `lr` by removing the literal prefix `c2sp-tlog:`, reading `scope` up to the next literal `:`, then splitting the remainder at the final raw `#`. Everything before that `#` is `log-prefix`; everything after it is `stream-id`. Parsers MUST NOT split `log-prefix` on embedded `:` characters.

The `log-prefix` component is the C2SP tiled-log URL prefix. It identifies the HTTP namespace under which the log checkpoint, tiles, and entry bundles are exposed. The URI MUST be canonical: it MUST NOT contain userinfo, query, fragment, dot segments, or a trailing slash; its scheme and host MUST be lowercase; any default port MUST be omitted before origin derivation; the host MUST be an A-label IDNA name or ASCII address literal; unreserved percent-encodings in the path MUST be decoded; remaining percent-encodings MUST use uppercase hex digits; and percent-encoded slash or backslash (`%2F`, `%5C`) MUST be rejected. Verifiers append the exact C2SP tiled-log paths `<prefix>/checkpoint`, `<prefix>/tile/<L>/<N>[.p/<W>]`, and `<prefix>/tile/entries/<N>[.p/<W>]` to this prefix.

The checkpoint origin for a DNSid C2SP tlog deployment is the scheme-less authority and path of `log-prefix`, with no trailing slash. For example, the checkpoint origin for `https://tlog.example.com/dnsid` is `tlog.example.com/dnsid`. The derived origin MUST be a valid C2SP signed-note key name: non-empty, with no Unicode space characters and no `+` character. A verifier MUST reject a checkpoint whose origin does not match the origin derived from the `lr` value.

The `lr` value is carried in a DNSid TXT tag value, whose base grammar excludes semicolon and space characters. Any character in `log-prefix` or `stream-id` that is not permitted by the DNSid TXT tag-value grammar MUST be percent-encoded before publication.

The `stream-id` component identifies one DNSid identity-instance stream within
the log. It MUST remain stable for that identity instance and MUST be distinct
from every earlier or concurrent identity instance, including an instance that
uses the same DNSid FQDN. A version `1` writer SHOULD generate at least 128 bits
of cryptographically secure randomness and encode it as unpadded base64url. A
human-readable form MAY prefix that value with the lowercase FQDN, but the bare
FQDN is not a valid identity-instance identifier because it cannot distinguish
replacement after revocation or retirement.

Verifiers MUST NOT rely on `stream-id` alone for authorization. Each event
payload MUST contain an `fqdn` field, and the signed context in every scope
MUST match the selected `stream-id` and complete `lr`. A replacement identity
that reuses an FQDN MUST use a fresh `stream-id` and a fresh ISSUANCE genesis;
it MUST NOT continue or reactivate the terminated stream.

Examples:

```text
lr=c2sp-tlog:public:https://tlog.example.com/dnsid#agent.example.8pPjQf1fS9yWm4aR2k7cVQ
lr=c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw
lr=c2sp-tlog:private-lab:https://ledger.lab.example/log#agent.example.Yx5x4IiqQ9O9w1Qh1pFQ4A
```

A verifier uses this reference to locate DNSid lifecycle events submitted to
the identified log and to select one identity-instance stream for the DNSid
FQDN under verification.

## 4. Verification Scope

This method supports verification in the scope identified by the `scope` component of the `lr` value.

For `public` scope, verification is possible without prior authorization by retrieving log data, event entries, checkpoints, and proofs from the identified log, mirror, archive, or portable proof bundle. A public deployment MUST publish enough information for verifiers to obtain or validate:

- the log checkpoint;
- the log public key;
- the accepted C2SP policy, including the log public key, accepted witness public keys, and witness quorum policy;
- the DNSid event entry bytes;
- the event index in the log;
- the Merkle inclusion proof; and
- enough lifecycle-stream information to resolve fresh complete logged state
  when required.

For `public` scope, the deployment MUST publish a policy file in the C2SP `tlog-policy` format for the log. The policy MUST identify an accepted log key whose key name is the checkpoint origin derived from `log-prefix`, the accepted witness keys, and the witness quorum rule. The policy MUST be available from a stable deployment specification, an applicable DNSid Log Method Registry reference, local verifier configuration, the fixed resource `log-prefix` followed by `/dnsid-policy`, or the trust-profile resource defined in Section 4.1. A verifier MUST obtain the C2SP policy from a source accepted by local policy before accepting DNSid C2SP tlog proofs. A policy fetched from `log-prefix` followed by `/dnsid-policy` is advisory unless its digest, signing key, distribution channel, registry entry, or another trust anchor is accepted by verifier policy. Unless the verifier explicitly selects Section 4.1, it MUST NOT accept a public-scope policy solely because it was served by the same endpoint named in `lr`.

For `testnet` and `private-*` scopes, the verifier MUST obtain trust anchors, witness policy, and data-source endpoints out of band unless it explicitly selects Section 4.1. Access credentials MUST remain out-of-band configuration. Such deployments MAY restrict read access, provided that verifiers in the declared verification scope can obtain entries or portable proofs sufficient to verify inclusion, timestamps, and lifecycle state.

A verifier does not need write access to the log. Verification requires read access to relevant log data and software capable of:

- parsing the DNSid `lr` value;
- obtaining the applicable C2SP tlog policy;
- retrieving or receiving DNSid event entries;
- verifying C2SP checkpoints;
- verifying checkpoint note signatures, including witness cosignatures, according to local policy;
- verifying Merkle inclusion proofs;
- validating DNSid event signatures according to this specification and the base DNSid specification; and
- reconstructing fresh complete logged state from a complete stream view when
  required.

Verification MAY use an untrusted indexer, mirror, API service, or portable proof bundle. For stronger assurance, verifiers SHOULD verify C2SP proofs locally and SHOULD obtain log checkpoints from more than one source or from witnesses accepted by local policy.

### 4.1. Explicit Advertised-Log Trust

A verifier MAY explicitly delegate log trust to the HTTPS endpoint selected by
an authenticated DNSid record's `lr`. This is a local verifier trust decision,
never a default or a decision requested by the record. It MUST NOT be used as
fallback after unknown catalog selection or failure of independently configured
trust. The verifier MUST authenticate the record signature before discovery;
a direct log-reader caller instead explicitly selects the reference to verify.

The log publishes a version 1 trust profile at exactly
`{log-prefix}/dnsid-trust-profile`. Append the literal resource path without
replacing an existing prefix path or port. The profile is a UTF-8 JSON object
with exactly these members:

| Member | Meaning |
|---|---|
| `version` | JSON integer `1`. |
| `scope` | Exact scope from the selected canonical `lr`. |
| `log_prefix` | Exact canonical HTTPS log prefix from that `lr`. |
| `tlog_policy` | String containing the complete accepted C2SP policy bytes encoded as UTF-8, without newline normalization. |
| `bundle_verifier_keys` | Array of accepted signed-note Ed25519 bundle-verifier key strings; empty selects complete raw scanning. |

Unknown versions or members, duplicate JSON members, malformed policy or keys,
origin mismatch, duplicate bundle keys or key IDs, and overlap between bundle,
checkpoint-log, or witness public-key roles MUST fail closed. The policy's log
key name MUST equal the checkpoint origin derived from `log_prefix`. A bundle
key ID MUST select exactly one key. Log and witness roles MUST also use distinct
public keys, regardless of note-key encoding or name. Policy parsing and quorum
evaluation MUST enforce finite local-work limits before expanding reused or
nested groups; bounding response bytes alone is insufficient. Existing
public-scope log-signature and witness-quorum requirements still apply.

Discovery MUST require HTTPS with certificate validation, exact `200 OK`, no
redirects, validated destination addresses, bounded reads, and a finite shared
verification budget. Non-HTTPS prefixes fail before discovery I/O, including in
`testnet` and `private-*`. Private-network access requires explicit local
transport policy. Hostname allowances also cover counterparty-selected paths
and ports on those hosts; record authentication does not authorize internal
network access. Fetching a profile MUST NOT forward registry API credentials.
The profile MUST NOT select alternative resource URLs, credentials, freshness,
or resource limits. No alternate discovery resource is defined.

The verifier accepts the profile's policy and bundle keys for that exact
selector only, separately from the bundle being verified. It MUST still verify
all checkpoint signatures, quorum, proofs, lifecycle signatures, context,
chain, completeness, freshness, and checkpoint continuity. Failed discovery or
verification MUST NOT downgrade to a different trust mode. Migration predecessor
reads require the same checks and normal recursion and resource limits.

This mode delegates current trust-root selection to the HTTPS endpoint. It does
not pin roots on first use: each uncached verification obtains a new profile
snapshot and uses it consistently throughout that operation. Changes MUST NOT
reset retained checkpoint state. Retained checkpoint state MUST identify its
exact discovery scope, with atomic first admission and durable ownership when
checkpoint storage is durable. A conflicting scope, or an existing checkpoint
whose discovery ownership cannot be established, MUST fail closed without
adopting or resetting it. Explicit local opt-in to advertised-log trust authorizes
admission of previously unseen logs, subject to mandatory verification and finite
storage limits. In an identity-manager flow, defer all new-origin writes until
mandatory verification and any configured counterparty acceptance succeed.
A counterparty allowlist is optional; its absence MUST NOT prevent admission,
while an empty configured list denies all. A deliberate direct-reader selection
instead approves its target and fully verified signed migration predecessors.
Protocol failure before publication, acceptance denial, and mere reference
retrieval MUST NOT consume permanent selector capacity. Provisional
evidence MUST NOT become reusable verified evidence before checkpoint publication.
Admission and the first checkpoint write remain atomic, with exact-state
continuity checks at publication. Capacity recovery MUST preserve retained
checkpoints and ownership rather than expire or evict them. DNSSEC requirements
remain local verifier policy. The mode does not establish independent witness
operation, external approval of the accountable entity, or application
authorization, and MUST NOT be represented as independently anchored public
transparency assurance. An
endpoint compromise can replace roots or completeness signers. Verifiers that
need independently accepted roots MUST use Section 4's out-of-band trust paths.

## 5. Log Entry Model

Each occurrence of a DNSid lifecycle event is represented by one C2SP tlog
entry whose entry bytes contain one complete event payload. Multiple entries
may represent the same logical event as defined in Section 8.1.

This method uses a single global append-only log per `log-prefix`, rather than
one log per DNSid FQDN. One DNSid identity instance maps to one ordered
lifecycle stream selected from the larger log. An FQDN can therefore select
different streams over time as old identity instances terminate and replacement
instances are issued. In every scope, the selected stream consists of entries
whose signed method context matches the complete selected `lr` and whose `fqdn`
field matches the DNSid identity under verification.

The log MAY contain lifecycle streams for many DNSid FQDNs. The log MAY also contain non-DNSid entries. Verifiers MUST ignore entries that:

- are not a canonical DNSid lifecycle event entry as defined in Section 7;
- contain an event for a different DNSid FQDN;
- use an unsupported event version;
- use an unsupported event type;
- fail DNSid event signature validation;
- are not included in the log under a valid C2SP inclusion proof; or
- are not included under a checkpoint accepted by local log and witness policy.

Logical event ordering is determined by the index of each event's first fully
verified, applied occurrence. Lower indexes are earlier; later copies do not
move an event. The signed `ts` field is metadata and MUST NOT be used to reorder
lifecycle events.

A single C2SP tlog proof proves inclusion of one entry in a checkpointed Merkle tree. It does not by itself prove that the verifier has seen all entries for a DNSid FQDN. Current-state verification therefore requires a complete stream view as described in Sections 12 and 13.

## 6. Supported Event Types

This method supports the DNSid core lifecycle event types defined by the base DNSid specification:

- `ISSUANCE`
- `KEY_ROTATION`
- `REVOCATION`
- `RETIREMENT`
- `MIGRATION`

This method also supports the optional DNSid event type:

- `DELEGATION`

This method does not define additional C2SP-tlog-specific lifecycle event types.

Each event payload MUST contain an event type field whose value is one of the supported event types. Required fields, method-independent validation rules, and event semantics are inherited from the base DNSid specification. C2SP-tlog-specific validation is limited to the entry encoding, canonicalization, inclusion proof, checkpoint, witness, timestamp, and ordering rules in this document.

Verifiers MUST ignore unsupported event types unless a later revision or extension explicitly defines them.

## 7. Event Encoding

A DNSid C2SP tlog entry is the JSON Canonicalization Scheme (JCS) serialization of one complete DNSid lifecycle event object, including its top-level `sigs` member:

```text
JCS(event including sigs)
```

The entry bytes MUST be a UTF-8 encoded JSON object serialized with JCS. This method does not use an external byte prefix outside the JSON object. DNSid lifecycle entries are domain-separated from other log contents by the signed top-level `kind` field defined below and by the requirement that the complete log entry bytes be canonical JCS.

Verifiers MUST reject a DNSid lifecycle event entry whose log entry bytes are not exactly the JCS serialization of the parsed event object, including `sigs`. This includes rejecting otherwise valid JSON encodings that contain insignificant whitespace, non-canonical member ordering, non-canonical number or string encodings, or any other encoding that differs from JCS. Repeated JSON member names MUST cause the event to be rejected.

The JSON object MUST contain the fields required by the base DNSid event model for the event type. It MUST also contain:

- `v`: the integer `1`;
- `kind`: the string `dnsid.lifecycle`;
- `type`: the DNSid event type string;
- `fqdn`: the DNSid FQDN to which the event applies; and
- `ts`: the event's claimed timestamp as Unix epoch seconds.

In every scope, every event MUST also contain signed `method`, `log_origin`,
`stream_id`, and `lr` fields. Their values MUST be `c2sp-tlog`, the checkpoint
origin derived from `log-prefix`, the `stream-id` component, and the complete
`lr` value.

The `v` and `ts` fields are compact encodings of the event version and base DNSid timestamp fields for this method. The `ts` field and any `seq` field MUST be JSON integers in the range `0` through `9007199254740991` inclusive.

The independently verifiable log timestamp for this method is derived as specified in Section 10. The signed `ts` value MUST NOT be later than the checkpoint integration time accepted for the checkpoint under which the event is verified.

Field names are case-sensitive. Null values MUST NOT be used for required fields. Repeated JSON member names MUST cause the event to be rejected. Unknown signed fields are included in canonicalization but ignored for lifecycle semantics unless an extension defines them.

Version `1` events use the encoding and validation rules in this document. Verifiers MUST ignore events whose `v` value is absent or not `1`, or whose `kind` value is absent or not `dnsid.lifecycle`.

This version of the method does not define chunking across multiple log entries. A complete DNSid event payload MUST fit within a single C2SP tlog entry. For `c2sp-tlog` version 1, the complete canonical entry bytes MUST be at least 1 byte and no more than 65,535 bytes, because C2SP entry bundles encode entries as uint16 length-prefixed byte strings. A log operator MAY define a smaller maximum entry size; entries exceeding that size are rejected by that log and are not valid entries for that deployment.

## 8. Canonicalization and Signed Bytes

DNSid C2SP tlog lifecycle signatures are computed over the canonical JSON serialization of the event payload after removing the top-level `sigs` member:

```text
JCS(event without top-level sigs)
```

To reconstruct the signed bytes, a verifier MUST:

1. parse the event payload JSON object from the log entry bytes;
2. reject the event if it contains repeated member names;
3. confirm that the original log entry bytes are exactly `JCS(event including sigs)`;
4. remove the top-level `sigs` member;
5. serialize the remaining object using the JSON Canonicalization Scheme (JCS) defined by RFC 8785; and
6. use the resulting UTF-8 bytes as the signed bytes.

The signed bytes include the signed `kind` field. Because this method has no external entry prefix, there are no non-JSON prefix bytes to strip or exclude.

All DNSid event signatures in this method MUST cover the same canonical signed bytes for the event. For ISSUANCE events, both the accountable-entity signature and the initial DNSid operational-key countersignature MUST cover exactly this canonical byte sequence. For KEY_ROTATION events, both the previous operational-key authorization signature and the new operational-key proof-of-possession signature MUST cover exactly this canonical byte sequence.

Fields outside the signed payload are limited to the top-level `sigs` member. A verifier MUST NOT assign security semantics to any unsigned field other than treating it as a signature over the signed bytes. C2SP checkpoints, checkpoint signatures, witness cosignatures, proof metadata, entry indexes, and inclusion proofs are log evidence outside the DNSid event object and MUST NOT be encoded as DNSid event fields.

### 8.1. Logical Event Identity

Define:

```text
signedBytes = JCS(event without top-level sigs)
eventId = base64url-no-pad(SHA-256(ASCII("dnsid-c2sp-event-v1") || 0x00 || signedBytes))
```

The separator is one zero byte; there is no trailing newline. The ID is derived,
not a field in the signed envelope; top-level `event_id` is prohibited. All
logical event and chain hashes use canonical unpadded base64url of 32 bytes.
Signers still sign `signedBytes`, not `eventId`. Unknown signed fields remain
preserved and hashed.

Exact canonical signed-payload equality defines one logical event, regardless
of signature representation. Valid high-S/low-S ES256 pairs and independently
regenerated signatures do not create different events. Different signed
fields, including timestamps and extensions, do. Implementers MUST NOT
collapse events by type, requested effect, key thumbprint, or sequence alone.
Equal IDs associated with unequal canonical signed bytes MUST fail as an
integrity error.

C2SP leaf hashes continue to cover the original complete canonical entry bytes,
including signatures. Different copies may have different leaf hashes and
indexes but the same logical event ID. Never strip or normalize signatures
before verifying Merkle evidence. Final inclusion references and submission
receipts retain exact entry indexes and hashes; logical IDs do not replace them.

## 9. Signature and Key Material Placement

DNSid event signatures are stored in a top-level `sigs` JSON object. The `sigs` member MUST be present and MUST be a JSON object.

Lifecycle events except KEY_ROTATION MUST contain an accountable-entity signature in `sigs.ae`. ISSUANCE events MUST also contain the initial DNSid operational-key countersignature in `sigs.op`. KEY_ROTATION events MUST contain `sigs.prev_op` and `sigs.new_op`.

A completed entry's `sigs` object MUST contain exactly the required roles for
its event type. Every required signature MUST verify before a new payload is
considered authenticated. Partial signatures are preparation artifacts, not
newly applicable events; missing or invalid countersignatures cannot create
an authenticated contradiction. Both valid high-S and low-S ES256 signatures
are accepted; logical identity does not rely on signature canonicalization.

Each signature value MUST be a JSON object containing exactly:

- `kid`: key identifier; and
- `sig`: base64url-encoded signature value without padding.

The signature value is computed over the canonical signed bytes defined in Section 8. Verifiers select the key for each signature role from the event and the verified lifecycle state, as defined in Sections 13 through 15, and never from `kid`; the signature algorithm is that key's `alg` value. Each signature's `kid` MUST equal the `kid` of the key selected for its role. A `kid` is a label, not a key identity: lifecycle keys are identified by their RFC 7638 JWK Thumbprint, and different keys MAY carry the same `kid`. Public deployments SHOULD set `kid` to the RFC 7638 JWK Thumbprint of the key.

Public-key material or a durable public-key reference needed for historical verification MUST be included in the event fields required by the base DNSid specification. A durable public-key reference MUST be immutable or content-addressed, or the event, proof bundle, or stapled stream bundle MUST include enough historical key material to verify offline. A mutable JWKS URL alone is not durable historical evidence. Inline Ed25519 public keys are encoded as JOSE-compatible OKP JWK objects containing `kty`, `crv`, `kid`, `alg`, and base64url public key value `x`; for Ed25519, `kty` is `OKP`, `crv` is `Ed25519`, and `alg` is `EdDSA`. Key thumbprints are RFC 7638 JWK Thumbprints derived from the JWK, and therefore need not be stored beside each inline key. Key thumbprints and `kid` values bind signatures to those keys, but a thumbprint alone is not sufficient for historical verification.

C2SP log signatures, checkpoint signatures, and witness cosignatures are not encoded as DNSid event signatures and do not replace `sigs.ae`, `sigs.op`, `sigs.prev_op`, or `sigs.new_op`. The `sigs.ae`, `sigs.op`, `sigs.prev_op`, and `sigs.new_op` members are DNSid lifecycle signatures over the lifecycle signed bytes defined in Section 8; they are not C2SP cosignatures. C2SP signatures prove log inclusion, append-only consistency evidence, and checkpoint acceptance under policy; they do not prove DNSid lifecycle authority.

## 10. Inclusion, Witness, and Timestamp Proofs

An event is included in the log when its complete canonical entry bytes are included at a specific C2SP log index under a signed checkpoint accepted by verifier policy.

A verifier MUST confirm that:

- the entry bytes are exactly `JCS(event including sigs)`;
- the event object contains `kind` with value `dnsid.lifecycle`;
- the entry bytes contain the DNSid event payload under verification and no external DNSid prefix bytes;
- the entry index is the index claimed by the proof or retrieval source;
- the leaf hash is computed from the complete canonical entry bytes using the C2SP/RFC6962 Merkle leaf-hash procedure for the applicable log;
- the Merkle inclusion proof verifies the leaf hash at the claimed index against the checkpoint root hash;
- the checkpoint origin matches the log accepted for the `lr` value;
- the checkpoint signature verifies under an accepted log public key;
- any required checkpoint note signatures, including witness cosignatures, verify under accepted public keys; and
- the accepted signatures satisfy local C2SP tlog policy.

This method uses C2SP `tlog-proof@v1` as its portable proof format. A portable proof carries the log checkpoint, optional extra data, entry index, and Merkle inclusion proof. Witness cosignatures, when present, are note signature lines on the checkpoint included in the proof, not a separate proof section. The C2SP proof does not authenticate the optional `extra` line by itself; a DNSid verifier MUST NOT assign security semantics to `extra` data unless that data is independently authenticated by the DNSid event payload, the leaf bytes, or another policy-approved mechanism. Verifiers MUST reject a proof whose checkpoint origin, checkpoint signature, witness cosignatures, entry index, inclusion proof, or leaf hash does not match the policy and event under verification.

For `public` deployments, the verifier policy MUST require a witness quorum and the checkpoint MUST carry the C2SP-required Ed25519 log signature by the log. ML-DSA-44 or later C2SP-approved log signatures MAY be present in addition. For `testnet` and `private-*` deployments, a policy MAY accept an unwitnessed checkpoint or `quorum none`, but such acceptance MUST be treated as a local trust decision and MUST NOT be represented as public Internet-scale transparency assurance.

This method distinguishes three time values:

- `event_time` is the signed event `ts` value. Lifecycle snapshots and key-age
  calculations use this value.
- `included_by` is the minimum timestamp among the accepted quorum signatures
  on a checkpoint proving inclusion. It proves that the entry existed no later
  than that independently verified time; it does not replace `event_time`.
- `checkpoint_freshness_time` is the `included_by` value of the checkpoint used
  for fresh complete logged-state evidence.

Verifiers MUST reject accepted-quorum signature timestamps that are more than
the locally allowed clock skew in the future. They MUST reject an event when
`event_time` is later than `included_by` plus the locally allowed clock skew. If
no accepted `included_by` value can be established, timestamp-dependent checks,
including snapshots and key-age checks, MUST fail.

For fresh complete logged-state or non-revocation verification,
`checkpoint_freshness_time` MUST be within the verifier's configured freshness
window. A complete stream view through a stale checkpoint can support historical
evidence and key-continuity checks through that checkpoint, but it MUST NOT be
treated as proof of current protocol `ACTIVE` status, current non-revocation, or
current non-retirement. A fresh complete logged state also does not replace a
fresh response from the DNSid status service. The status service remains the
primary real-time current-state mechanism unless a separate deployment profile
defines and proves stronger status/log synchronization semantics.

## 11. Append-Only and Durability Properties

A C2SP tlog checkpoint commits to a Merkle tree of a specific size and root hash. A log operator that signs inconsistent checkpoints for the same origin violates the append-only property. Witness cosignatures provide additional protection against split-view attacks by recording that independent witnesses observed and accepted a checkpoint after consistency checks.

The authoritative historical artifacts for this method are:

- the complete DNSid C2SP tlog entry bytes;
- the entry index;
- the signed checkpoint;
- the Merkle inclusion proof;
- witness cosignatures required by policy; and
- any stream-completeness evidence used for lifecycle-state resolution.

Durability depends on continued availability of the relevant log entries, checkpoints, tiles, entry bundles, mirrors, archives, or portable proof bundles. Verifiers MUST be able to retrieve sufficient history for the DNSid FQDN being verified, either by reading the log, using a mirror, using an index with sufficient completeness guarantees, or using portable proof bundles.

Witnesses do not necessarily store log entries and are not required to preserve the full log. Witness cosignatures improve checkpoint consistency assurance but do not by themselves provide event durability.

If a data source omits older entries, omits relevant DNSid events, omits entry
indexes, omits checkpoint data, omits inclusion proofs, or omits ordering
information needed to reconstruct the event stream, that data source is not
sufficient for fresh complete logged-state verification.

Public DNSid C2SP logs MUST NOT prune lifecycle-relevant entries, tiles, or entry bundles unless a DNSid retention profile defines when those entries are no longer relevant. Without such a retention profile, public logs are expected to preserve all resources needed to verify DNSid lifecycle history.

For private, consortium, and local testnet deployments, the deployment operator is responsible for preserving enough log data, proof data, policy data, and trust-anchor history to allow verifiers in the declared verification scope to perform historical verification.

### 11.1. Chained Submission Safety

C2SP standardizes verification resources, not an event-submission protocol.
Nevertheless, a submission adapter for this method MUST preserve the safety of
the signed stream chain. Before preparing any event after stream genesis, the
writer MUST reserve or otherwise compare against the authoritative predecessor
state, including its logical event ID, sequence, and computed-state hash under
the authoritative stream revision. Before append, the adapter MUST reject the
entry if that predecessor is no longer authoritative. All write entry points
MUST validate complete role signatures, context, and lifecycle transitions;
admission MUST be independently authorized. Genesis uniqueness and predecessor
reservations MUST be concurrency-safe and scoped to the identity instance.

Once submission may have begun, the canonical entry bytes, signed timestamp,
chain fields, signatures, and idempotency key are immutable. An indeterminate
result MUST be retried with the same entry bytes and idempotency key. Reuse of an
idempotency key with different entry bytes MUST be rejected. Logical equality
does not permit replacing persisted bytes with a differently signed copy or
accepting that copy's receipt for the original submission.

An included, context-bound event with valid event authorization but invalid
stream-chain fields is a permanent authenticated contradiction. It MUST NOT be
repaired by resubmitting a newly timestamped or rechained version, or by
appending a corrective successor. Fresh complete logged-state,
non-revocation, and operational-continuity verification of that stream MUST
fail. Adapters SHOULD use concurrency-safe predecessor reservation to reject
such races before append.

## 12. Query Interface

To verify a DNSid identity, a verifier retrieves or receives enough data to
reconstruct the identity-instance stream selected by the complete `lr` and
confirmed by the signed event context and `fqdn` fields.

The underlying C2SP tiled-log read interface consists of HTTP resources for:

- the signed checkpoint;
- Merkle tree tiles;
- entry bundles; and
- related log data needed for inclusion verification.

This method does not require one specific DNSid indexing API. Retrieval MAY use:

- `scan`: direct scanning of all log entries through an accepted checkpoint;
- `untrusted-index`: an untrusted stream index combined with local verification of every returned entry and inclusion proof, suitable only for historical inclusion unless completeness is otherwise established;
- `trusted-index`: a stream index signed by a DNSid stream indexer accepted by local policy;
- `monitored-index`: a stream index whose output is monitored by independent auditors that scan the underlying C2SP log;
- `committed-index`: a verifiable secondary index or map whose root is committed to an independently witnessed structure;
- a mirror or archive;
- a portable proof or stapled stream bundle; or
- a method-specific API profile defined by a later specification.

The verifier MUST examine enough selected entries to reconstruct lifecycle
state for the DNSid FQDN being verified. This includes the first fully valid
occurrence of every logical event from genesis through the selected range and
every authenticated conflict under Section 13's authority rules, including
historical-predecessor forks and post-terminal candidates. Invalid chain fields
or transitions cannot justify omitting an authenticated conflict. Later copies
and unauthenticated noise MAY be omitted; the first fully valid occurrence
cannot be replaced with a later copy to change logical event order.

An entry is selected as a candidate DNSid event only if its entry bytes are canonical JCS for a JSON object whose signed `kind` field is `dnsid.lifecycle`. The verifier then parses and validates the event payload according to Sections 7, 8, and 9, and validates log inclusion according to Section 10.

If the verifier cannot retrieve sufficient stream history, verification of
fresh complete logged state MUST fail. The verifier MAY still report that a
particular event has a valid inclusion proof, but MUST NOT infer current
protocol `ACTIVE` status, absence of revocation, absence of retirement, or
operational-key continuity from an incomplete stream view.

A deployment MAY define a cacheable or stapled stream bundle for hot-path verification. Middleware MAY consume a fresh verified bundle without making log network calls on the request path. If bundle freshness or completeness fails, middleware MUST fail closed or fall back to a policy-approved refresh path.

### 12.1. Stapled Stream Bundle

The interoperable stapled bundle format is
`dnsid-c2sp-stream-bundle@v1`. It is a UTF-8 JSON object whose bytes MUST be the
JCS serialization of the complete object. Repeated members and non-canonical
encodings MUST be rejected.

The object has exactly these required members:

| Member | Encoding and meaning |
|---|---|
| `v` | JSON integer `1`. |
| `type` | JSON string `dnsid-c2sp-stream-bundle`. |
| `fqdn` | Normalized lowercase DNSid FQDN represented by this bundle. |
| `lr` | Canonical bound `c2sp-tlog` reference for `fqdn`. |
| `checkpoint` | Unpadded base64url encoding of the exact signed-note checkpoint bytes. |
| `policy_hash` | Unpadded base64url encoding of `SHA-256(policy_bytes)`, where `policy_bytes` is the exact C2SP `tlog-policy` document accepted by the producer. No newline or other textual normalization is performed before hashing. |
| `complete_through_size` | JSON integer equal to the decoded checkpoint tree size. |
| `completeness_mode` | JSON string `trusted-index`. Other values are not defined by version 1 and MUST be rejected unless a later specification defines their verification procedure. |
| `events` | Array of event evidence objects defined below, in strictly increasing log-index order. |
| `state` | Computed logged-lifecycle summary defined below. |
| `expires` | Non-negative Unix epoch seconds after which the bundle MUST NOT be accepted as fresh complete logged-state evidence. |
| `sig` | Bundle signature object defined below. |

Each `events` element has exactly these required members:

| Member | Encoding and meaning |
|---|---|
| `index` | Non-negative JSON integer less than `complete_through_size`. Indexes MUST be unique and strictly increasing. |
| `entry` | Unpadded base64url encoding of the exact canonical DNSid C2SP entry bytes. The decoded entry MUST be between 1 and 65,535 bytes inclusive. |
| `proof` | Unpadded base64url encoding of the concatenation of the RFC 6962 SHA-256 inclusion-proof nodes in bottom-up verification order. Each node is exactly 32 bytes, so the decoded value's length MUST be a multiple of 32 and MUST contain no more than 64 nodes. |

All JSON integers in a bundle MUST be in the range `0` through
`9007199254740991` inclusive. Decoded base64url values MUST use the unpadded,
URL-safe alphabet and MUST reject alternate padded or non-canonical encodings.
Implementations MUST impose a positive configured maximum on the complete bundle
response and on the number of events before allocating or decoding untrusted
input. This method does not set a smaller universal bundle limit because a valid
complete stream can grow over the lifetime of an identity.

The `sig` object has exactly these members:

```json
{"alg":"EdDSA","kid":"<signed-note key name>+<8-hex-key-hash>","value":"<base64url-signature>"}
```

`value` is the unpadded base64url encoding of the 64-byte Ed25519 signature over
the JCS serialization of the bundle object after removing the top-level `sig`
member. `kid` uses the signed-note verifier-key identifier consisting of the key
name, a literal `+`, and the lowercase eight-hex-digit key hash. Version 1
contains exactly one bundle signature. Bundle-verifier keys and their authority
to assert `trusted-index` completeness MUST be configured or distributed through
a channel accepted independently of the bundle and independently of the log
checkpoint policy, except when Section 4.1 explicitly accepts a separately
fetched trust profile containing both. A bundle signer is not thereby a C2SP
log signer or witness.

The verifier obtains the exact accepted `tlog-policy` document independently
or through the explicitly selected Section 4.1 profile,
computes `SHA-256` over those bytes, and compares it to `policy_hash` before
using the checkpoint. The decoded checkpoint MUST satisfy that policy, its
origin MUST match `lr`, and its tree size MUST equal `complete_through_size`.
Every supplied entry's canonical bytes, signed context, and inclusion proof
MUST verify normally. Apply Section 13 to lifecycle signatures, replay, and
chain fields. An invalid lifecycle-signature copy with a valid inclusion proof
is noise, not a bad Merkle proof; every supplied proof remains mandatory even
for ignored copies. The bundle signature replaces none of these checks.

For `trusted-index`, `events` MUST contain the first fully valid occurrence of
every selected logical event from genesis through `complete_through_size`,
plus every authenticated conflict under Section 13. Later copies and
unauthenticated noise MAY be omitted. Bundle and scanner selection MUST produce
the same logical history. Acceptance of the bundle signing key for this role is
the completeness assertion; individual inclusion proofs alone do not establish
absence of omitted events. Version 1 does not define `monitored-index` quorum
or multi-signature bundle semantics.

The verifier MUST recompute lifecycle state from the verified events in index
order, including applying each valid KEY_ROTATION to operational-key continuity.
It MUST compare the following exact `state` object with its recomputed summary:

```json
{"event_count":0,"last_event_type":"","logged_state":"UNKNOWN"}
```

`event_count` is the number of applied logical events, not entry copies. For a non-empty history,
`last_event_type` is the final applied event type and `logged_state` is
`REVOKED` after REVOCATION, `RETIRED` after RETIREMENT, and `ACTIVE` otherwise.
This value is the verified history state through the bundle checkpoint, not the
current protocol status returned by the status service. The empty values shown
above apply only to an empty history, which is not sufficient for identity
verification. The compact `state` object is not a substitute for
recomputing the active operational key through ISSUANCE and KEY_ROTATION events.

A verifier MUST reject the bundle as fresh complete logged-state evidence when
`expires` is not later than its current time, when the checkpoint freshness rule
in Section 10 fails, or when `expires` exceeds the checkpoint freshness time by
more than the verifier's locally configured maximum bundle lifetime. Expired
bundles MAY be retained as historical evidence after all underlying proofs are
verified, but MUST NOT prove current protocol `ACTIVE` status or current
non-revocation. HTTP
publishers SHOULD set cache expiration no later than `expires`.

## 13. Logged Lifecycle State Resolution

Apply events in increasing C2SP index order. The first fully verified, applied
occurrence determines each logical event's position; never reorder by `seq` or
`ts`. The first applied event MUST be ISSUANCE or a verified inbound MIGRATION.
If no valid genesis or required complete history can be established,
verification fails. An unauthenticated candidate cannot introduce authority.

### 13.1. Signed Predecessor Chain

These rules apply in every scope. `prev_index` and `prev_leaf_hash` are
prohibited in signed envelopes; exact entry indexes and leaf hashes remain
outside the payload as inclusion evidence.

| Event position | Required chain fields | Prohibited chain fields |
|---|---|---|
| ISSUANCE or verified inbound MIGRATION genesis | `seq:0` | `prev_event_id`, `prev_state_hash`, `prev_index`, `prev_leaf_hash` |
| Later event | `seq`, `prev_event_id`, `prev_state_hash` | `prev_index`, `prev_leaf_hash` |

A successor's `seq` is the last applied logical event's sequence plus one;
`prev_event_id` is that event's ID from Section 8.1; `prev_state_hash` is:

```text
base64url-no-pad(SHA-256(ASCII("dnsid-c2sp-state-v1") || JCS(previous computed state)))
```

This retains the existing state-hash definition, with no separator or trailing
newline. The event-ID hash in Section 8.1 separately includes a zero byte.
The state has exactly `fqdn`, `status`,
`entity_thumb`, and `operational_thumb`. ISSUANCE initializes ACTIVE and its
verified keys; inbound MIGRATION imports the verified ACTIVE state and keys.
KEY_ROTATION changes `operational_thumb`; REVOCATION/RETIREMENT change status
to REVOKED/RETIRED; DELEGATION does not change this object. Hash this exact
canonical shape, not a language-native state object.

Copies at different indexes do not advance sequence, alter state, or change
the logical predecessor. A successor cannot be applied before its predecessor.
Chain fields detect omitted/reordered middle events, not absence of later
ones; completeness and freshness are still required.

### 13.2. Authentication and Replay

For each included, canonical, context-bound candidate:

1. Reconstruct signed bytes and compute its logical ID locally. Malformed,
   unsupported, cross-context, or unbound candidates remain noise under
   Sections 5–10. Failure of accepted checkpoint, consistency, bundle inclusion,
   or completeness evidence remains fatal, not an ignorable candidate failure.
2. If its canonical signed bytes already identify an applied event, ignore
   its lifecycle effect before rechecking current-key or terminal authority.
   Do not change state, sequence, key binding time, or first-applied index.
   Even an invalid-signature copy cannot undo the original authorization;
   it is not being accepted as new signed evidence.
3. For a new payload, if `prev_event_id` names an applied event, resolve required
   signer authority from that event's verified post-state. This detects signed
   forks under a now-superseded operational key. For a missing/unknown
   predecessor, use current verified state only to recognize authenticated
   malformed-chain candidates; never invent authority from an unverified
   predecessor or `kid`. Initial ISSUANCE and inbound MIGRATION retain bilateral
   or imported-authority checks. A later ISSUANCE uses the established entity
   authority and cannot bootstrap a new entity key from its own payload.
4. Verify all required role signatures over the same signed bytes. Missing,
   invalid, mismatched, or unsupported signatures make a new payload
   unauthenticated noise. A stripped `sigs.op` or `sigs.new_op` cannot reserve
   an ID or create a contradiction before or after a fully signed copy.
5. A fully authenticated new payload MUST continue the exact current logical
   predecessor, sequence, and state hash and satisfy timestamps and lifecycle
   transitions. A signed stale predecessor, distinct second genesis, fork,
   or new post-terminal event is fatal for complete logged-state,
   non-revocation, and operational-continuity verification. Never omit that
   conflict to recover earlier ACTIVE state. Apply a valid event once and
   retain its ID, signed bytes, and post-state for replay and fork checks.

Structurally parseable signed chain errors, including prohibited chain fields,
MUST be evaluated after signature authentication rather than hidden as encoding
noise. An unknown/missing predecessor signed by current authorized roles is a
fatal chain contradiction, not a new history. Ignoring unauthenticated noise
never establishes completeness. All copies consume input/scan limits, even
when not counted as logical events; retained history MUST also be bounded.

A direct read or exported proof claiming a particular occurrence is a valid
signed event MUST verify all signatures of that occurrence under its historical
authority. Ignoring an invalid-signature copy during reduction does not make it
a valid standalone signed event or migration cutoff.

REVOCATION and RETIREMENT are terminal. Replaying an applied payload is harmless;
a different authenticated post-terminal payload is fatal. Replacement at the
same FQDN requires a fresh stream and ISSUANCE, with no imported continuity or
trust depth from the terminated instance. Historical inclusion and a valid
prefix MAY still be reported separately after a contradiction. Operators MUST
follow Section 11.1: corrected resubmissions cannot repair a poisoned stream.

## 14. Operational Key Continuity

Operational key continuity is established by the ISSUANCE event and subsequent KEY_ROTATION events.

The ISSUANCE event records the initial DNSid operational public key material or durable public-key reference and includes the `sigs.op` countersignature by that initial operational key.

A KEY_ROTATION event MUST identify the previous operational key by RFC 7638 JWK Thumbprint in `prev_thumb`, the new operational key by inline key material or durable public-key reference in `new_ku`, and the new operational key thumbprint in `new_thumb`. When `new_ku` contains inline JWK key material, `new_thumb` MUST equal the RFC 7638 JWK Thumbprint derived from `new_ku`. The event MUST contain `sigs.prev_op`, signed by the previous operational key, and `sigs.new_op`, signed by the new operational key, over the same canonical signed bytes defined in Section 8. The previous-key signature authorizes the rotation; the new-key signature proves possession of the private key corresponding to `new_ku`.

This method does not require the C2SP log signing key to be the DNSid operational key. The C2SP log key is a log-operator key, not the `ku` key. Therefore, checkpoint signing, witness cosigning, and log submission authorization are not used as DNSid operational key rotation evidence.

A verifier validates operational key continuity by applying valid KEY_ROTATION events in log order from the initial operational key recorded in ISSUANCE to the current operational key. Each KEY_ROTATION event MUST be signed by both the previous operational key and the new operational key. If the required chain cannot be built from a complete stream view, verification MUST fail.

Operational-key loss cannot produce a valid KEY_ROTATION. If no recovery profile is explicitly configured, the accountable entity MUST publish REVOCATION or RETIREMENT and issue a new DNSid identity. Any future KEY_RECOVERY profile MUST require accountable-entity authorization, pre-declared recovery keys, a logged delay window, and status-service confirmation after the delay; silent accountable-entity override of the operational key is not valid in this method.

## 15. Migration

This method records only migration into a C2SP tlog identity-instance stream.
Migration out of this method is represented by the inbound MIGRATION event in
the destination log method. An outbound MIGRATION event appended later to the
old C2SP stream is not valid under this method.

An inbound MIGRATION event recorded in a C2SP tlog MUST be the first valid event
in a fresh identity-instance stream. It MUST include:

- `prev_lr`: the previous log reference;
- `new_lr`: the C2SP tlog `lr` value for this event stream;
- `prev_ref`: a method-specific reference to the final authoritative event on the previous log;
- `ts`: the migration timestamp as Unix epoch seconds; and
- `sigs.ae`: the accountable-entity signature.

The inbound event is signed by the accountable-entity key established by the
verified previous history. The previous log operator does not authorize the
identity's move and no old-log consent event is required. `prev_ref` is the
accountable entity's signed cutoff declaration: the imported history ends at
that event, and entries appended later to the old stream are not part of the
migrated history.

Before applying the inbound MIGRATION, a verifier MUST:

1. confirm that it is genesis in the fresh destination stream, with `seq` equal
   to `0` and no previous-chain fields;
2. confirm that `new_lr` exactly equals the selected destination `lr`, that
   `prev_lr` differs from `new_lr`, and that `prev_ref` belongs to `prev_lr`;
3. recursively verify and reconstruct the previous history through `prev_ref`,
   including its log-method proofs, event authorizations, ordering, and key
   continuity;
4. require that previous history to end in logged state `ACTIVE`;
5. verify `sigs.ae` using the accountable-entity key established by that
   previous history;
6. import the previous FQDN, governance identity, accountable-entity public key,
   active operational public key, and their thumbprints into the destination
   stream state; and
7. apply the MIGRATION exactly once between the imported history and later
   destination events.

The imported FQDN MUST match the inbound event. Migration preserves the
identity's logged `ACTIVE` state; it does not replace the identity, rotate a key,
retire it, or revoke it. Migration from `REVOKED` or `RETIRED` history is
invalid. Verifiers MUST detect migration cycles and enforce positive configured
limits on recursion depth, history size, and total response bytes.

For this method, a C2SP tlog final event reference has the following form:

```text
c2sp-tlog:[scope]:[log-prefix]#[stream-id]@[index]
```

The `scope`, `log-prefix`, and `stream-id` components have the same meaning as in Section 3. The `index` component is the decimal C2SP log index of the final event entry. A verifier MUST confirm that the referenced entry is included at the identified index in the identified log, that its inclusion proof verifies under an accepted checkpoint and policy, and that the entry contains the expected DNSid event payload for the DNSid FQDN under verification.

For a C2SP source, the cutoff MUST identify a fully signature-valid occurrence
of the final applied logical event through that exact index. It need not be the
first copy, but no different logical event or authenticated conflict at or
before the cutoff may be omitted. Verify every source proof against its exact
bytes and index. The first destination successor chains to the inbound
MIGRATION's logical ID, not a source leaf or index. Migration does not authorize
reinterpretation of pre-correction development histories as conforming streams.

A verifier MUST reject migration if it cannot verify the previous log history
through the declared cutoff, the final previous-log event reference, applicable
proofs and acceptance policy, the imported active state and keys, or the
accountable-entity signature on the MIGRATION event.

## 16. Privacy Considerations

Events recorded in a public C2SP tlog are public to anyone who can read the log or an associated mirror. The DNSid FQDN, accountable-entity identifiers, key references, timestamps, lifecycle status, DELEGATION metadata, and timing patterns can be visible.

Using the same public log for multiple DNSid FQDNs does not by itself prove common ownership, but lifecycle event contents, submission timing, `gi` values, key references, and adjacent infrastructure can make identities linkable.

This version stores event payloads directly in log entries and does not define encrypted events or digest-only commitments. Operators MUST NOT place confidential information in DNSid C2SP tlog event payloads.

Private or access-controlled C2SP tlog deployments can reduce public exposure but also reduce interoperability. Verifiers within the declared verification scope still need enough information to verify inclusion, timestamps, and lifecycle state.

## 17. Security Considerations

A C2SP inclusion proof proves that a given entry is included in a specific
Merkle tree checkpoint. It does not by itself prove that the verifier has
obtained all entries for a DNSid identity instance. A malicious or faulty stream
index can omit events, hide revocations, hide retirements, or return incomplete
history. Verifiers MUST fail fresh complete logged-state verification when they
cannot obtain enough history to reconstruct the selected stream.

Witness cosignatures improve protection against split-view attacks by requiring independent parties to cosign checkpoints after consistency checks. Witnesses do not validate DNSid event semantics, do not replace DNSid event signatures, and do not necessarily store log entries. A witnessed checkpoint can prove that a log state was observed by accepted witnesses, but it does not prove that any given DNSid event is semantically valid.

An unwitnessed self-operated log provides limited assurance. It can prove inclusion relative to a log operator's own signed checkpoint, but the same operator can present split views, selectively withhold entries, reset local state, or lose durability. Public deployments MUST require independent witness cosignatures; high-assurance non-public deployments SHOULD require them. Section 4.1 verifiers still require the public witness quorum but accept endpoint-selected keys without establishing operator independence; they MUST NOT claim independently anchored public transparency. Public and high-assurance deployments SHOULD use mirrors or archives for durability.

Verifiers that rely on an indexer, API service, mirror, archive, or portable proof bundle trust that service for completeness unless they independently verify completeness through scanning, monitoring, cross-checking checkpoints, or another policy-approved mechanism. A verifier MUST NOT treat absence of a REVOCATION or RETIREMENT event as meaningful unless the queried stream history is complete for the required range.

The C2SP log signing key and witness keys are log-infrastructure keys. Compromise of the log key can allow unauthorized checkpoint signing. Compromise of witness keys can weaken split-view resistance. Verifier policies SHOULD support log and witness key rotation and SHOULD reject checkpoints or proofs that do not satisfy current accepted policy.

Compromise of the accountable-entity signing key is critical: an attacker with that key can authorize lifecycle events. Compromise of an operational key affects signatures made by that key and key-rotation continuity. Verifiers MUST apply the base DNSid revocation and key-rotation rules when evaluating such events.

An observer or log operator can transform an ES256 signature without a
lifecycle private key. Signature-independent identity and predecessor chaining
prevent such a copy from becoming a new action or breaking a successor's
chain. Low-S signing alone is not this protection. Exact-byte inclusion and
submission checks remain mandatory.

This does not prevent log censorship, resource exhaustion, or genuinely signed
forks. A formerly authorized operational key can sign a fork referencing its
historical predecessor; that fails closed rather than changing the active key.
Protect superseded private keys and apply the ordinary compromise/reissuance
policy. Admission authorization and finite verification limits remain necessary.

This method does not provide confidentiality. Public event payload contents are public.

## 18. IANA Considerations

Request registration in the DNSid Log Method Registry:

| Field | Value |
|---|---|
| Method Name | `c2sp-tlog` |
| Reference Syntax | `c2sp-tlog:<scope>:<log-prefix>#<stream-id>` |
| Entry Format | JCS serialization of the DNSid event object including top-level `sigs`; the event includes signed `kind:"dnsid.lifecycle"` |
| Proof Format | C2SP `tlog-proof@v1`, including signed checkpoint, entry index, Merkle inclusion proof, and checkpoint note signatures satisfying the witness policy |
| Verification Procedure | Sections 4 through 14 |
| C2SP Version Pins | The exact version URLs and source revisions in Section 1.1 |
| Security Considerations | Section 17 |
| Reference | This document |
| Change Controller | IETF |

## 19. Examples

Example DNSid TXT record:

```text
_dnsid.agent.example. 300 IN TXT "v=DNSid1; gi=example.com; ek=https://example.com/.well-known/dnsid/ek.jwks; ku=https://agent.example/.well-known/dnsid/ku.jwks; lr=c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw; su=https://example.com/.well-known/dnsid/status; sg=..."
```

Section 20 gives exact signed payload and complete entry bytes for this
reference, including the mandatory context and logical predecessor chain.

A verifier parses the canonical JSON payload, confirms that the entry bytes equal `JCS(event including sigs)`, removes the top-level `sigs` member before lifecycle-signature canonicalization, verifies `sigs.ae` and `sigs.op`, computes the C2SP/RFC6962 leaf hash over the complete canonical entry bytes, verifies the C2SP inclusion proof, verifies the signed checkpoint, and verifies witness cosignatures according to local policy.

Example local testnet C2SP policy:

```text
log testnet.dnsid.example/log+63868553+Ae1JKMYo0cLG6ukDOJBZlWEpWSc6XGP5NjbBRhSshzfR
witness witness1.testnet.dnsid.example witness1.testnet.dnsid.example+2c00c50d+BG56HN0psLeP0Tr0xVmP7/TvKpcWbjym8uT7/M2AUFvx
witness witness2.testnet.dnsid.example witness2.testnet.dnsid.example+9b878529+BIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X
group local-witnesses 2 witness1.testnet.dnsid.example witness2.testnet.dnsid.example
quorum local-witnesses
```

## 20. Test Vectors

### Event Payload Vectors

These vectors cover event canonicalization and DNSid signatures. They are not live public-log vectors.

Test-only Ed25519 keys:

| Key | 32-byte seed, base64url | Public key `x`, base64url |
|---|---|---|
| Accountable entity | `AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE` | `iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w` |
| Operational key 1 | `AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI` | `gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q` |
| Operational key 2 | `BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ` | `ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw` |

For these vectors, thumbprints are base64url-encoded RFC 7638 JWK Thumbprints. The key thumbprints are:

| Key | RFC 7638 JWK Thumbprint |
|---|---|
| Accountable entity | `UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4` |
| Operational key 1 | `aVBtapLd11SUVKIMGJfPzOEDuN0sXcmzJQNVT-_sKEU` |
| Operational key 2 | `d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY` |

Example `lr`:

```text
lr=c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw
```

#### ISSUANCE Payload Vector

The JCS canonical signed bytes are the UTF-8 encoding of:

```json
{"ek":{"alg":"EdDSA","crv":"Ed25519","kid":"ae-test-1","kty":"OKP","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"},"fqdn":"agent.example","gi":"example.com","kind":"dnsid.lifecycle","ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-test-1","kty":"OKP","x":"gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q"},"log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","seq":0,"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782172800,"type":"ISSUANCE","v":1}
```

The complete C2SP tlog entry bytes, shown as UTF-8 text, are:

```text
{"ek":{"alg":"EdDSA","crv":"Ed25519","kid":"ae-test-1","kty":"OKP","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"},"fqdn":"agent.example","gi":"example.com","kind":"dnsid.lifecycle","ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-test-1","kty":"OKP","x":"gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q"},"log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","seq":0,"sigs":{"ae":{"kid":"ae-test-1","sig":"4hShQ9kR1AnGUlPjN5A8YmA0Ha9m9u_cQOyC_clx1TgFhzhZg77OWTCuSOpL9LCCxHNaKDIKKjkcoSL7gJbFDw"},"op":{"kid":"op-test-1","sig":"QinVWyGvlnO0z3qdnEQZ-08fVCaL7eclRqpvw-1lM_gGuRmPgUz8-n0ISvbWfUJq8iuSkNh6ZeT_FqWuoUvXCg"}},"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782172800,"type":"ISSUANCE","v":1}
```

The entry length is 780 bytes. Its logical event ID is
`BcEvdCSvAUW3r4YER1-rXMGWMACv6--RGhn-CzPAnjE`.

The C2SP/RFC6962 leaf hash over the complete canonical entry bytes, in the
standard padded base64 used for C2SP proof nodes, is:

```text
44nWgAZmoR3kxk46ElYWRyf/iGdmnv0Sm25ZpeAdoY8=
```

#### KEY_ROTATION Payload Vector

The JCS canonical signed bytes are the UTF-8 encoding of:

```json
{"fqdn":"agent.example","kind":"dnsid.lifecycle","log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","new_ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-test-2","kty":"OKP","x":"ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw"},"new_thumb":"d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY","prev_event_id":"BcEvdCSvAUW3r4YER1-rXMGWMACv6--RGhn-CzPAnjE","prev_state_hash":"YRFvPab3vZRuRdzCYwliPbQ4HmcnXMf9yqSnTUXGM9Q","prev_thumb":"aVBtapLd11SUVKIMGJfPzOEDuN0sXcmzJQNVT-_sKEU","seq":1,"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782259200,"type":"KEY_ROTATION","v":1}
```

The complete C2SP tlog entry bytes, shown as UTF-8 text, are:

```text
{"fqdn":"agent.example","kind":"dnsid.lifecycle","log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","new_ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-test-2","kty":"OKP","x":"ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw"},"new_thumb":"d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY","prev_event_id":"BcEvdCSvAUW3r4YER1-rXMGWMACv6--RGhn-CzPAnjE","prev_state_hash":"YRFvPab3vZRuRdzCYwliPbQ4HmcnXMf9yqSnTUXGM9Q","prev_thumb":"aVBtapLd11SUVKIMGJfPzOEDuN0sXcmzJQNVT-_sKEU","seq":1,"sigs":{"new_op":{"kid":"op-test-2","sig":"hVzw7v7XpXbamQXFlzUQLvdUKISF-VanLoG7BJtw5BwPKMkezJ5UCiCh7lZHDFcLxzhdS_i6JXANobygihsTBg"},"prev_op":{"kid":"op-test-1","sig":"uGD9nJDBclDHeVYWuXl7BMQNbwYXYxFJQzOLwh6tziQ-2_7rJKRNiF4gh1ORG_TDdFOT_UvtacXU5M86XGq8Dw"}},"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782259200,"type":"KEY_ROTATION","v":1}
```

The entry length is 904 bytes. Its logical event ID is
`JHvi5BXFBjjXS1PPQ0SBDT8areqAGJ9i_zAXUIxGgyE`.

The C2SP/RFC6962 leaf hash over the complete canonical entry bytes is:

```text
ftMaHoJ7yPVM4+wWfXksNKvDyGl3zhp9yIVWKBZlRCs=
```

#### REVOCATION Payload Vector

The JCS canonical signed bytes are the UTF-8 encoding of:

```json
{"fqdn":"agent.example","kind":"dnsid.lifecycle","log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","prev_event_id":"JHvi5BXFBjjXS1PPQ0SBDT8areqAGJ9i_zAXUIxGgyE","prev_state_hash":"ookppISqCyyMne2rBNZ5doa2ULLu1zBG74iGCx7UAC8","reason":"keyCompromise","seq":2,"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782345600,"type":"REVOCATION","v":1}
```

The complete C2SP tlog entry bytes, shown as UTF-8 text, are:

```text
{"fqdn":"agent.example","kind":"dnsid.lifecycle","log_origin":"testnet.dnsid.example/log","lr":"c2sp-tlog:testnet:https://testnet.dnsid.example/log#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","prev_event_id":"JHvi5BXFBjjXS1PPQ0SBDT8areqAGJ9i_zAXUIxGgyE","prev_state_hash":"ookppISqCyyMne2rBNZ5doa2ULLu1zBG74iGCx7UAC8","reason":"keyCompromise","seq":2,"sigs":{"ae":{"kid":"ae-test-1","sig":"dTXONn0vV8ltDILkJmWYQSHMTgYijSci88I9vM-529yVzoGCA2TBVO7IKuvu92UbmpwxbJAlE9QLRyMvl4kvBw"}},"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1782345600,"type":"REVOCATION","v":1}
```

The entry length is 560 bytes. Its logical event ID is
`J-odfRVwktq5YRgXEesz663r5AYJbYgT6qhwmfnyjxQ`.

The C2SP/RFC6962 leaf hash over the complete canonical entry bytes is:

```text
CVZJ44s3lA28zwnAnRmgfL8eB9BZVo+W0qxQ733aOKY=
```

### C2SP Inclusion Proof Vector

This vector uses the exact three entries above at indexes 0, 1, and 2. The
Merkle root is:

```text
H3aq5vryyX/jMIrSuLhjl/64vwD/yvpOfXUxGjzC5Ns=
```

The inclusion proof for ISSUANCE at index `0` consists of the KEY_ROTATION
leaf followed by the REVOCATION leaf:

```text
ftMaHoJ7yPVM4+wWfXksNKvDyGl3zhp9yIVWKBZlRCs=
CVZJ44s3lA28zwnAnRmgfL8eB9BZVo+W0qxQ733aOKY=
```

A test checkpoint body is:

```text
testnet.dnsid.example/log
3
H3aq5vryyX/jMIrSuLhjl/64vwD/yvpOfXUxGjzC5Ns=
```

A portable `tlog-proof@v1` skeleton for ISSUANCE is:

```text
c2sp.org/tlog-proof@v1
index 0
ftMaHoJ7yPVM4+wWfXksNKvDyGl3zhp9yIVWKBZlRCs=
CVZJ44s3lA28zwnAnRmgfL8eB9BZVo+W0qxQ733aOKY=

testnet.dnsid.example/log
3
H3aq5vryyX/jMIrSuLhjl/64vwD/yvpOfXUxGjzC5Ns=

— testnet.dnsid.example/log <base64-note-signature>
— witness1.testnet.dnsid.example <base64-note-cosignature>
— witness2.testnet.dnsid.example <base64-note-cosignature>
```

The note signatures above are placeholders, not valid checkpoint evidence.
A complete proof requires actual log/witness signatures and timestamp checks
under independently accepted policy.

A complete test-vector set SHOULD also include:

- negative cases for malformed JSON, repeated JSON member names, non-canonical entry encodings, missing signatures, invalid signatures, wrong FQDN, unsupported `v` values, wrong checkpoint origin, invalid log signature, invalid witness cosignature, insufficient witness quorum, wrong event index, wrong inclusion proof, and incomplete stream history;
- a case where a valid single-event inclusion proof is accepted for historical
  evidence but fresh complete logged-state verification fails because stream
  completeness is not established;
- a case where a valid REVOCATION event appears after ISSUANCE and prevents a
  logged `ACTIVE` result;
- same-FQDN replacement with a fresh identity-instance `stream-id`, plus
  rejection of replacement ISSUANCE in the terminated stream;
- logical duplicate suppression despite signature changes and rejection of
  different authenticated signed payloads that request a duplicate effect; and
- fatal authenticated invalid-chain and post-terminal candidates.

### Logical Identity and Stream-Chain Vectors

The test-vector set MUST include ISSUANCE and inbound MIGRATION genesis with
`seq:0` and no predecessor fields, and KEY_ROTATION with `seq`, `prev_event_id`,
and `prev_state_hash` derived from genesis. Apply context and chain checks in
all scopes. Negative vectors MUST cover genesis with predecessor fields or
nonzero sequence, every missing/mismatched successor chain field, and prohibited
`prev_index`/`prev_leaf_hash` fields on a fully signed candidate.

Tests MUST also cover real ES256 `(r,s)`/`(r,n-s)` variants for all required
roles before and after originals, independently re-signed identical payloads,
invalid/missing signatures before genesis and after termination, and successors
signed before an earlier copy is inserted. Verify equal logical IDs but different
exact-byte leaf hashes, no key-age/sequence reset, signed extension/timestamp
differences, historical-key forks, and genuine post-terminal contradictions.

Migration vectors MUST verify exact cutoffs (including a fully valid later
copy of the final logical event), recursive/cyclic or unavailable source
history, terminal/contradictory source rejection, and destination successors
bound to the MIGRATION ID. Submission tests MUST retain exact-byte idempotency
even for logically equal copies.

### Stream Bundle Vectors

The test-vector set MUST include one canonical
`dnsid-c2sp-stream-bundle@v1` containing ISSUANCE followed by KEY_ROTATION. It
MUST publish the exact policy bytes and bundle-verifier public key needed to
verify `policy_hash` and `sig`, and the expected active operational-key
thumbprint obtained by replay even though that thumbprint is not carried in the
compact `state` object. The vector MUST give both the complete canonical bundle
bytes and the canonical unsigned bytes obtained by removing `sig`.

Negative bundle vectors MUST cover padded or malformed base64url, a policy-byte
change, an untrusted bundle key, a non-canonical bundle encoding, a duplicate or
out-of-order event index, a proof whose decoded length is not a multiple of 32,
an entry or proof mismatch, a checkpoint-size mismatch, omitted lifecycle
history, a wrong recomputed `state`, an expired bundle, and an unsupported
`completeness_mode`. These vectors MUST demonstrate that a valid bundle
signature does not make an invalid C2SP proof, lifecycle signature, chain, or
completeness claim acceptable. Invalid lifecycle-signature noise with a valid
inclusion proof is ignored under Section 13, not treated as an authenticated
conflict. Scanner/bundle agreement tests MUST cover first-valid-occurrence
completeness, logical event counts, optional omission of later copies/noise,
and fatal supplied-proof failures even on a duplicate.

The positive bundle's summary MUST use `state.logged_state`; a bundle using the
obsolete `state.status` member MUST be rejected as an unsupported shape.

## Payload Size Notes

C2SP tlog entries do not impose the Algorand transaction note limit. Standard C2SP entry bundles limit complete canonical entry bytes to 65,535 bytes. Log operators MAY impose smaller deployment-specific maximum entry sizes.

Payload size depends primarily on FQDN length, key encoding, signature algorithm, key identifier length, and optional event fields. With compact canonical JSON and Ed25519 OKP JWKs, the test vectors above have the following complete entry sizes:

| Event Type | Entry Size |
|---|---:|
| ISSUANCE | 780 bytes |
| KEY_ROTATION | 904 bytes |
| REVOCATION | 560 bytes |

Operators SHOULD use compact encodings and avoid nonessential signed fields. Operators that need to record large provenance metadata SHOULD record content hashes or durable references rather than embedding large artifacts in lifecycle events.

## References

This method relies on the following external specifications and conventions:

- C2SP tlog-checkpoint (`https://c2sp.org/tlog-checkpoint@v1.0.0`)
- C2SP tlog-tiles (`https://c2sp.org/tlog-tiles@v0.1.0`)
- C2SP tlog-proof (`https://github.com/C2SP/C2SP/blob/ab17a74116563005f908b9167e6421cc929a5c2b/tlog-proof.md`)
- C2SP tlog-policy (`https://github.com/C2SP/C2SP/blob/1896a5aea5559b3203d275d0206d872f59348cf5/tlog-policy.md`)
- C2SP tlog-witness (`https://c2sp.org/tlog-witness@v1.0.0`)
- C2SP tlog-cosignature (`https://c2sp.org/tlog-cosignature@v1.0.1`)
- C2SP tlog-mirror (`https://github.com/C2SP/C2SP/blob/d0fe789122c75b903bfc1680b0b8b8dc570f0db3/tlog-mirror.md`)
- C2SP signed-note (`https://c2sp.org/signed-note@v1.0.0`)
- RFC 3986
- RFC 4648
- RFC 6962 Merkle tree hashing convention
- RFC 7638
- RFC 8785
- RFC 8037
- Base DNSid specification
