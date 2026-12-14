# SDK Conformance Vectors

These language-neutral fixtures test behavior defined by the SDK design docs.
Every SDK may adapt the JSON into its native test harness, but it must preserve
the case inputs and expected results.

The compliance harness also consumes the auto-discovered YAML suites under
`fixtures/`. In addition to the core data-model vectors, those suites verify
release conformance metadata, deterministic TXT-record generation and entity-key
signing, and the separate six-state protocol status document.

## HTTP Message Signatures

[`http-message-signatures.json`](http-message-signatures.json) exercises the
constrained RFC 9421 component model and exact signature-base construction from
one parsed `Signature-Input` member. The expected base is authoritative UTF-8
text. Rejection text is not normative; `expectedError` documents the expected
failure reason but the initial adapters compare only success versus rejection.

These vectors intentionally stop before cryptographic signing. A correct
signature over an incorrect base is still non-interoperable, so all SDKs must
first produce the same base or fail closed on the same unsupported component
semantics.

### Negotiated response authentication

The [negotiated response profile](../02-rfc9421-http-message-signatures.md#dnsid-negotiated-response-profile)
requires SDK-native tests for the following behaviors. This checklist is
normative test scope, not an implementation coverage claim.
[`negotiated-response-signatures.json`](negotiated-response-signatures.json)
adds shared executable vectors for the interoperability-sensitive subset:
client `Accept-Signature` serialization, server negotiation acceptance and
rejection, no-content digests, the fixed response lifetime, and exact response
signature bases with request-bound `;req;key` components. The harness checks
SDK-signed responses with an independent signature-base builder and the fixture
Ed25519 key. Prepared nonces are random, so `prepareCases` compare the header
with its nonce replaced by `<nonce>` and check the nonce shape separately.
SDKs without the negotiated response APIs report `CapabilityMissing`.

Use real profile entrypoints and cryptographically valid signed responses for
verification-boundary cases. Inject DNSid resolver, clock, transport, and key
provider behavior where needed; a scenario flag must not supply the verdict.

| Scenario | Required result |
|---|---|
| Response option absent | Existing request-only behavior; no added negotiation or response verification. |
| Response option enabled | One RFC 8941 `Accept-Signature` member with the ordered required components, including `"signature-input";req;key="<L>"` and `"signature";req;key="<L>"` for request label `<L>`, and any selected additions, bare time flags, and a fresh base64url challenge; outgoing request signature covers `accept-signature`. |
| Invalid expected domain, non-HTTPS target, or preexisting negotiation header | `ArgumentError` before network work; no replacement of caller policy. |
| Key provider fails after negotiation was validated | Error; the caller's request is unchanged and can be prepared again. |
| Repeated sends or explicit retry of the same logical operation | New challenge and request signature per attempt. |
| Caller mutates options or request objects after the signed client prepares a send | In-flight expected domain, challenge, and request context remain unchanged; standalone helpers document the caller's snapshot responsibility. |
| Server helper sees no negotiation | Response unchanged; no key-provider call, including with a verification-only profile. |
| Valid negotiation with a non-default label, reordered components, additional supported fields, or equivalent true flags | Sign under that label and with the complete requested component list/order; flags become integer timestamps and nonce is copied exactly. |
| Additional metadata coverage such as `content-type` | Missing requested fields cause signing failure; changed or omitted coverage causes client rejection. Uncovered metadata is never described as authenticated. |
| Malformed fields, duplicate labels/parameters/components, wrong types, noncanonical or short nonce, unsupported components/constraints, or multiple members | Reject the complete negotiation; no partial signature or unsigned-success fallback. |
| Ordinary content, supplied empty content, HEAD, 204, 205, and 304 responses | Correct SHA-256 digest over actual content or the semantically empty sequence, plus covered `no-store`; preserve bytes and cleanup. A signer ignores content supplied with a no-content response object; a verifier rejects content bytes delivered with one. |
| Signer and verifier configured with different `maxAge` values | Interoperate: the response lifetime is always 60 seconds. A received lifetime above 60 seconds or not above 0 rejects. |
| Intermediary adds its own request signature under another label before the server signs | Client verifies; the response covers only the client's `key`-selected members. |
| Unrelated response signature member without timestamps or with an unsupported algorithm | Does not affect selection or verification of the requested label. |
| Final response carries an `Upgrade` advertisement field | Not treated as a protocol upgrade. |
| Unavailable ordinary response content or incompatible content-decoding transport | Reject rather than substitute empty or decoded bytes. |
| Requested label collides with an existing signature member | Reject without replacing it; unrelated signature labels remain preserved. |
| Signing key changes, provider fails, or body exceeds bounds | Error before committing response changes; no unsigned-success fallback. |
| Valid request-bound response from the expected domain | Standalone verifier returns verified identity; enabled client returns the intact response only after verification. |
| Unsigned response, wrong/missing requested label, missing coverage, reordered coverage, or wrong nonce | Reject even if an unrelated or otherwise cryptographically valid signature exists. |
| Modified response status/content/cache field, or originating request method/authority/target/negotiation/signature-input/signature | Reject; request-derived components use the retained originating request, not response-supplied metadata. |
| Gateway copies the original method, URL, and negotiation into a differently signed request with changed content or caller identity, then relays the expected service's valid signed response | Client rejects against its retained original request signature fields, even though the response domain and challenge match. |
| Missing/invalid timestamps or algorithm, expired/future signature, mismatched key metadata, or non-current operational key | Reject under configured freshness and key policy. |
| Valid signature from another DNSid domain | Reject before DNSid lookup of that untrusted domain; an accepted entity alone cannot replace the expected agent. |
| DNSid status/lifecycle/acceptance failure, including cache-hit denial | Reject with existing classification; no TLS-only or unrestricted fallback. |
| `fl=mtls` with missing, wrong, or previous-connection peer evidence | Reject; the actual current server peer is required, including cache hits. |
| Signed HTTP error or redirect | Verify before returning; never follow a redirect automatically or hide an unsigned error behind status handling. |
| Underlying transport attempts an automatic redirect, authentication resend, or new send after a response | Enabled client prevents it; explicit caller attempts require fresh preparation. Pooled connections, HTTP/2, and resends of the identical prepared request before any response remain permitted. |
| Caller-supplied transport decodes content, serves a cached response, or rewrites covered fields | Verification fails; never a success. |
| Response with non-identity `Content-Encoding` that is not covered | SDK client does not decode it: it returns verified bytes undecoded or rejects. It advertises only identity coding unless `content-encoding` coverage was requested. |
| Server middleware (writer-based server models) | Requests without negotiation pass through unbuffered; negotiated responses are buffered, signed before headers are sent, and replaced by a 500 without application content or headers on failure. |
| Informational response, protocol upgrade, or tunnel establishment | Do not report successful negotiated response authentication. |
| Oversized negotiation/signature/content, exhausted deadline, or cancellation | Fail within finite bounds; close owned resources and expose no authenticated content. |
| Response cache reuse or omitted signed `no-store` | Never reuse a prior response for a new challenge; reject missing required cache policy. |

## Web Bot Auth

[`web-bot-auth.json`](web-bot-auth.json) targets the DNSid WBA profile in
[10](../10-web-bot-auth.md), targeting published
`draft-ietf-webbotauth-httpsig-protocol-01`, including its directory requirements.
It contains fixed Ed25519 test keys, exact request/directory bytes, signature bases,
signatures, and SHA-256 content digests. All private material is disposable test
data; the private-directory-key case intentionally tests prohibited disclosure.

The corpus separates three kinds of expectation:

- Exact RFC 9421 request-base construction, without WBA acceptance policy.
- Request signing and directory serving: coverage, thumbprint IDs, algorithm,
  tags, nonce encoding, TTL limits, body bytes/digests, discovery, and preservation
  of existing Basic or Bearer credentials.
- Request/directory verification: positive paths, non-default labels, incomplete
  or ambiguous signatures, missing coverage/timestamps, wrong tags/keys/algorithms,
  modified content, expired/future evidence, DNSid failure without fallback,
  cache-hit acceptance/key/freshness checks, SSRF/Web PKI, current-peer evidence,
  and nonce replay/store failure. Additional cases cover parameterized digest
  coverage without supplied content, configuration mutation, fresh non-cacheable
  directories, zero-TTL acquisition, valid-plus-invalid candidate ambiguity,
  distinct-key directory candidates, exact recipient coverage policy, directory
  JWK metadata, coded responses, response `@status`, HTTP 503, and timeouts.
  Regressions include query form encoding (`~`, `*`, spaces, and empty values),
  network `Age`/`Date` staleness even without local caching, and local `ku`
  empty-path aliases.
  WG revision `01` cases require a covered parameterless `Signature-Agent`
  even with trusted caller discovery, fetch direct directory URLs, reject legacy
  typed members before discovery, reject same-host public redirects, and reject future
  directory `created` values even within configured request clock skew. A
  relabeled signature retains its original covered discovery member.

Message bodies are standard-base64 strings so empty supplied content remains
distinct from absent content. `signatureBase` is authoritative UTF-8 text;
`signatureValid` and `digestValid` describe cryptographic fixture integrity,
not DNSid acceptance. Authority-only signatures remain valid after changing an
uncovered operation; optional method/target-URI coverage protects the query.
These vectors do not strengthen the required WBA coverage policy.

Verification cases reference named signed messages and a fixed clock. Their
`verification` values describe injected resolver, discovery, cache, current-peer,
and replay-store behavior; they are not authenticated DNSid evidence or a
production trust catalog. Native test adapters must implement those dependencies
and run the real profile verifier. Scenario flags must drive injected dependencies
or real operation sequences, not directly supply expected verdicts. Transport
failure cases must exercise the actual discovery transport boundary. Adapter
errors and unsupported capabilities MUST NOT count as successful negative tests.
Native verification rejections use normalized `ConformanceError`; malformed
caller policy uses `ArgumentError`. Unknown adapter/runtime exceptions are not
verification rejections. Exact error text is not normative. Where an expectation
includes `transient` or `discoveryRequests`, adapters must report the native error
classification or observed discovery count, not infer it from the expectation.
`configMutation` changes the caller's configuration after constructing the
profile; an expired request must remain rejected under the original policy.
Signing cases also mutate nested discovery URI settings; output must still
match the original configuration. Signing always includes and covers
`Signature-Agent`; no signing case permits its omission. Directory serving checks
require backdating by `min(5, ttl - 1)` seconds without extending the total signed
lifetime, cap `max-age` at remaining validity, and require `must-revalidate`
without stale-serving directives. Checker unit tests cover TTLs of 300, 60, 5,
and 1 seconds and cache directives. Fixed verification fixtures remain valid
inputs; external signers need not use the SDK helper's backdate or cache directives.
`signingKeyChange` activates a second disposable key at the provider's first
current-key sign call. A request or directory must either verify under its
advertised original/new key or explicitly reject through the SDK signing API.
Only recognized native rejection types pass this safety check; adapter/runtime
errors and unsupported methods still fail. `localKu` supplies a known local
operational endpoint through the native signing construction path.

Directory caching is optional. Cache cases apply only when a binding reuses
directory evidence; uncached bindings must instead test repeated fresh discovery
with renewed DNSid checks, including later acceptance denial and current-key
changes. Cache adapters must preserve original acquisition/age metadata through
the native discovery boundary, not assume fixture-only `cachedAt` is a verifier
input. Repeated invocations must prove that the freshness window does not restart.
`uncachedExpect` supplies the alternative expectation for bindings that do not
cache directories: successful repeated operations must perform two fresh
network discoveries. A newly fetched non-cacheable response remains usable in
its acquiring invocation. Explicit HTTP age/deadline cases have no uncached
alternative: fetching over the network does not authorize known HTTP-stale evidence.
TypeScript receives real raw streams in isolated processes; process crashes fail
that case rather than being hidden by buffering or aborting the complete matrix.

The native Go cache regression uses an overlay of the SDK's core test fixtures:

```sh
DNSID_GO_DIR="$HOME/dnsid-go" .venv/bin/python -m unittest discover -s harness -p 'test_*.py'
```

Without `DNSID_GO_DIR` that one SDK-dependent test is skipped. It confirms that a
full refresh learning revocation cannot leave an older cached `ACTIVE` result
usable with a positive status-check interval. It is not part of wire-vector counts.

Remaining required native coverage includes certificate and key-age expiry with
zero DNS TTL, all numeric configuration boundaries (including non-finite and
Boolean inputs where representable), configuration accessor ownership, and repeated
stream replay without retained buffers or lost cleanup. Native tests must also
cover URL/key-pair cache isolation, newer-directory key removal, and retention
without stale success after a failed refresh. Native coverage must also test
rejection of `ku` as WBA discovery, bounded key-mismatch refresh through
`RefreshingIdentityResolver`, successful replacement of cached current-key state,
unchanged/revoked/unavailable refresh outcomes, concurrent retry admission and
cooldowns, invalid-signature refresh suppression, and expiry during refresh.
Cached-directory key misses also require bounded re-fetch tests: upstream
revalidation, URL/domain cooldowns, fresh-miss suppression, and no failed-fetch fallback.
These scenarios are not yet encoded in the shared corpus; existing corpus results
do not establish support for the new refresh contract. Bindings supporting
caching must also test original age/deadline retention, including missing
`Date`/`Age`; uncached discovery does not prove cache-reuse correctness. The full
matrix remains in [10: Directory verification requirements](../10-web-bot-auth.md#directory-verification-requirements).
Passing this corpus does not establish complete SDK coverage or a full SDK
review. Native adapters and measured runs are required before advancing
implementation coverage claims.

Regenerate deterministically or check the artifact without importing an SDK:

```sh
.venv/bin/python harness/generate_wba_fixtures.py
.venv/bin/python harness/generate_wba_fixtures.py --check
.venv/bin/python harness/wba_vectors.py
```

The independent cryptographic checker supports only this fixture subset of
structured fields and component extraction. It is not a production WBA verifier,
does not perform DNSid acceptance, and cannot establish partner interoperability.
SDKs may consume this corpus directly in their own native tests. Generation also
maintains deterministic local TLS credentials under `shims/testdata/`; these
public test credentials must never be used in a deployment.

## Shared lifecycle reducer and snapshots

[`lifecycle-transitions.json`](lifecycle-transitions.json) exercises the shared
lifecycle interpretation in
[`06-log-bindings.md`](../06-log-bindings.md#implemented-lifecycle-interpretation).
Each case starts with a new reducer in `UNISSUED`; a separate case is therefore
a separate identity verification history even when it uses the same FQDN.

The fixtures contain only reducer-relevant fields. They are not wire events and
deliberately omit signatures, full JWK bodies, canonical encodings, and
log-method proof metadata. A production harness either substitutes valid
cryptographic fixtures or calls the reducer after method verification.

`reduce` cases apply every event in verified lifecycle order. `snapshot` cases
apply only a verified prefix through `at`; they reject a boundary that would
skip a future-timestamped event and then include a later log event. Exact error
text is not normative; `errorCategory` is.

## C2SP candidate selection

The active selection evidence is
[`c2sp-lifecycle-selection-logical-v1.json`](../../../fixtures/c2sp-lifecycle-selection-logical-v1.json),
regenerated for method revision `d5a65d06f76eff4db81e50f8767a600d2ca7fc2a`.
The original signed evidence and its
[semantic snapshot](../../../fixtures/historical/c2sp-lifecycle-selection.json)
remain untouched as historical baselines, not current chain conformance.
The generator changes canonical signing bytes, re-signs affected events, rebuilds
Merkle paths, and re-signs checkpoints/witness statements; it does not merely
change expected outcomes or a source digest.

[`c2sp-lifecycle-selection.json`](c2sp-lifecycle-selection.json) tests the
binding-owned boundary before the shared reducer. It distinguishes candidates
that cannot be authenticated and bound to the lifecycle, and are therefore
ignored, from authenticated chain or transition contradictions, trusted
evidence failures, migration-history failures, or incompleteness that must abort
fresh complete logged-state verification.

`authenticated` means all required role signatures verify under predecessor
authority. The old misleading `issuance-resigned` case is now named
`issuance-signed-extension`: its signed `dnsid_test_variant` changes the payload,
so the fatal second-genesis expectation is unchanged. Separate ES256 cases use
actual high-S/low-S signature-only copies, including high-S first and replay
after revocation. Other cases cover invalid/missing countersignatures,
historical-predecessor forks, and rejection of prohibited index/leaf chains.

Three cases put a fractional, small-exponent, or large-exponent JCS number in
an unknown signed extension of a valid REVOCATION. Only `ts` and `seq` are
integer-restricted, so the revocation must apply. An inbound MIGRATION with an
invalid entity signature before a valid ISSUANCE must be ignored, not abort the
stream. A genesis whose distinct `ek` and `ku` share one non-thumbprint `kid`
is valid: method section 9 makes `kid` a label, and roles select keys.

The corrected contract deduplicates exact canonical signed payloads, excluding
signatures. New payloads require all role signatures under verified predecessor
authority; genuinely different authenticated post-terminal events still cause
`TERMINAL_STATE`. The same invariants are also exercised by the focused check below.

The semantic JSON is paired with exact JCS entries, real signatures, hashes,
proofs, and checkpoints in the active wire evidence. The migration selection
case still uses an injected trusted prior-history snapshot; it is not a recursive
source-log proof or exact-cutoff migration integration test. Candidate effect IDs
are harness labels, not event IDs or occurrence-proof evidence.

Regenerate/check the selection and portable bundle artifacts without SDK imports:

```sh
.venv/bin/python harness/generate_c2sp_fixtures.py
.venv/bin/python harness/generate_c2sp_fixtures.py --check
```

This requires `cryptography >= 43` for deterministic ES256 signing. All keys are
public disposable fixture keys. The generator only accepts printable-ASCII
strings; numbers use RFC 8785 serialization. CI checks reproducibility before running SDKs.
Run `harness/run.py` for SDK selection checks and `make c2sp-matrix` for the
corrected three-writer/three-verifier portable-bundle matrix. No old-format
fallback is permitted.

## C2SP event identity

[`c2sp-event-identity.json`](c2sp-event-identity.json) fixes exact canonical
bytes, the event-ID zero-byte separator, the unchanged separator-free state
hash, and hash outputs for the corrected
[`c2sp-tlog` binding](../11-c2sp-tlog-binding.md). Placeholder predecessor
hashes and state thumbprints make these hash-primitive vectors, not a verified
lifecycle or C2SP proof bundle. The unknown signed extension must affect the ID.

Run the focused check from the compliance repository root:

```sh
.venv/bin/python harness/c2sp_event_identity_check.py
```

It uses the already-required `cryptography` dependency and no SDK imports. The
check verifies these golden hashes and generates real ES256 issuance, rotation,
and revocation signatures with disposable test keys. It checks high-S/low-S
copies before and after the original, independently re-signed identical payloads,
stripped/invalid countersignatures, different complete-entry leaf hashes, stable
logical history, historical-predecessor forks, signed chain errors, genuinely
different genesis, and post-terminal contradictions.

Its small reducer assumes complete, included, context-bound fixture entries and
supports only the event types exercised. Its JSON encoder deliberately supports
printable-ASCII strings, safe integers, and finite JCS numbers. This is not a general
parser or production reference verifier. It does **not** verify C2SP inclusion or
consistency proofs, bundles, migration, networking, or SDK method dispatch.
Those integration requirements remain in the method and SDK design. The focused check
is separate from SDK selection and matrix results and does not increase recorded
SDK conformance counts or imply released support for the corrected contract.
The method, envelope, and bundle version labels are unchanged; older results
cannot establish conformance to the changed semantics.

## C2SP managed trust selection

[`c2sp-managed-trust-selection.json`](c2sp-managed-trust-selection.json) tests
the exact catalog-dispatch boundary of the named DNSid-managed trust
factory. Each case parses the complete `lr` before comparing its exact `(scope,
canonical log_prefix)` selector. Exact development and production selectors
select their respective profile-backed entries; wrong scopes, unknown or
deceptive hostnames, and malformed or noncanonical references fail closed.

The fixture contains selector and trust-mode metadata only. It deliberately
contains no policy, checkpoint, witness, or bundle-signer keys and MUST NOT be
loaded as an SDK trust catalog. Operational trust material remains the reviewed
snapshot vendored by each SDK release. `reason` text documents the expected
selection outcome but is not a normative error string.

## C2SP trust profile catalogs

The normative behavior is defined by the binding's
[trust profile catalog](../11-c2sp-tlog-binding.md#trust-profile-catalogs),
[managed trust](../11-c2sp-tlog-binding.md#dnsid-managed-trust), and
[policy acceptance](../11-c2sp-tlog-binding.md#checkpoint-proof-and-policy-verification)
rules. There are no shared vectors for these scenarios yet; SDK-native tests
MUST cover them until shared vectors are added.

| Scenario | Required result |
|---|---|
| Generic factory with two caller profiles for different logs | Each exact `lr` selects its own profile and policy; an `lr` for neither log fails closed. |
| Managed factory with an additional caller profile | Managed selectors still select managed entries; the caller selector selects the caller profile. |
| Caller profile with the same selector as a managed entry | `ArgumentError` at construction; the managed entry is not replaced. |
| Two profiles with the same selector | `ArgumentError` at construction. |
| Two profiles whose derived origins are equal, such as `http://log.example` under `testnet` and `https://log.example` under `public` | `ArgumentError` at construction. |
| Checkpoint for one entry's origin signed under another entry's policy | Rejected; no checkpoint state changes for either origin. |
| Profile with an empty `bundle_verifier_keys` array | Accepted; readers for that entry use the bounded raw scanner. `requireStreamBundle` with that profile is `ArgumentError`. |
| Policy with no `log` line, or a witness key that is not a `0x04` cosignature key | Rejected as an invalid policy. |
| Policy with two logs; checkpoint for origin A signed only by log B | Rejected; B's signature does not satisfy A's log-signature requirement. |
| A log and witness encode the same public key under different note-key types or names | Reject role overlap, including profiles with no bundle keys. |
| Policy exceeds a directive, member-reference, group-depth, or expanded-expression limit, including repeated earlier groups | Reject as an invalid policy with bounded local work; no recursive expansion before the bound check. |
| Invalid configured profile, including public `quorum none` | `ArgumentError` at construction, before network I/O. |
| Catalog destination begins with valid MIGRATION from another configured entry | Verify and stitch the exact predecessor cutoff under its own policy, for scanner and bundle sources. Unknown selectors, invalid authority, terminal state, cycles, or cumulative-limit violations fail closed without discovery. |
| `public` reference with a policy whose quorum is `none`, or whose origin log key is not Ed25519 | Rejected as an invalid policy before evidence is accepted. |
| `testnet` reference with a policy whose quorum is `none` | Accepted as an explicit local trust decision. |
| Policy `log` line with a URL that differs from the bound log prefix | The URL is not fetched; resources come from the bound prefix only. |

## C2SP advertised-log trust

The normative behavior is defined by [Advertised-Log Trust](../11-c2sp-tlog-binding.md#advertised-log-trust)
and the local [method amendment](../../log-method-extensions/c2sp-tlog-log-method.md#41-explicit-advertised-log-trust).
These are required SDK-native integration scenarios, not executable shared
vectors or claims of current SDK support. Use hermetic HTTPS fixtures and
observe actual requests, errors, and checkpoint-store mutations.

| Scenario | Required result |
|---|---|
| Generic factory with `discovery: true`, transport, and a positive bundle lifetime | Constructs without discovery I/O; supports different exact HTTPS log selectors without a caller catalog. |
| Discovery combined with profiles, policy document, policy URL, or direct bundle keys; `discovery: false`; missing/invalid discovery bundle lifetime | `ArgumentError` before network I/O. |
| Discovery fetcher lacks a required guarantee, or a scan limit exceeds the fixed entry-bundle maximum | `ArgumentError` at construction before network I/O, regardless of the eventual scope. |
| Missing or invalid `sg` on a record advertising a reachable log | No profile or log request to that advertised endpoint. |
| Canonical log prefix includes a path and non-default port | Fetch exactly `<prefix>/dnsid-trust-profile`; preserve the path and port. |
| Unsupported method, malformed/noncanonical `lr`, or HTTP prefix in any scope | Reject before discovery I/O; do not infer another method or HTTPS URL. |
| Valid profile with bundle keys and valid signed history | Existing bundle, checkpoint, quorum, proof, lifecycle, chain, freshness, and status checks all pass before verification succeeds. |
| Empty bundle-key array | Use the bounded complete scanner; required-bundle mode fails without accepting evidence. |
| Wrong scope, prefix, origin, unknown/duplicate member or version, malformed/duplicate key, colliding bundle key ID, or role overlap | Permanent verification failure; no checkpoint advancement. |
| Public profile permits `quorum none`, omits a required witness, or uses an unsupported origin-log key | Reject under existing public-policy rules. |
| Non-public profile permits `quorum none` | Discovery accepts the local trust decision; checks needing a verifiable timestamp still fail closed. |
| Discovered policy has excessive nested or repeated groups | Permanent verification failure within bounded local work; no checkpoint or admission slot is installed. |
| Unsafe resolved address, rebinding attempt, redirect, non-200 response, response-limit violation, timeout, or cancellation | Existing transport classification and shared budget apply; no alternate discovery URL, trust mode, or reset of checkpoint state. |
| Authenticated record selects a private host with a configured exact-host or suffix allowance | Profile and log reads may use any valid HTTPS path or port there; TLS validation, permitted address classes, no redirects, and bounded reads still apply. Unmatched private hosts reject. |
| Unknown selector or invalid evidence in a managed or caller-pinned registry | No discovery fallback, even if the log serves a valid profile. |
| Profile attempts to supply URLs, credentials, freshness, or limits; policy `log` line names another resource URL | Unknown profile fields reject; policy URL is never followed; no registry credential is sent. |
| Endpoint changes its valid profile between uncached operations | Each operation uses its own immutable profile snapshot; roots are not pinned; retained checkpoint continuity still applies. |
| New profile accompanies rollback, equal-size root conflict, invalid consistency, or a failing store | Fail closed; no raw-scan fallback after consistency failure and no reset or replacement of retained trust. |
| Same selector used several times within one operation, including migration | One profile snapshot; all reads consume the same operation budget. |
| C2SP migration predecessor uses another advertised log | Discover and verify that exact selector; require normal predecessor authority, exact cutoff, ACTIVE state, cycle detection, and cumulative limits. Stage new-origin writes until the whole chain and applicable admission approval succeed. Other methods still need registered readers. |
| Discovered selectors collide on checkpoint origin, or discovery-origin capacity is reached | Reject without using conflicting checkpoint state or evicting continuity state; existing origins remain usable at capacity. |
| Required-bundle profile has no bundle keys, or history verification fails without installing a checkpoint | No retained-origin slot is consumed, even after repeated attempts with distinct prefixes. |
| Two scopes race to install the first checkpoint for one origin | Only one scope can acquire ownership atomically; the other fails before using its checkpoint state. |
| Registry is recreated with the same checkpoint store | Retain scope ownership and admission accounting; a conflicting selector still fails. |
| Discovery opens an existing checkpoint record without a scope marker | `CHECKPOINT_STORE_ERROR`; no adoption, reset, or replacement store. |
| Discovery and pinned readers use the same origin in a store | Reject the stored scope-marker mismatch. Integrators must still configure separate trust namespaces. |
| Verified evidence is cached in a discovery manager and another manager uses pinned trust | No cross-context cache reuse. |
| Valid histories at many distinct prefixes, but `trustedEntities` rejects the governance ID or current entity-key pin | `CounterpartyNotAccepted`; no new-origin slot, ownership, checkpoint, or reusable provisional evidence from the denied invocation, including for migration predecessors. A later approved new origin can still be admitted. |
| Discovery manager has `discovery: true`, no `trustedEntities`, and encounters unseen target and signed migration-predecessor origins | Admit the whole verified chain after all mandatory checks pass, subject to the finite store limit; publish checkpoints before return or caching. No entity acceptance decision, caller catalog, or prior direct-reader approval is required. |
| Discovery manager has `trustedEntities: []` and encounters an unseen origin | `CounterpartyNotAccepted`; no new-origin slot, ownership, checkpoint, or reusable provisional evidence. |
| Protocol, status, current-peer, freshness, or migration validation fails before publication | Discard all uncommitted new-origin candidates; existing trust remains intact and no new slot is consumed. |
| Mandatory checks and any configured acceptance succeed with staged new origins | Authorize the whole verified chain, publish with exact-state ownership/continuity checks, then permit return and caching. A lost comparison reloads and rechecks; storage failure prevents success. |
| Accepted and denied invocations share resource work, or cancellation occurs before publication | No shared admission authority; denied or cancelled work cannot publish its candidates or cache provisional evidence. |
| Failure or concurrent-state conflict occurs after authorized multi-origin publication starts | Return failure and discard uncommitted candidates; preserve and reconcile any already committed checkpoints. No cross-origin rollback or trust reset. |
| Deliberate direct-reader operation uses a new target and signed migration predecessors | Selection approves the target and fully verified predecessors only after the requested operation succeeds. Internal manager reader construction or an unverified predecessor reference does not grant approval. |
| Injected or composed registry supplies discovery during concurrent manager verification | Isolate acquisition before reading discovery evidence or retry privately. A missing scope cannot turn manager verification into direct approval. |
| Preload only, then call `VerifyLogEvidence` and `LoadDomainLog` on a retained discovery identity | Preload alone admits nothing. Each later call fetches fresh profiles and commits new origins only on its own success. |
| Confirm publication for the configured local identity with `trustedEntities: []` | Fresh protocol-only confirmation can admit the verified chain. Ordinary `VerifyDomain` on the same identity still rejects it. |
| Operator recovers exhausted discovery capacity | Increase the documented limit or perform a fenced larger-store migration preserving all checkpoints, scope markers, and admission accounting; no automatic expiry, eviction, or trust reset. |

## C2SP checkpoint continuity and storage

The normative behavior is defined by the binding's
[consistency evidence selection](../11-c2sp-tlog-binding.md#checkpoint-consistency-evidence-selection),
[store contract](../11-c2sp-tlog-binding.md#trusted-checkpoint-store-contract),
[durable-storage requirements](../11-c2sp-tlog-binding.md#durable-checkpoint-storage),
[re-baseline procedure](../11-c2sp-tlog-binding.md#authorized-checkpoint-re-baselining),
and [diagnostic rules](../11-c2sp-tlog-binding.md#checkpoint-failure-diagnostics).
SDK-native tests MUST cover applicable SDK behavior below, using valid signed
checkpoints and evidence for verification-boundary cases. Store-level tests may
use injected checkpoints and deterministic I/O/locking failures. For
deployment-owned recovery steps, document the required operational checks;
SDK tests do not establish operator authorization or audit-archive integrity.

| Scenario | Required result |
|---|---|
| First accepted checkpoint or repeated equal-size/equal-root checkpoint | No consistency proof or consistency-only hash-tile fetch is needed; normal policy and evidence checks still apply. |
| Size-0 candidate or stored checkpoint has a nonempty-tree root | Reject as `INVALID_EVIDENCE` for candidate evidence or `CHECKPOINT_STORE_ERROR` for malformed stored state; do not advance or replace trust. |
| Growth from a valid size-0 trusted checkpoint | Accept without proof nodes or hash-tile reads, subject to normal candidate verification. |
| Smaller policy-accepted candidate | `LOG_ROLLBACK`; trusted state unchanged. |
| Equal-size candidate with another root | `LOG_FORK`; trusted state unchanged. |
| Larger candidate with invalid supplied consistency proof | `LOG_INCONSISTENT`; no scan fallback or trust change. |
| Complete scan reproduces candidate root but not trusted prefix | `LOG_INCONSISTENT`; trusted state unchanged. |
| Scan lacks the required candidate prefix, has invalid indexes, or cannot reproduce candidate root | `INVALID_EVIDENCE`, not `LOG_INCONSISTENT`; no trust change. |
| Complete lifecycle scan is already verified | Reuse its candidate and trusted-prefix roots without a proof-source call or consistency tile reads, even when an explicit proof source is configured. |
| Explicit custom proof source is configured for growth from a nonempty trusted tree and no verified scan exists | Use it instead of the built-in tile path; failure does not switch to tiles or a scan. |
| Standard network reader verifies a growing bundle from a nonempty trusted tree in preferred or required mode | Advance using hash tiles by default, without fetching entry bundles or requiring an enable option. |
| Growth spans uneven sizes and multiple tile levels | Correct candidate and trusted-size roots; at most two tile reads per tile level plus one full-tile retry per missing partial tile, not a complete entry or level-zero scan. |
| Partial tile returns 404 after log growth | Fetch the full tile once, keep the required prefix, and authenticate it against the candidate root. A supported 403 recovery obeys the same rules. |
| Tile has malformed length, exceeds its requested width, or fails candidate-root authentication | Fail closed with no raw fallback or trust change; malformed length and failed authentication are `INVALID_EVIDENCE`, not `LOG_INCONSISTENT`. Include a changed full tile used only for the trusted-size root, such as tile `0/1` for growth from 300 to 70,000. |
| Trusted-size root from candidate-authenticated tiles differs from the trusted root | `LOG_INCONSISTENT`; no raw fallback or trust change. |
| Same contradiction when the trusted size is a power of two | `LOG_INCONSISTENT`, not `INVALID_EVIDENCE`; the trusted root is never used to authenticate tiles. |
| Lower-level custom reader has no proof source or tile capability for an otherwise valid growing bundle | Distinct machine-readable missing-evidence condition; preferred mode may use a complete scan only after verifying both roots. Required mode fails. Built-in standard-resource readers cannot take this exception. |
| Proof/tile/scan fetch fails or is canceled | Preserve cause and retry classification; do not classify as inconsistent evidence or reset trust. Proof-source and tile failures never trigger a raw scan. |
| Candidate exceeds the tree-size limit or the overall budget expires during tile reads | Fail closed without advancing trust; bounds apply to full-tile retries as well as initial reads. |
| Store load or pre-publication write fails | Non-transient `CHECKPOINT_STORE_ERROR`; no empty/in-memory substitution or trust change. |
| Continuity error crosses a public verification boundary | Category mapping, origin, both sizes/roots, and available cause remain inspectable without message matching; roots cannot mutate trust. |
| Two conflicting extensions race against the same old checkpoint | At most one succeeds; loser checks against the winner before accepting anything. A stale witnessed time also fails an exact-state comparison. |
| Cancellation while queued, waiting for a lock, or flushing staged data before publication | No later publication; lock waits respect the shared budget. |
| Paused live lock holder, or two simultaneous stale-lock reclaimers | No simultaneous owners and no deletion of a successor's lock. Unexpected lock inspection/removal errors fail closed. |
| Administrative replacement uses stale expected state | No replacement; no automatic reload/retry authorizing a different old state. |
| Authorized replacement succeeds | Exact reviewed state replaced, audit evidence retained, affected caches discarded, and fresh verification completed before workflows resume. |

A built-in durable adapter is optional. Tests for each provided durable adapter
MUST additionally cover restart persistence, competing threads/processes, crash
before commit, invalid persisted roots/sizes/timestamps, missing or corrupt
existing storage, explicit initialization, and read-back after authorized
replacement. A crash leaves an old or new complete record. A post-publication
sync failure reports failure with an indeterminate outcome requiring
reconciliation; it must not claim that the old state necessarily remains.

The [shared signed checkpoint vectors](../../../fixtures/c2sp-checkpoint-continuity.yaml)
exercise first contact, repeated checkpoints, valid proof/scan growth, rollback,
equal-size conflicts, invalid consistency proofs, contradictory trusted prefixes,
candidate-invalid scans, missing consistency evidence, injected fetch/store
failures, and invalid checkpoint signatures. They verify native error mappings,
diagnostics, retry classification, and actual stored state through real
verification entrypoints, rather than using supplied acceptance flags.

Those vectors use native memory stores and injected dependencies. They do not
establish durable-storage, concurrency, cancellation, lock-recovery,
administrative-recovery, hash-tile root computation or retrieval,
network-fallback, or full identity-manager coverage.
The selection/event-identity fixtures do not establish those guarantees either.
Native test results and shared harness results MUST identify which cases
actually ran; known classification gaps do not count as compliant passes.

## Stable error categories

Bindings expose the checkpoint categories through idiomatic errors or typed
kinds with a documented mapping. The observation does not establish its cause,
and no category authorizes resetting trust. Continuity contradictions and
checkpoint-store failures are non-transient; retrieval failures retain their
underlying classification. Detailed precedence and fallback rules are owned by
[Checkpoint Failure Diagnostics](../11-c2sp-tlog-binding.md#checkpoint-failure-diagnostics).

| Category | Meaning |
|---|---|
| `GENESIS_REQUIRED` | A shared history begins with an event other than `ISSUANCE`. |
| `DUPLICATE_ISSUANCE` | A second `ISSUANCE` appears in one shared identity history. |
| `INVALID_ISSUANCE` | Issuance key material is missing, inconsistent with its thumbprints, or does not separate entity and operational roles. |
| `TERMINAL_STATE` | The shared reducer receives an event after `REVOCATION` or `RETIREMENT`. |
| `DOMAIN_MISMATCH` | An applied event names a different identity. |
| `KEY_CONTINUITY` | Rotation does not continue from the active operational key or introduces invalid key material. |
| `INVALID_REVOCATION_REASON` | A revocation reason is missing or outside the base vocabulary. |
| `INVALID_MIGRATION` | Migration references are equal or verified history stitching is unavailable. |
| `SNAPSHOT_EMPTY` | No verified event exists at or before the requested time. |
| `SNAPSHOT_NON_PREFIX` | The requested timestamp would select a non-prefix subsequence. |
| `UNSUPPORTED_EVENT` | No supported base or companion profile defines reducer semantics for the event type. |
| `CHAIN_CONTINUITY` | An authenticated C2SP event does not continue the signed stream chain, or accepted completeness evidence contradicts the applied chain. |
| `INVALID_EVIDENCE` | A checkpoint, policy, witness quorum, trusted bundle, hash-tile length or candidate-root authentication, candidate scan prefix, or other completeness evidence fails, except for the more specific continuity/storage conditions below. |
| `INCOMPLETE_STREAM` | The binding cannot establish complete logged-state history. |
| `LOG_ROLLBACK` | A policy-accepted candidate checkpoint has a smaller tree than trusted state; retain trust and investigate with operations and security. |
| `LOG_FORK` | A policy-accepted candidate has the trusted size but a different root; an equal-size conflict is an equivocation signal, not proof of malice. |
| `LOG_INCONSISTENT` | A larger policy-accepted candidate has an invalid explicitly supplied consistency proof, the trusted-size root computed from candidate-authenticated hash tiles differs from the trusted root, or a scan reproduces the candidate root but contradicts the trusted prefix root. |
| `CHECKPOINT_STORE_ERROR` | Trusted checkpoint storage is unavailable, malformed, lost, or refuses the operation; fail closed and never substitute empty trust. |
