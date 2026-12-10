# Known Verifier Extension

> **Scope & Authority:** This document defines a **Known Systems AI, Inc. product
> extension** layered on top of the open-source DNSid verifier SDKs. DNSid itself
> is an owner-authoritative protocol; core protocol verification (`01`–`12`) MUST
> NOT depend on this document, emit `UNREGISTERED` outcomes, or embed any vendor
> URL. Product onboarding flows are never DNSid protocol authority.

## Overview

When a relying party verifies an inbound agent domain or RFC 9421-signed HTTP
request through the open-source DNSid SDK, a missing `_dnsid` TXT record returns
`VerificationError(RecordNotFound)` (NXDOMAIN or NODATA), and an unsigned HTTP
request returns a malformed/missing-signature error.

The **Known Verifier Extension** provides a thin, verify-only wrapper around
open-source DNSid verification that gives relying parties:

1. A typed, non-transient **`UNREGISTERED`** outcome distinct from DNS/network
   errors, DNSSEC failures, cryptographic failures, and revoked/retired states.
2. A compiled-in, immutable **permanent registration URL**
   (`https://knownsystems.ai/register`) surfaced only on `UNREGISTERED` outcomes.
3. Configurable **gate modes** (`strict` by default, or `optional` to log and
   allow **only** `UNREGISTERED` callers while failing closed on established
   verification, protocol, and availability errors).
4. Optional structured observation via a callback hook (`onUnregistered`) for
   logging and metrics.

### Explicit Non-Goals

- **No always-on issuer response header.** Relying-party SDKs and services MUST
  NOT emit an unconditional issuer or onboarding header on verified or failed
  responses.
- **No signed discovery metadata or autonomous enrollment pointer.** The
  registration URL is a static, human/developer-facing onboarding pointer compiled
  into the Known Verifier extension, never parsed from DNS records or HTTP
  headers and never intended for machine-driven autonomous enrollment.
- **No negative caching.** `UNREGISTERED` outcomes MUST NOT be cached by the
  extension; once a domain publishes a valid `_dnsid` record, the next call
  verifies it immediately (subject only to normal upstream DNS TTLs).

## Packaging & Architectural Isolation

The Known Verifier Extension is distributed as a **verify-only leaf module**
separate from core open-source verification and separate from Known Foundry
identity-creation packages ([`13-known-foundry.md`](13-known-foundry.md)):

- **Zero edits required to core verification:** Implementing this extension
  requires zero modifications to open-source `VerifyDomain` or
  `VerifySignedHttpRequest` code paths.
- **Strict dependency direction:** Core protocol packages MUST NOT import or
  re-export the Known Verifier module. The Known Verifier module MUST NOT import
  registry write clients, identity-creation workflows, or cloud KMS providers.
- **Per-binding package paths** and idiomatic naming are tracked in
  [`implementations/`](implementations/README.md).

## Permanent Registration URL

```text
REGISTRATION_URL = "https://knownsystems.ai/register"
```

Normative requirements:

1. **Compiled-in immutable constant:** Bindings MUST compile `REGISTRATION_URL`
   as an immutable constant equal to `"https://knownsystems.ai/register"` (apex
   host, HTTPS, no `www`, no query parameters, no trailing slash).
2. **No runtime override or untrusted sourcing:** Constructors, configuration
   objects, DNS records, and inbound HTTP headers MUST NOT override
   `REGISTRATION_URL`. Unknown configuration keys (such as a caller-supplied
   `registrationUrl`) MUST be rejected where bindings validate configuration
   maps.
3. **Scoped surfacing:** `REGISTRATION_URL` MUST be populated ONLY on
   `UNREGISTERED` outcomes and `UnregisteredError` instances. It MUST NOT appear
   on `VERIFIED` outcomes or on any non-`UNREGISTERED` error.
4. **Redirect edge invariants (operational prerequisite):** The HTTPS endpoint
   at `https://knownsystems.ai/register` MUST respond with an HTTP `302`
   redirect to the active onboarding destination and MUST ignore any caller-
   supplied query parameters or fragments (no open-redirect parameters).

## Types and Interfaces

Keywords `MUST`, `MUST NOT`, `REQUIRED`, `SHOULD`, `MAY` in this document follow
RFC 2119 / RFC 8174.

```text
ENUM GateMode:
  STRICT   = "strict"     // Default: reject UNREGISTERED with UnregisteredError
  OPTIONAL = "optional"   // Allow ONLY UNREGISTERED (after onUnregistered hook);
                          // all other errors remain hard errors

ENUM VerifierStatus:
  VERIFIED     = "VERIFIED"
  UNREGISTERED = "UNREGISTERED"

ENUM UnregisteredReason:
  RECORD_NOT_FOUND       = "RECORD_NOT_FOUND"
  MISSING_HTTP_SIGNATURE = "MISSING_HTTP_SIGNATURE"

INTERFACE HTTPRequestVerifier:
  VerifySignedHttpRequest(
    request: HTTPRequest,
    peerCert?: TLSCertificate
  ) -> VerifiedDomain | Error

TYPE UnregisteredEvent:
  subject?:        string             // Normalized agent FQDN when known; absent otherwise
  reason:          UnregisteredReason
  registrationUrl: string             // Always REGISTRATION_URL
  mode:            GateMode

TYPE KnownVerifierConfig:
  mode?:           GateMode           // Default: STRICT ("strict")
  httpVerifier?:   HTTPRequestVerifier // Required only when VerifyHTTPRequest is called
  onUnregistered?: (event: UnregisteredEvent) -> void

TYPE VerificationOutcome:
  status:          VerifierStatus
  verifiedDomain?: VerifiedDomain     // Present iff status == VERIFIED
  registrationUrl?: string            // Present iff status == UNREGISTERED (always REGISTRATION_URL)
  reason?:         UnregisteredReason // Present iff status == UNREGISTERED
  subject?:        string             // Normalized agent FQDN when known & status == UNREGISTERED; absent otherwise
  allowed:         boolean            // Always true on returned VerificationOutcome (STRICT rejects via UnregisteredError)

ERROR UnregisteredError:              // Disjoint from VerificationError; MAY wrap underlying RecordNotFound as cause
  subject?:        string             // Normalized agent FQDN when known; absent otherwise
  reason:          UnregisteredReason
  registrationUrl: string             // Always REGISTRATION_URL
  transient:       false              // Always false
  cause?:          Error              // Underlying RecordNotFound VerificationError when present
```

> **Note on `VerificationOutcome.allowed`:** Because `STRICT` mode rejects
> `UNREGISTERED` callers by returning/throwing `UnregisteredError`, every
> returned `VerificationOutcome` carries `allowed == true`. The field is
> retained as an explicit boolean discriminator so middleware callers can log
> and branch on `outcome.allowed` and `outcome.status` uniformly without
> conflating `UNREGISTERED` with `VERIFIED`.

### Constructor and Methods

```text
CreateKnownVerifier(
  resolver: IdentityResolver,
  config?:  KnownVerifierConfig
) -> KnownVerifier | ArgumentError

KnownVerifier:
  Mode() -> GateMode

  VerifyDomain(
    domain:   string,
    peerCert?: TLSCertificate
  ) -> VerificationOutcome | UnregisteredError | Error

  VerifyHTTPRequest(
    request:  HTTPRequest,
    peerCert?: TLSCertificate
  ) -> VerificationOutcome | UnregisteredError | Error
```

Normative constructor and forwarding rules:

1. **Resolver required:** `resolver` MUST be non-null; omitting or passing a
   null/invalid resolver MUST fail immediately with `ArgumentError`.
2. **Mode validation:** Canonical string mode values are exact lowercase
   `"strict"` and `"optional"`. If `config` or `config.mode` is omitted
   (language-idiomatic unset/zero value), `mode` defaults to `STRICT`
   (`"strict"`). Any other value — including explicit `null`, whitespace-padded
   strings, uppercase strings where stringly typed, or unknown values — MUST
   fail immediately with `ArgumentError`.
3. **Config snapshot & immutability:** `CreateKnownVerifier` MUST snapshot
   `mode`, `httpVerifier`, and `onUnregistered` at construction. Mutating the
   caller's config object after construction MUST NOT alter verifier behavior.
4. **Optional `httpVerifier`:** `httpVerifier` MAY be omitted when only
   `VerifyDomain` is used. Calling `VerifyHTTPRequest` without a configured
   `httpVerifier` MUST fail closed with `ArgumentError` without classifying the
   request as `UNREGISTERED`.
5. **Per-invocation peer evidence (`peerCert`):** Both `VerifyDomain` and
   `VerifyHTTPRequest` MUST forward caller-supplied `peerCert` (and any binding-
   idiomatic verification options) unchanged to the underlying
   `IdentityResolver` / `HTTPRequestVerifier` so `fl=mtls` enforcement is
   preserved on every invocation, including cache hits
   ([`README.md#identity-resolution`](README.md)).
6. **Async bindings:** Bindings that offer async open-source verifiers MUST
   provide matching async entry points on `KnownVerifier` following the
   binding's established naming convention, and MUST preserve caller deadlines,
   cancellation signals, and verification budgets.

## Classification Rules

### Domain Verification (`VerifyDomain`)

1. Forward `(domain, peerCert)` and the invocation's context/deadline/budget
   unchanged to `resolver.VerifyDomain(...)`.
2. If the underlying call succeeds with a non-null `VerifiedDomain`:
   - Return `VerificationOutcome{ status: VERIFIED, verifiedDomain, allowed: true }`
     with `registrationUrl`, `reason`, and `subject` absent.
   - MUST NOT invoke `onUnregistered`.
   - If a custom resolver erroneously returns a null/empty result without an
     error, fail closed with a hard error (`RecordInvalid`).
3. If the underlying call fails with `VerificationError` whose code is
   `RecordNotFound` (and is NOT wrapped in context cancellation or
   `DeadlineExceeded`):
   - Compute `subject` by normalizing `domain` with `NormalizeFQDN(domain)`
     (enforcing the 246-octet agent FQDN limit per
     [`07-protocol-data-types.md`](07-protocol-data-types.md)). If
     `NormalizeFQDN` fails, `subject` MUST be omitted (never pass unvalidated
     raw caller strings into events or logs).
   - Emit `UNREGISTERED` with `reason = RECORD_NOT_FOUND`,
     `registrationUrl = REGISTRATION_URL`, and `cause = underlyingError`.
4. For **every other error** — including `DNSResolution`, `DNSSECFailed`,
   `RecordInvalid`, `SignatureInvalid`, `KeyNotFound`, `JWKSUnavailable`,
   `StatusUnavailable`, `TLSError`, `FetchPolicyDenied`, `HTTPError`,
   `KeyAgeExceeded`, `StatusNotActive`, `LogError` (including `TERMINAL_STATE`
   and all other lifecycle error categories), `CounterpartyNotAccepted`,
   `ArgumentError`, `ValidationError`, `ParseError`, application-profile token
   errors, and binding-native deadline/cancellation errors — propagate the
   underlying error **unchanged** in both `STRICT` and `OPTIONAL` modes and
   MUST NOT invoke `onUnregistered`.

### Non-Conflation Matrix

| Underlying Result / Error | `STRICT` Mode | `OPTIONAL` Mode | Rationale |
|---|---|---|---|
| Valid `VerifiedDomain` | `VERIFIED` (`allowed: true`) | `VERIFIED` (`allowed: true`) | Authenticated active agent |
| `VerificationError(RecordNotFound)` | `UnregisteredError(RECORD_NOT_FOUND)` | `UNREGISTERED` (`allowed: true`) | No `_dnsid` TXT record (NXDOMAIN / NODATA) |
| Unsigned HTTP request (both `Signature` and `Signature-Input` absent or OWS-only) | `UnregisteredError(MISSING_HTTP_SIGNATURE)` | `UNREGISTERED` (`allowed: true`) | Caller sent no RFC 9421 signature headers |
| `VerificationError(DNSResolution)` | Propagate unchanged | Propagate unchanged | DNS timeout / SERVFAIL / network / invalid TTL — never assume unregistered |
| `VerificationError(DNSSECFailed)` | Propagate unchanged | Propagate unchanged | Possible DNS spoofing or unsigned NXDOMAIN under `REQUIRED` DNSSEC |
| `VerificationError(RecordInvalid)` | Propagate unchanged | Propagate unchanged | Malformed `_dnsid` TXT record or invalid JWKS/status payload |
| `VerificationError(SignatureInvalid)` / `KeyNotFound` / application-profile token errors | Propagate unchanged | Propagate unchanged | Forged, tampered, partial, expired, malformed, or unresolvable signature |
| `VerificationError(StatusNotActive)` (`REVOKED`, `RETIRED`, `PENDING`, `PROVISIONING`, `VERIFYING`) | Propagate unchanged (preserving `AgentState`) | Propagate unchanged (preserving `AgentState`) | Known identity is not active — MUST NOT be downgraded to `UNREGISTERED` |
| `VerificationError(LogError)` (including `TERMINAL_STATE`, `CHAIN_CONTINUITY`, etc.) | Propagate unchanged | Propagate unchanged | Lifecycle-log or checkpoint integrity failure |
| `VerificationError(JWKSUnavailable)` / `StatusUnavailable` / `TLSError` / `FetchPolicyDenied` / `HTTPError` | Propagate unchanged | Propagate unchanged | Transient fetch or transport/TLS/policy failure |
| `VerificationError(KeyAgeExceeded)` / `CounterpartyNotAccepted` | Propagate unchanged | Propagate unchanged | Policy rejection on a registered identity |
| Binding-native deadline expiration / context or async cancellation | Propagate unchanged | Propagate unchanged | Caller deadline/cancellation MUST NOT become `UNREGISTERED` |
| `ArgumentError` / `ValidationError` / `ParseError` | Propagate unchanged | Propagate unchanged | Malformed caller input (e.g., empty/invalid domain, nil request) |

### HTTP Request Verification (`VerifyHTTPRequest`)

Open-source RFC 9421 HTTP verifiers ([`02-rfc9421-http-message-signatures.md`](02-rfc9421-http-message-signatures.md))
classify missing `Signature` and `Signature-Input` headers as a signature/token
error rather than `RecordNotFound`. `KnownVerifier.VerifyHTTPRequest` MUST
follow this exact sequence:

1. **Validate preconditions:** Confirm `httpVerifier` is configured and
   `request` (and its headers container) is non-null; otherwise fail with
   `ArgumentError`.
2. **Honor cancellation/deadline first:** If the invocation's context, abort
   signal, or verification budget is already canceled or expired, fail
   immediately with the binding's native cancellation or deadline error BEFORE
   header inspection. MUST NOT return `UNREGISTERED` (`allowed: true`) on a
   canceled or timed-out call.
3. **Inspect `Signature` and `Signature-Input` header presence** using ASCII
   case-insensitive header name matching:
   - **Exact HTTP OWS definition (RFC 9110 §5.6.3):** A header field value is
     blank if and only if every byte/code unit in the value is ASCII SP (`0x20`)
     or HTAB (`0x09`). Implementations MUST NOT use general Unicode/control
     trimming (`\r`, `\n`, `\v`, `\f`, `U+00A0`, `U+FEFF`, or Unicode
     `White_Space` MUST be treated as non-blank so malformed headers delegate
     and fail closed).
   - **Size bound:** Any `Signature` or `Signature-Input` header value (or
     combined values for that header name) exceeding 16 KiB (`16384` bytes,
     matching [`02-rfc9421-http-message-signatures.md`](02-rfc9421-http-message-signatures.md))
     MUST be treated as non-blank and delegated to `httpVerifier` to fail closed
     without scanning unbounded input.
   - **Repeated / multi-value headers:** When a request carries multiple field
     lines or duplicate case-variant entries for a header name, evaluate each
     entry individually: the header is present iff **any** entry is non-blank
     (or exceeds the size bound). Multiple all-OWS entries (`["", "  "]`) are
     absent; mixed blank + non-blank (`["", "sig1=:AAAA:"]`) is present.
     *(Platform note: Fetch `Headers` merges appended header lines with `", "`
     before callers can observe them; runtimes where `Headers` exposes only the
     comma-joined string treat that string literally.)*
   - **Linear-time scan:** Header OWS checks MUST run in `O(n)` time (no
     backtracking regexes on untrusted header input).
4. **Both absent (or OWS-only):** Do NOT call `httpVerifier`. Emit
   `UNREGISTERED` with `reason = MISSING_HTTP_SIGNATURE`,
   `registrationUrl = REGISTRATION_URL`, `subject` absent, and `cause` absent.
5. **Exactly one present (partial headers, including two-key partial-whitespace
   such as `Signature: "   "` + `Signature-Input: "sig1=..."`):** Delegate to
   `httpVerifier.VerifySignedHttpRequest(request, peerCert)` and propagate its
   error unchanged in both `STRICT` and `OPTIONAL` modes. If a custom
   `httpVerifier` erroneously succeeds without error on partial headers, fail
   closed with a signature/malformed-token error. Partial headers MUST NEVER be
   classified as `UNREGISTERED`.
6. **Both present:** Delegate to
   `httpVerifier.VerifySignedHttpRequest(request, peerCert)`:
   - On success (with non-null `VerifiedDomain`): return `VERIFIED`
     (`allowed: true`) without invoking `onUnregistered`.
   - On `VerificationError(RecordNotFound)` (not caused by cancellation or
     deadline expiration): parse `Signature-Input` using RFC 8941
     `ParseSignatureInput` and `ParseKeyId` (enforcing the 246-octet agent FQDN
     limit and rejecting `#` within the `kid` portion).
     - **Multi-signature, oversized, and unparseable fail-closed rule:** If
       `Signature-Input` exceeds 16 KiB (`16384` bytes), fails RFC 8941
       dictionary parsing, or does not contain **exactly one** signature
       member, fail closed and propagate the underlying error unchanged. This
       prevents a multi-signature request (including one padded past 16 KiB
       when an underlying verifier allows larger combined headers) from
       combining a forged, revoked, or DNSSEC-failed signature with an
       unregistered domain and downgrading to `UNREGISTERED` (`allowed: true`
       in `OPTIONAL` mode).
     - Otherwise (confirmed single signature member): extract `subject` if
       `ParseKeyId` yields a valid normalized agent FQDN (omit `subject`
       otherwise) and emit `UNREGISTERED` with `reason = RECORD_NOT_FOUND`,
       `registrationUrl = REGISTRATION_URL`, and `cause = underlyingError`.
   - On any other error: propagate unchanged in both `STRICT` and `OPTIONAL`
     modes.

### Emitting `UNREGISTERED` & `onUnregistered` Hook Semantics

Whenever `UNREGISTERED` is emitted:

1. Construct an immutable (or freshly copied) `UnregisteredEvent{ subject?,
   reason, registrationUrl: REGISTRATION_URL, mode }`.
2. If `onUnregistered` is configured, invoke it with the event **before**
   returning or throwing:
   - If `onUnregistered` throws or panics, the failure MUST propagate unchanged
     in both `STRICT` and `OPTIONAL` modes (a throwing/panicking hook MUST NEVER
     convert a `STRICT` rejection into an allow or return an `OPTIONAL` allow
     after hook failure).
   - Bindings MUST NOT silently discard async hook results or leave unhandled
     rejections dangling: bindings with async methods MUST either `await` the
     hook before returning/throwing OR reject async/coroutine callables at
     construction with `ArgumentError`.
   - Mutating the event object inside the hook (where the language allows object
     mutation) MUST NOT affect the returned `VerificationOutcome` or
     `UnregisteredError`.
3. In `STRICT` mode: return/throw `UnregisteredError` with `reason`,
   `registrationUrl = REGISTRATION_URL`, `subject` (if known),
   `transient = false`, and underlying `cause` (if any).
4. In `OPTIONAL` mode: return `VerificationOutcome{ status: UNREGISTERED,
   registrationUrl: REGISTRATION_URL, reason, subject?, allowed: true }`.

## Security Considerations

- **No open-redirect or untrusted URL injection:** `REGISTRATION_URL` is a
  compiled-in constant, never read from `_dnsid` TXT records, JWKS/status
  payloads, HTTP headers, or runtime configuration.
- **`OPTIONAL` mode permits anonymous access:** `OPTIONAL` mode is a
  rollout/onboarding admission policy, not authentication or revocation
  enforcement. A revoked or unauthenticated caller can omit `Signature` and
  `Signature-Input` headers (triggering `MISSING_HTTP_SIGNATURE`) or present a
  fabricated signature claiming a domain with no `_dnsid` TXT record (triggering
  `RECORD_NOT_FOUND` before cryptographic verification) and receive
  `UNREGISTERED` (`allowed: true`).
- **Fail-closed on established verification errors:** In `OPTIONAL` mode,
  fail-closed behavior applies to errors actually established during
  verification — partial or malformed headers, multi-signature ambiguity,
  invalid signatures on existing records, revoked/retired or non-active
  statuses when resolved, DNSSEC failures, transient DNS/network/fetch errors,
  transparency-log integrity failures, and context cancellation or deadlines.
- **`UNREGISTERED` scope and unauthenticated `subject`:** `UNREGISTERED`
  indicates only missing HTTP signature evidence or no published `_dnsid` TXT
  record at lookup time; it does not prove absence of a Known account. On an
  `UNREGISTERED` outcome, `UnregisteredError`, or `UnregisteredEvent`, `subject`
  is an unauthenticated claim (normalized to a valid 246-octet agent FQDN
  solely to prevent log injection, or omitted if invalid) and MUST NOT be
  treated as a verified identity.
- **Callers MUST inspect `outcome.status`:** Every non-error
  `VerificationOutcome` returned carries `allowed: true`, including
  unauthenticated `OPTIONAL`-mode outcomes. Relying parties MUST branch on
  `outcome.status` (`VERIFIED` vs. `UNREGISTERED`) rather than assuming
  `allowed: true` implies an authenticated caller.
- **Published evidence vs. caller possession:** `VerifyDomain` verifies
  published DNSid identity evidence for a domain; it does not prove that an
  inbound HTTP caller controls the corresponding private key. Use
  `VerifyHTTPRequest` to authenticate inbound HTTP callers.
- **`onUnregistered` runs on the request critical path:** Because
  `onUnregistered` executes before completion and propagates errors, its
  latency and availability directly affect request handling.
- **No extension-level negative caching, DNS TTLs, and rate limiting:**
  Omitting extension-level negative caching allows newly registered agents to
  verify promptly once published, though upstream DNS negative TTLs still
  govern discovery delay. Relying parties enabling `OPTIONAL` mode, anonymous
  event logging, or caller-controlled domain lookups SHOULD apply service-level
  rate limits to prevent log amplification and DNS lookup floods.
- **No unbounded header scanning:** Pre-inspection bounds header length to
  16 KiB (`16384` bytes) and uses linear-time OWS scanning (`O(n)`).

## Conformance Verification

Conformance vectors live in
[`conformance/known-verifier.json`](conformance/known-verifier.json) across
four groups (`domainCases`, `httpCases`, `sequenceCases`, and
`constructorCases`). Every binding implementing this extension MUST execute all
four vector groups in default CI (without skipping) and assert every expected
field (`status`, `allowed`, `registrationUrl`, `reason`, `subject`, `code`,
`agentState`, `errorCategory`, `transient`, `observerCalls`, and absence of
`UNREGISTERED` fields on `VERIFIED` outcomes).

### Harness Execution & Vendored Sync

`harness/test_known_verifier_vectors.py` validates the canonical fixture
schema and invariants without SDK dependencies. Standalone
`harness/check_known_verifier_sync.py` checks byte-for-byte parity between the
canonical fixture and vendored SDK copies (`DNSID_GO_DIR`, `DNSID_TS_DIR`,
`DNSID_PY_DIR`) outside the base-ref compliance ratchet so future fixture
updates do not deadlock SDK PRs. The vectors are executed natively by each
binding's test suite (see [`implementations/`](implementations/README.md))
rather than via `harness/run.py` SDK adapter ops; compliance CI results in
`report.md` do not execute this product-profile suite directly.

### Required Native-Test Checklist

Because static JSON vectors cannot exercise language-runtime concurrency,
budget enforcement, or live core-SDK wiring, every binding MUST ALSO cover
the following in its native test suite:

1. **Async hook & event-mutation safety:** `onUnregistered` async hooks are
   awaited before returning/throwing (or async callables are rejected with
   `ArgumentError` at construction), and mutating `UnregisteredEvent` inside
   the hook does not affect the returned outcome or error.
2. **Per-invocation `peerCert` / `fl=mtls` forwarding:** `VerifyDomain` and
   `VerifyHTTPRequest` preserve `fl=mtls` enforcement across fallback resolvers
   and cache hits.
3. **Defensive fail-closed on buggy custom adapters:** A custom resolver or
   `httpVerifier` returning null without an error fails closed, and a custom
   `httpVerifier` returning success on partial headers fails closed.
4. **Budget overrun suppression:** When a verification budget or deadline
   expires (including a sync-only adapter invoked from an async wrapper),
   `onUnregistered` MUST NOT fire after expiry.
5. **Concurrent safety:** Parallel verification calls across mixed `VERIFIED`,
   `UNREGISTERED`, and error paths pass under race detection / multi-threaded
   or concurrent async execution.
6. **End-to-end integration & core isolation:** Real core `IdentityManager` +
   RFC 9421 HTTP signature verifier end-to-end tests pass, and core open-source
   packages are verified not to export `REGISTRATION_URL` or `UNREGISTERED`.
7. **Linear-time header scanning:** Large OWS headers (e.g., 50 KiB spaces)
   complete in linear time without regex backtracking.

### Release Gate Prerequisite

Before publishing any SDK release containing this extension, verify that
`https://knownsystems.ai/register` returns HTTP `302` to the live onboarding
destination and ignores untrusted query parameters.
