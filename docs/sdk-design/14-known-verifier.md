# Known Verifier Extension

> **Product profile.** Known Verifier is a Known Systems AI, Inc. product
> extension built over the open-source DNSid verifier. It adds an
> `UNREGISTERED` outcome carrying a permanent `knownsystems.ai` registration URL
> and configurable gate modes (`optional` and `strict`). It is **not** part of
> the DNSid protocol; the open-source verifier remains unchanged and reports
> only standard protocol outcomes (`RecordNotFound`, etc.).

Shared language-agnostic SDK design for the Known verifier wrapper.
Owner: [E10](https://github.com/Identity-Digital/known-foundry/issues/10)
(sub-issues [#83](https://github.com/Identity-Digital/known-foundry/issues/83)–[#87](https://github.com/Identity-Digital/known-foundry/issues/87)).
It builds on [core verification](01-core-identity-manager.md) and
[RFC 9421 HTTP message signatures](02-rfc9421-http-message-signatures.md).
It does not modify protocol wire rules, `_dnsid` record parsing, cryptographic
verification, or open-source error classifications.

Shared conformance vectors live in
[`conformance/known-verifier.json`](conformance/known-verifier.json).
Remaining open questions are tracked in
[08](08-open-questions.md#known-verifier-extension).

---

## Scope and Ownership

| Owner | Responsibility |
|---|---|
| Known Verifier SDK wrapper (E10) | Result classification (`VERIFIED` / `UNREGISTERED` / failure), permanent registration URL constant, `optional` and `strict` gate modes, observer/logging hook, zero modification to core OSS verifier |
| Open-source DNSid SDK | DNS TXT lookup (`RecordNotFound` vs. `DNSResolution`), DNSSEC policy, record parsing, signature verification, JWKS/status/tlog verification, HTTP signature parsing and verification |
| Server verifier (`cmd/verifier` & `POST /api/v1/verify`) | Projecting Known verifier `UNREGISTERED` + registration URL into the public verification API response |
| `knownsystems.ai` edge & onboarding surface | Hosting the permanent 302 redirect at `https://knownsystems.ai/register` and the developer onboarding destination |

### Explicitly Out of Scope (Per D10)

The following are **not** part of this release and must not be added by this wrapper:
- An always-on HTTP response header naming the issuer.
- Signed discovery metadata for the registration pointer.
- A machine-readable pointer format intended for autonomous agent self-enrollment.

---

## Module Placement and Dependency Direction

For the Known Foundry milestone, each binding ships the Known verifier in its own
**verify-only** subpackage/workspace package inside the existing SDK repository,
separate from E5's Foundry creation module ([13](13-known-foundry.md)). Moving
these packages into a standalone Known SDK happens after Foundry without changing
their public contract.

- **Go:** `github.com/dnsid-ai/dnsid-go/knownverify` (always compiled; no `dnsid_foundry` build tag)
- **TypeScript:** `@dnsid-ai/known-verify` (`packages/known-verify`; portable/browser-capable)
- **Python:** `dnsid.known_verify` (`dnsid/known_verify/`)

Dependency rules:
- **One-way dependency:** Known Verifier imports only the open-source verification interfaces (`IdentityResolver` and, for HTTP request verification, the HTTP signature verifier). Core DNSid, protocol packages, configuration loading, and open-source profiles **never** import Known Verifier, and core packages MUST NOT re-export Known Verifier symbols.
- **No creation/registry dependencies:** Known Verifier MUST NOT import registry clients, key-provisioning/KMS modules, or E5 Foundry recovery stores. Applications that only verify identities must not pull in creation-side dependencies.
- **Byte-identical OSS verifier:** Implementing this spec requires zero edits to the open-source `VerifyDomain` or `VerifyHTTPRequest` code paths.

---

## Permanent Registration URL

```
CONST REGISTRATION_URL = "https://knownsystems.ai/register"
```

### Invariants

1. **Compiled-in immutable constant:** `REGISTRATION_URL` is a fixed HTTPS constant compiled into the Known Verifier module. It MUST NOT be derived from DNS TXT records, HTTP headers, error messages, or any untrusted caller input.
2. **No runtime override in production constructors:** Production constructors MUST NOT accept an arbitrary `registrationUrl` override option (mitigating phishing and open-redirect substitution). Callers that want no URL or custom handling use the open-source verifier directly.
3. **Permanent redirect semantics (infrastructure contract):** The `knownsystems.ai` edge MUST answer `GET`/`HEAD` to `REGISTRATION_URL` with an HTTP **302 Found** (never `301` or `308`) to the current onboarding destination, and MUST ignore or reject arbitrary redirect query parameters (no open redirect).

---

## Public Contract

Names are language-neutral; each binding uses its native naming, error, context/cancellation, and async conventions.

### Types

```
ENUM GateMode
  STRICT    // Reject UNREGISTERED callers (default)
  OPTIONAL  // Log/observe UNREGISTERED callers and allow the request to proceed
END

ENUM VerifierStatus
  VERIFIED      // Open-source verifier succeeded
  UNREGISTERED  // No DNSid identity exists for the caller/domain
END

ENUM UnregisteredReason
  RECORD_NOT_FOUND        // _dnsid TXT lookup returned NXDOMAIN or NODATA
  MISSING_HTTP_SIGNATURE  // Inbound HTTP request carried neither Signature nor Signature-Input
END

TYPE UnregisteredEvent
  subject?: string        // Normalized domain when known; absent for unsigned HTTP requests
  reason: UnregisteredReason
  registrationUrl: string // Always REGISTRATION_URL
  mode: GateMode
END

TYPE KnownVerifierConfig
  mode: GateMode = STRICT                              // Default: STRICT (fail-closed)
  onUnregistered?: (event: UnregisteredEvent) -> void  // Optional observer/log hook
END

TYPE VerificationOutcome
  status: VerifierStatus
  verifiedDomain?: VerifiedDomain  // Present iff status == VERIFIED
  registrationUrl?: string         // Present iff status == UNREGISTERED; always REGISTRATION_URL
  reason?: UnregisteredReason      // Present iff status == UNREGISTERED
  allowed: bool                    // true when VERIFIED, OR when UNREGISTERED under OPTIONAL mode
END

ERROR UnregisteredError
  subject?: string
  reason: UnregisteredReason
  registrationUrl: string          // Always REGISTRATION_URL
  transient: false                 // Always non-transient; later registration may succeed
END
```

### Configuration Ownership

Per [Shared Profile Contracts](README.md#profile-configuration-ownership):
- The constructor MUST validate `mode` (rejecting unknown values with `ArgumentError`; omitting `mode` defaults to `STRICT`) and independently snapshot `KnownVerifierConfig` before any verification call.
- Mutating a caller-supplied config object after construction MUST NOT alter an existing verifier's gate mode or hook.
- A nil/missing underlying `IdentityResolver` MUST fail fast with `ArgumentError`. Calling `VerifyHTTPRequest` without a configured HTTP request verifier MUST fail fast with `ArgumentError`.

### Methods

```
INTERFACE KnownVerifier
  // Domain verification wrapper
  VerifyDomain(domain: string, peerCert?: TLSCertificate) -> VerificationOutcome | Error

  // Inbound HTTP request verification wrapper
  VerifyHTTPRequest(request: HTTPRequest) -> VerificationOutcome | Error
END
```

Bindings with separate synchronous and asynchronous verifier APIs (such as Python) expose matching sync and async methods (`verify_domain` / `async_verify_domain`, `verify_http_request` / `async_verify_http_request`) with identical classification and gate semantics.

#### Return-Value vs. Error Behavior by Gate Mode

| Outcome | `GateMode.STRICT` (default) | `GateMode.OPTIONAL` |
|---|---|---|
| Open-source verifier succeeds | Returns `VerificationOutcome{status: VERIFIED, verifiedDomain, allowed: true}` | Returns `VerificationOutcome{status: VERIFIED, verifiedDomain, allowed: true}` |
| `UNREGISTERED` (`RecordNotFound` or unsigned HTTP request) | Invokes `onUnregistered` (if configured), then returns/throws typed **`UnregisteredError`** carrying `registrationUrl` (`REGISTRATION_URL`), `reason`, and `subject` | Invokes `onUnregistered` (if configured), then returns `VerificationOutcome{status: UNREGISTERED, registrationUrl: REGISTRATION_URL, reason, allowed: true}` |
| Any other `VerificationError` (DNS/network error, DNSSEC failure, malformed record/signature, bad signature, revoked/retired, log failure, policy denial, etc.) | Propagates the underlying open-source error **unchanged** (never wrapped as `UnregisteredError`) | Propagates the underlying open-source error **unchanged** (never logged-and-passed) |
| `ArgumentError` (invalid/empty domain, nil request) | Propagates `ArgumentError` unchanged | Propagates `ArgumentError` unchanged |

`STRICT` returns/throws a typed `UnregisteredError` rather than a non-error
struct with `allowed: false` so that standard error-checked callers (`if err != nil`
/ `try-catch`) fail closed by default while still getting direct typed access to
`registrationUrl`, `reason`, and `subject`.

---

## Classification Rules (Strict Non-Conflation)

A broken lookup or failed verification **must never masquerade as `UNREGISTERED`**.

### Domain Verification (`VerifyDomain`)

The wrapper delegates directly to `resolver.VerifyDomain(domain, peerCert)` and inspects only the returned error's machine-readable `VerificationCode`:

| Open-Source Result / `VerificationCode` | Wrapper Classification | Rationale |
|---|---|---|
| Success (`VerifiedDomain`) | `VERIFIED` | Standard protocol verification passed |
| `RecordNotFound` (`record_not_found` / `RecordNotFound` / `RECORD_NOT_FOUND`) | **`UNREGISTERED`** (`reason = RECORD_NOT_FOUND`) | Authoritative NXDOMAIN or NOERROR/NODATA after DNSSEC policy succeeded |
| `DNSResolution` (`dns_resolution` / `DNSResolution` / `DNS_RESOLUTION`) | **Error (propagate unchanged)** | Timeout, SERVFAIL, network failure, or untyped resolver error — infrastructure failure, **never** `UNREGISTERED` |
| `DNSSECFailed` | **Error (propagate unchanged)** | Cryptographic DNS validation failure or required DNSSEC absent — security failure, **never** `UNREGISTERED` |
| `RecordInvalid` | **Error (propagate unchanged)** | Domain published a malformed or duplicate `_dnsid` TXT record — misconfigured, not unregistered |
| `SignatureInvalid`, `KeyNotFound`, `JWKSUnavailable`, `TLSError`, `HTTPError`, `KeyAgeExceeded`, `FetchPolicyDenied` | **Error (propagate unchanged)** | Identity record exists; key, fetch, or signature verification failed |
| `StatusNotActive`, `StatusUnavailable`, `TerminalState` (`REVOKED` / `RETIRED`) | **Error (propagate unchanged)** | Identity exists or terminated — revoked/retired agents are **never** treated as `UNREGISTERED` |
| `LogError` and all lifecycle log codes (`CHAIN_CONTINUITY`, `KEY_CONTINUITY`, `DUPLICATE_ISSUANCE`, `INVALID_EVIDENCE`, `INCOMPLETE_STREAM`, `INVALID_MIGRATION`, `LOG_ROLLBACK`, `LOG_FORK`, `LOG_INCONSISTENT`, `CHECKPOINT_STORE_ERROR`) | **Error (propagate unchanged)** | Transparency log verification failure |
| `CounterpartyNotAccepted` | **Error (propagate unchanged)** | Valid DNSid rejected by relying party's `trustedEntities` policy |
| `DeadlineExceeded` / context cancellation / unknown error | **Error (propagate unchanged)** | Verification did not complete |
| `ArgumentError` | **Error (propagate unchanged)** | Invalid caller input |

### Subject Normalization on `UNREGISTERED` Domain Checks

When `VerifyDomain(domain)` produces `UNREGISTERED` (`reason = RECORD_NOT_FOUND`),
the wrapper sets `subject` to the normalized domain (`NormalizeFQDN(domain)` when
valid, otherwise trimmed input). If `resolver.VerifyDomain` rejects malformed
domain input with `ArgumentError`, the wrapper propagates `ArgumentError` unchanged.

### Inbound HTTP Request Verification (`VerifyHTTPRequest`)

Because the open-source HTTP signature verifiers classify missing
`Signature`/`Signature-Input` headers under malformed-header codes
(`MalformedToken` in Go, `RecordInvalid` in TypeScript and Python), the wrapper
inspects header presence **before** delegating to the open-source HTTP verifier:

1. Validate non-nil request and configured HTTP verifier (otherwise propagate `ArgumentError`).
2. Read the `Signature` and `Signature-Input` HTTP header values (case-insensitive, trimmed of HTTP linear whitespace — spaces and tabs).
3. **Both headers completely absent (or empty/whitespace-only):**
   - Do **not** invoke the open-source HTTP verifier.
   - Classify as **`UNREGISTERED`** with `reason = MISSING_HTTP_SIGNATURE` and `subject` absent/empty.
   - Apply the configured `GateMode` (`STRICT` → `UnregisteredError`; `OPTIONAL` → `VerificationOutcome{status: UNREGISTERED, allowed: true}` after `onUnregistered`).
4. **Only one header present (partial/broken headers):**
   - Delegate directly to the open-source HTTP verifier and propagate its malformed-header error unchanged. Partial signature headers are **never** `UNREGISTERED`.
5. **Both headers present:**
   - Delegate directly to the open-source HTTP verifier.
   - If it succeeds → `VERIFIED`.
   - If it fails with `VerificationCode.RecordNotFound` (the signed request named a domain whose `_dnsid` TXT lookup returned NXDOMAIN/NODATA) → classify as **`UNREGISTERED`** with `reason = RECORD_NOT_FOUND` (and `subject` set to the normalized claimed domain if safely extractable from a single valid `Signature-Input` `keyid` without trusting unverified claims for authorization) and apply `GateMode`.
   - If it fails with **any other error** (malformed headers, expired timestamp, bad signature, unknown `kid`, `DNSResolution`, `DNSSECFailed`, `StatusNotActive`, `TerminalState`, etc.) → propagate unchanged in **both** `STRICT` and `OPTIONAL` modes.

### Non-Caching Invariant

- The Known Verifier wrapper MUST NOT introduce a negative cache for `UNREGISTERED` results.
- The open-source SDK ensures `RecordNotFound` does not populate the identity cache. Preserving this guarantees that once an operator visits `REGISTRATION_URL`, registers an agent, and DNS propagates, subsequent verification on the same verifier instance succeeds immediately without waiting out a stale wrapper cache.

### Observer Hook (`onUnregistered`) Safety

- `onUnregistered` is invoked synchronously before returning/throwing on an `UNREGISTERED` outcome.
- If `onUnregistered` throws or panics, the wrapper MUST NOT convert a `STRICT` rejection into an allow; it must never return `allowed: true` in `STRICT` mode.
- The wrapper MUST NOT log raw request headers (such as `Authorization`, `Cookie`, or `Proxy-Authorization`) or request bodies.

---

## Security Considerations

- **Phishing and open-redirect resistance:** Because `REGISTRATION_URL` is a compiled-in constant pointing to `https://knownsystems.ai/register`, a malicious DNS responder or inbound caller cannot inject an attacker-controlled URL into verifier responses or logs. The `knownsystems.ai` 302 redirect MUST NOT reflect user-supplied redirect targets.
- **No fail-open on attack traffic in `OPTIONAL` mode:** `OPTIONAL` mode is strictly a rollout gate for callers with **no** identity. Forged signatures, tampered or partial headers, expired tokens, revoked/retired identities, and DNSSEC failures MUST still fail closed in `OPTIONAL` mode so gradual adoption never weakens verification for already-identified agents.
- **No DNS-downgrade spoofing:** A network attacker who drops DNS packets or induces SERVFAIL produces `DNSResolution` (transient error), never `UNREGISTERED`. Under `OPTIONAL` mode, DNS outages do not silently downgrade signed agents to `UNREGISTERED` pass-through.

---

## Validation Scenarios & Conformance Checklist

Shared vectors are encoded in
[`conformance/known-verifier.json`](conformance/known-verifier.json). Every
binding (Go, TypeScript, Python) MUST pass identical behavioral assertions
covering every row below:

| # | Input / Condition | Mode | Required Outcome |
|---|---|---|---|
| 1 | Valid domain (`VerifyDomain` succeeds) | `STRICT` / `OPTIONAL` | `VERIFIED`, `allowed = true`, `verifiedDomain` preserved unchanged, `registrationUrl` absent, `onUnregistered` NOT called |
| 2 | Domain with NXDOMAIN (`RecordNotFound`) | `STRICT` | `UnregisteredError` (`reason = RECORD_NOT_FOUND`, `registrationUrl = REGISTRATION_URL`, `transient = false`), `onUnregistered` called once |
| 3 | Domain with NODATA (`RecordNotFound`) | `STRICT` | `UnregisteredError` (`reason = RECORD_NOT_FOUND`, `registrationUrl = REGISTRATION_URL`, `transient = false`), `onUnregistered` called once |
| 4 | Domain with NXDOMAIN / NODATA (`RecordNotFound`) | `OPTIONAL` | `VerificationOutcome{status: UNREGISTERED, reason: RECORD_NOT_FOUND, registrationUrl: REGISTRATION_URL, allowed: true}`, `onUnregistered` called once |
| 5 | DNS timeout / SERVFAIL / network error (`DNSResolution`) | `STRICT` & `OPTIONAL` | Underlying `DNSResolution` error propagated unchanged; **NOT** `UNREGISTERED`; `onUnregistered` NOT called; `registrationUrl` absent |
| 6 | DNSSEC failure (`DNSSECFailed`), including on NXDOMAIN under `required` mode | `STRICT` & `OPTIONAL` | Underlying `DNSSECFailed` error propagated unchanged; **NOT** `UNREGISTERED`; `onUnregistered` NOT called |
| 7 | Malformed or duplicate `_dnsid` TXT (`RecordInvalid`) | `STRICT` & `OPTIONAL` | Underlying `RecordInvalid` error propagated unchanged; **NOT** `UNREGISTERED` |
| 8 | Invalid signature (`SignatureInvalid`), stale key (`KeyAgeExceeded`), log error (`LogError`), policy denial (`CounterpartyNotAccepted`) | `STRICT` & `OPTIONAL` | Underlying error propagated unchanged; **NOT** `UNREGISTERED`; **NOT** passed in `OPTIONAL` mode |
| 9 | Revoked or retired agent (`StatusNotActive` / `TerminalState`) | `STRICT` & `OPTIONAL` | Underlying error with `agentState` preserved unchanged; **NOT** `UNREGISTERED`; **NOT** passed in `OPTIONAL` mode |
| 10 | Invalid/empty domain (`ArgumentError`) | `STRICT` & `OPTIONAL` | `ArgumentError` propagated unchanged |
| 11 | Domain initially `RecordNotFound`, then publishes valid `_dnsid` | `STRICT` / `OPTIONAL` | First call → `UNREGISTERED`; second call on same verifier instance → `VERIFIED` (proves no negative caching) |
| 12 | Caller mutates config object after construction (`OPTIONAL` ↔ `STRICT`) | `STRICT` / `OPTIONAL` | Existing verifier retains snapshotted mode from construction |
| 13 | HTTP request with neither `Signature` nor `Signature-Input` | `STRICT` | `UnregisteredError` (`reason = MISSING_HTTP_SIGNATURE`, `registrationUrl = REGISTRATION_URL`), `onUnregistered` called |
| 14 | HTTP request with neither `Signature` nor `Signature-Input` | `OPTIONAL` | `VerificationOutcome{status: UNREGISTERED, reason: MISSING_HTTP_SIGNATURE, registrationUrl: REGISTRATION_URL, allowed: true}`, `onUnregistered` called |
| 15 | HTTP request with `Signature` only or `Signature-Input` only, or malformed header syntax | `STRICT` & `OPTIONAL` | Underlying malformed-header error propagated unchanged; **NOT** `UNREGISTERED`; **NOT** passed in `OPTIONAL` mode |
| 16 | Signed HTTP request whose claimed domain returns `RecordNotFound` | `STRICT` / `OPTIONAL` | `UNREGISTERED` (`reason = RECORD_NOT_FOUND`, `registrationUrl = REGISTRATION_URL`) handled per `mode` |
| 17 | Signed HTTP request whose claimed domain returns `DNSResolution` or invalid signature | `STRICT` & `OPTIONAL` | Underlying error propagated unchanged; **NOT** `UNREGISTERED`; **NOT** passed in `OPTIONAL` mode |
| 18 | Invalid `mode`, nil resolver, or `VerifyHTTPRequest` without HTTP verifier | — | `ArgumentError` before any network call |

### Implementation Acceptance Checklist

- [ ] Core OSS verifier files across `dnsid-go`, `dnsid-ts`, and `dnsid-py` remain byte-identical.
- [ ] Go, TypeScript, and Python bindings pass all 18 scenarios in `conformance/known-verifier.json`.
- [ ] Core packages do not import or re-export Known Verifier, and Known Verifier does not import registry/creation/KMS packages.
- [ ] `https://knownsystems.ai/register` 302 redirect is live and verified non-open-redirect before SDK release.
