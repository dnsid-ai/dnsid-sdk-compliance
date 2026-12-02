# Hosted-flow tests: Known Foundry `create()`

`harness/hosted_create.py` checks that the Go, Python, and TypeScript SDKs behave
the same when they call Known Foundry `create(name)` against a registry. It covers
the `create()` rows of the
[Validation Scenarios](sdk-design/13-known-foundry.md#validation-scenarios) in spec 13.

Run it with `make hosted-create`. The daily
[`Cross-SDK Compliance`](../.github/workflows/cross-sdk-compliance.yml) workflow runs
it after `make run c2sp-matrix` and adds its table to `report.md` and the job summary.

## How hosted tests differ from protocol tests

| | Protocol tests (`make run`, `make c2sp-matrix`) | Hosted tests (`make hosted-create`) |
|---|---|---|
| Input | Fixture bytes (records, JWKS, C2SP bundles) | Environment configuration and a key store |
| SDK surface | Parsers, verifiers, and generators, called through shims | The public configured facade: Go `foundry.Create`, Python `dnsid.foundry.create`, TypeScript `create` from `@dnsid-ai/foundry` |
| Network | None | Real HTTP from each SDK to a registry |
| Checks | Output for each fixture matches the expected value | The requests sent (method, path, `Authorization`, `Idempotency-Key`, body), the returned outcome, and parity across the SDKs |

A protocol test proves that the SDKs read the same bytes the same way. A hosted test
proves that the SDKs make the same registry calls, in the same order, with the same
idempotency key, and return the same typed result.

## Registry

The suite starts a small emulator for each SDK run. The emulator is a standard-library
HTTP server in `hosted_create.py`. It serves the two endpoints that `create()` calls,
using the wire contract in spec 05 and spec 13:

- `GET /api/v1/org/onboarding`
- `POST /api/v1/agent` (managed Live registration)

`cmd/local-registry` from `Identity-Digital/dnsid` cannot be the default target yet.
It does not configure either endpoint:

- onboarding returns `503 SERVICE_UNAVAILABLE` ("onboarding not configured")
- Live returns `503 LIVE_UNAVAILABLE` ("live provisioning is not configured")

The emulator scenarios `onboarding-unavailable` and `live-unavailable` copy those
responses. To run the SDK drivers against a real registry and compare the outcomes:

```bash
local-registry serve --listen 127.0.0.1:7755 &   # or: dnsid local up
.venv/bin/python harness/hosted_create.py --registry-url http://127.0.0.1:7755
```

When the local registry serves onboarding and Live, change the workflow to run the
scenarios against it.

## Inputs held constant

- Name `billing-agent`, organization `11111111-1111-4111-8111-111111111111`.
- A fixed Ed25519 key (seed bytes `0x00`–`0x1f`) in the shared local key-store format
  `{"active": JWK, "retained": [], "pending": []}`, set through `DNSID_KEY_STORE`.
- The log policy from `fixtures/c2sp-stream-bundle-v1.json`, set through
  `DNSID_LOG_POLICY_FILE`.
- A new, empty `HOME` for each run, so every SDK starts with no saved Foundry state.

The harness derives `registrationKey` itself, using the spec 13 algorithm. A unit
test checks that derivation against the spec vector. Each SDK must send that value
as the `Idempotency-Key` header.

## Comparison rules

- Each scenario lists the observations that the spec requires. Each SDK must match them.
- All SDKs must return the same `ok`, `domain`, `registryStatus`, `state`,
  `resumable`, HTTP status, and identity ID. They must also send the same
  create-request bodies.
- Error category names are compared only where spec 13 names the category
  (`UnsupportedRegistry`, `KEY_MISSING`, `ArgumentError`). The harness removes case
  and punctuation from each SDK's own spelling before it compares. For example,
  `unsupported_registry` and `UnsupportedRegistry` match.
- `known_divergence` marks a known difference in one SDK. That row reports
  `DIVERGES (known)`, never `pass`. A failure in any other SDK still fails the
  run. When the SDK starts to match, the row fails until you remove the marker.
  This follows the XFAIL rule in the README.

## Scenarios

| Scenario | Required result |
|---|---|
| `challenge-pending` | Returns a handle with the domain taken from the challenge transcript; `registryStatus` is `challenge_pending`; `state` is empty. |
| `accepted-without-domain` | Resumable error with the identity ID. |
| `onboarding-not-found` | `UnsupportedRegistry`, not resumable, no create request. |
| `governance-not-started` | Resumable not-ready error, no create request. |
| `identity-selector-rejected` | `DNSID_GOVERNANCE_ID` set gives `ArgumentError` before any registry call. |
| `empty-provider` | `KEY_MISSING`, no create request. |
| `onboarding-unavailable` | 503 is kept, resumable, one onboarding request. |
| `live-unavailable` | 503 is kept, resumable, one create request. |

The cases that need `Active()`, proof, issuance, replicas, or restart need more
emulated endpoints. The suite does not cover them yet.
