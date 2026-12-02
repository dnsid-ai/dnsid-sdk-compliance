# Hosted-flow tests: Known Foundry `create()`

`harness/hosted_create.py` checks that the Go, Python, and TypeScript SDKs behave
the same when they call Known Foundry `create(name)` against a registry. It covers
the eight scenarios listed in [Scenarios](#scenarios). They are a subset of the
[Validation Scenarios](sdk-design/13-known-foundry.md#validation-scenarios) in spec 13.
[Not covered](#not-covered) lists the rest.

Run it locally:

```bash
make local-registry    # starts cmd/local-registry in Docker on 127.0.0.1:7755
make hosted-create     # runs the suite and adds its table to report.md
make hosted-create HOSTED_CREATE_ARGS=--emulator   # no local registry or Docker
```

The [`Cross-SDK Compliance`](../.github/workflows/cross-sdk-compliance.yml) workflow
runs `make local-registry`, then `make run c2sp-matrix hosted-create`. It runs on every
pull request, on every push to `main`, on manual dispatch, and daily. It tests against
the SDK `main` branches and the `main` local-registry image. A `FAIL` row therefore
blocks pull requests in this repository, including pull requests that do not touch
the hosted suite.

## How hosted tests differ from protocol tests

| | Protocol tests (`make run`, `make c2sp-matrix`) | Hosted tests (`make hosted-create`) |
|---|---|---|
| Input | Fixture bytes (records, JWKS, C2SP bundles) | Environment configuration and a key store |
| SDK surface | Parsers, verifiers, and generators, called through shims | The public configured facade: Go `foundry.Create`, Python `dnsid.foundry.create`, TypeScript `create` from `@dnsid-ai/foundry` |
| Network | None | Real HTTP from each SDK to a registry |
| Checks | Output for each fixture matches the expected value | The returned outcome and parity across the SDKs; on the emulator, also the requests sent (method, path, `Authorization`, `Idempotency-Key`, body) |

A protocol test proves that the SDKs read the same bytes the same way. A hosted test
proves that the SDKs make the same registry calls, with the same idempotency key,
and return the same typed result.

## Registry

By default the suite uses `cmd/local-registry` from `Identity-Digital/dnsid` at
`--registry-url` (default `http://127.0.0.1:7755`). `make local-registry` runs the
public image `ghcr.io/identity-digital/dnsid-local-registry:main`. Override the image
with `LOCAL_REGISTRY_IMAGE` and the host port with `LOCAL_REGISTRY_PORT`. The report
records the image's source revision. If no registry answers `/health` within 30
seconds, the suite stops with an error. It never reports a pass.

All three SDKs use the same key and name, so they send the same `Idempotency-Key`.
The first SDK creates the identity, and the next two replay that creation. Parity
therefore also checks that same-key callers converge on one identity and domain.
The registry assigns the domain, so its value is not fixed in advance.

Some scenarios need a response that a real registry cannot be made to give on
demand, for example a 404 or 503 from onboarding. These scenarios are marked
`fault=True` and always use the built-in emulator. The emulator is a standard-library
HTTP server in `hosted_create.py`. It serves the two endpoints that `create()` calls,
using the wire contract in spec 05 and spec 13:

- `GET /api/v1/org/onboarding`
- `POST /api/v1/agent` (managed Live registration)

The `--emulator` flag runs every scenario against the emulator. Use it on hosts
without Docker or a local registry.

## Inputs held constant

- Name `billing-agent`. The emulator uses organization
  `11111111-1111-4111-8111-111111111111`. The local registry uses its own organization.
- A fixed Ed25519 key (seed bytes `0x00`–`0x1f`) in the local key-store layout
  `{"active": JWK, "retained": [], "pending": []}`, set through `DNSID_KEY_STORE`.
  All three bindings read this layout.
- The log policy from `fixtures/c2sp-stream-bundle-v1.json`, set through
  `DNSID_LOG_POLICY_FILE`.
- A new, empty `HOME` for each run, so every SDK starts with no saved Foundry state.

The harness derives `registrationKey` itself, using the spec 13 algorithm. A unit
test checks that derivation against the spec vector. On the emulator, each SDK must
send that value as the `Idempotency-Key` header.

## Comparison rules

- Each scenario lists the observations that the spec requires. Each SDK must match them.
- All SDKs must return the same `ok`, `domain`, `registryStatus`, `state`,
  `resumable`, HTTP status, and identity ID. On the emulator, they must also send the
  same create-request bodies. A successful `create()` must return a domain.
- Error category names are compared only where spec 13 names the category
  (`UnsupportedRegistry`, `KEY_MISSING`, `ArgumentError`). The harness removes case
  and punctuation from each SDK's own spelling before it compares. For example,
  `unsupported_registry` and `UnsupportedRegistry` match. A scenario can also rule
  out a category: `governance-not-started` fails if any SDK returns `UnsupportedRegistry`.
- `known_divergence` marks a known difference in one SDK. That row reports
  `DIVERGES (known)`, never `pass`. A failure in any other SDK still fails the
  run. When the SDK starts to match, the row fails until you remove the marker.
  This follows the XFAIL rule in the README.

## Scenarios

| Scenario | Registry | Required result |
|---|---|---|
| `challenge-pending` | local | Returns a handle with the assigned domain; `registryStatus` is `challenge_pending`; `state` is empty. All SDKs get the same domain. |
| `accepted-without-domain` | emulator | Resumable error with the identity ID. |
| `onboarding-not-found` | emulator | `UnsupportedRegistry`, not resumable, no create request. |
| `governance-not-started` | emulator | Resumable not-ready error, not `UnsupportedRegistry`, no create request. |
| `identity-selector-rejected` | local | `DNSID_GOVERNANCE_ID` set gives `ArgumentError` before any registry call. |
| `key-store-missing` | local | `DNSID_KEY_STORE` names a file that does not exist: `KEY_MISSING`, no create request. |
| `onboarding-unavailable` | emulator | 503 is kept, resumable, one onboarding request. |
| `live-unavailable` | emulator | 503 is kept, resumable, one create request. |

`key-store-missing` replaces a test of a provider with no keys. Spec 12 makes the
key-store file format binding-defined, so no single file means "no keys" to every
binding. For example, `{"active": null}` gives `KEY_MISSING` in Python, a parse
failure in Go, and a `TypeError` in TypeScript.

## Not covered

These spec 13 Validation Scenarios concern `create()` but have no scenario yet:

- Configuration from a file and from code. The suite uses only environment configuration.
- Invalid provider or algorithm.
- Wrong organization: a saved or configured organization ID that differs from onboarding.
- An empty provider passed in code. The file format is binding-defined (see above).

The cases that need `Active()`, proof, issuance, replicas with different keys, or a
restart need more registry endpoints. The suite does not cover them yet.
