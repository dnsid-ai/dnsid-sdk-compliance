# Known SDK Conformance

This directory owns product acceptance, separate from
[DNSid protocol conformance](../../sdk-design/conformance/README.md).
The open-source DNSid harness, adapters, and reports do not load or gate these
checks. Passing DNSid checks alone is not a Known product pass.

## Known Verify Vectors

[known-verifier.json](known-verifier.json) contains the fixture from
[compliance PR #80](https://github.com/dnsid-ai/dnsid-sdk-compliance/pull/80),
revision `33a28b4bbee11f5fd58f10349299069dc2c9b4a4`. Only its relative `spec`
link changes on import. It refers to the [Known Verify contract](../02-verifier.md).

| Group | Cases | Scope |
|---|---|---|
| `domainCases` | 29 | Verified, missing record, all other errors, peer/budget behavior, and hooks. |
| `httpCases` | 21 | Unsigned/partial/malformed/repeated headers, OWS, 16 KiB boundary, multiple signatures, and cancellation. |
| `sequenceCases` | 1 | Register-and-retry behavior without an extension negative cache. |
| `constructorCases` | 3 | Invalid mode, missing resolver, and missing HTTP verifier. |

Every Known binding must execute all four groups (54 cases) in default native CI
without skipping. Assert every expected field (`status`, `allowed`,
`registrationUrl`, `reason`, `subject`, `code`, `agentState`, `errorCategory`,
`transient`, `observerCalls`), error propagation, and required field absence,
including no `UNREGISTERED` fields on `VERIFIED` outcomes. A fixture validator is
not an implementation test. Known CI must validate schema/group invariants,
unique IDs, fixed URL and classification rules, resolve the spec link, and compare
vendored binding copies byte-for-byte with the canonical fixture.

The [native-test checklist](../02-verifier.md#required-native-test-checklist)
covers runtime behavior that static vectors cannot prove and is also required.
Before release, verify the permanent URL's HTTP 302 redirect and resistance to
untrusted redirect parameters. Do not perform registration from a verifier test.

## Foundry Workflow Scenarios

Known bindings share these hosted scenarios against the supported registry or
emulator in Known CI. The open-source DNSid daily workflow does not own them.
Server persistence proof stays in [server acceptance](../07-server-requirements.md#acceptance-checks).

| Case | Required result |
|---|---|
| Name and hash vectors | Same bytes across bindings; no normalization. |
| Configuration from file, environment, code; invalid provider or algorithm | Same bindings; fail before mutation; no fallback. |
| Configuration contains `dnsid.identity` (for example `DNSID_GOVERNANCE_ID` in the environment) | `ArgumentError` before any registry call. |
| Wrong organization or onboarding not ready, including absent `gi` or `governance_domain` | Fail before create; not ready is resumable, not `UnsupportedRegistry`. |
| Registry without the onboarding endpoint | `UnsupportedRegistry`; no mutation. |
| Empty provider | `KEY_MISSING`; no key generated or selected; no registry mutation. |
| Same-key replicas, with and without saved state | One identity, one ISSUANCE. |
| Different-key replicas | One wins; others get `KEY_MISMATCH` with known facts. |
| Caller exits after `Create` | Signing paused; next call resumes. |
| Proof expiry, lost responses, replay-cache expiry | Same operation; no new domain or key. |
| `ERROR`, `REJECTED`, `CANCELLED`, terminal, unknown states | Correct typed outcome; no name release or replacement. |
| Competing valid countersignatures; invalid then valid local countersignature | Losing bytes rejected; winner recovered; an invalid local signature is never persisted or submitted, and the next attempt countersigns the same prepared bytes. |
| Interruption at each phase | Same-bytes recovery; no recreation. |
| `READY` without public `ACTIVE`; wrong GI, key, or log | Bounded wait or failure; signing paused. |
| Restart of a `complete` operation; rotated or superseded key | Signing enabled only for the verified current key; no reissuance. |
| Replica without saved state after rotation, using the current key | Existing identity; earlier ISSUANCE recovered, none prepared; frozen creation key, requestId, and replay keys unchanged by recovery; signing only after the current key matches signed `ku` through verified rotation history. |
| Profile helper through `IdentityManager()` before `Active` | `SigningPaused`, from `IdentityManager()` before publication configuration is saved, otherwise from signing. |
| CLI create, rerun, retire | Same results as the SDK; no secrets in output. |

### Foundry Implementation Acceptance Checklist

- [ ] Shared scenario inputs and expected observations for the table above.
- [ ] Every binding passes the same scenarios; API spelling may differ, behavior
  may not. Per-binding status is in the implementation trackers.
- [ ] CLI runs the same scenarios through the same facade.
- [ ] Scenarios run in the Known daily workflow with SDK and server revisions recorded.
  Missing adapters or prerequisites never report a pass.

## Extraction Acceptance

Run the [public SDK integration checks](../09-sdk-integration.md#acceptance-and-release)
and check that design links point only from Known to DNSid.
The Known repository owns the fixture validator and native suite; this design
split adds neither to the open-source harness.
