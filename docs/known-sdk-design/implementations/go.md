# Go Known SDK Implementation Plan

No external Known artifact has been reviewed here. The historical records below
were moved from the DNSid tracker without rerunning tests or inspecting a new SDK
revision. Their `Implemented` and `Partial` labels describe the old in-repository
contract only, not compliance with this external-package design.

## Historical Baseline

| Field | Value |
|---|---|
| SDK repository | [dnsid-go](https://github.com/dnsid-ai/dnsid-go) |
| SDK commit | `7a0f3f34b0a0ede47620caaa1b9f523df7466804` |
| SDK package version | `v0.48.0` |
| dnsid design docs commit | `a3e81f0f0deb4379324aa5fa05b2aa3f34c3f937` (`docs/registry-compatibility`, before this tracker update) |
| Analysis date | 2026-11-24 |

## Extraction Plan

Use a separate Go module. Remove SDK internal imports from signing and JSON validation; verify the released public replacements before selecting the dependency version.

The draft verifier implementation is [dnsid-go#195](https://github.com/dnsid-ai/dnsid-go/pull/195). It is a source for extraction,
not evidence of a released external Known package. Review against
[public SDK integration](../09-sdk-integration.md) and execute the
[Known conformance suite](../conformance/README.md) before updating status.

| Requirement | Status |
|---|---|
| Independently installable Known artifacts using supported public DNSid releases | TBD |
| Known-owned configuration and no reverse imports/re-exports | TBD |
| Verifier-only dependency isolation, vectors, and required native checks | TBD |
| Recovery-document and default-directory continuity after extraction | TBD |
| Supported server revision and hosted Foundry acceptance | TBD |

## Historical Foundry Coverage

| Design Item | Design Link | Evidence | Notes |
| --- | --- | --- | --- |
| Separate module, facade and handle | [Foundry: Separate module, facade and handle](../01-foundry.md#module-placement) | Implemented: `github.com/dnsid-ai/dnsid-go/foundry`, `foundry.Create(ctx, name)`, `Client.Create` and handle (`foundry/foundry.go:1`, `:145`, `:219`). | Requires `dnsid_foundry` build tag; not default-build availability. Core/registry/loaders do not import it. |
| Exact names and deterministic replay keys | [Foundry: Exact names and deterministic replay keys](../01-foundry.md#name-normalization) | Implemented: exact Unicode scalar/UTF-8 validation and JCS/SHA-256/base64url keys (`foundry/json.go:21`, `:28`, `:43`, `:54`). | Native vectors: `testdata/foundry/registration-vectors.json:1`; no trimming or normalization. |
| Configuration, explicit trust and credential isolation | [Foundry: Configuration, explicit trust and credential isolation](../01-foundry.md#configuration-and-trust) | Implemented: reject ordinary identity selectors, snapshot config, require explicit trust, separate registry credential and public fetches (`foundry/foundry.go:60`, `:101`; `foundry/log_trust.go:30`; `foundry/active.go:130`). | Foundry is an Identity Digital product profile, not protocol authority. |
| Onboarding, organization and governance bindings | [Foundry: Onboarding, organization and governance bindings](../01-foundry.md#server-compatibility-and-enablement) | Implemented: unsupported versus resumable not-ready, exact account ID, normalized GI, verified proof/gate/delegation and saved bindings (`foundry/foundry.go:390`, `:441`). | Absent GI is not ready, not UnsupportedRegistry. |
| Existing key only and durable creation intent | [Foundry: Existing key only and durable creation intent](../01-foundry.md#durable-setup) | Implemented: open saved provider references, KEY_MISSING, validate public key, persist intent before create (`foundry/foundry.go:273`, `:305`, `:329`; `foundry/signing.go:97`, `:134`). | No key provisioning, generated repair key, fallback or entity private-key loading. |
| Named Live creation and unresolved replay | [Foundry: Named Live creation and unresolved replay](../01-foundry.md#organization-and-creation-replay) | Implemented: frozen Live request, exact request ID, saved ID/domain, validated challenge, replay until domain known then authenticated reads (`foundry/foundry.go:329`, `:355`; `foundry/proof.go:19`, `:47`). | Permanent replay and same-key replica convergence still depend on server gates. |
| Exact proof persistence and expiry recovery | [Foundry: Exact proof persistence and expiry recovery](../01-foundry.md#durable-setup) | Implemented: exact decoded bytes, verify/sign/save proof before submission, expired reissue and used-challenge reconciliation (`foundry/proof.go:79`, `:96`, `:120`, `:145`). | Same operation and key; cancellation retains progress. |
| Verified ISSUANCE countersignature and exact-byte retry | [Foundry: Verified ISSUANCE countersignature and exact-byte retry](../01-foundry.md#durable-setup) | Implemented: shared coordinator, durable adapters and completed-entry verification (`foundry/active.go:166`, `:424`, `:499`; `log/c2sptlog/managed_issuance.go:255`, `:310`; `log/c2sptlog/prepared.go:369`). | No regenerated completed bytes on retry; all signatures checked before completed-byte persistence. |
| Rejected/READY ISSUANCE and competing-replica recovery | [Foundry: Rejected/READY ISSUANCE and competing-replica recovery](../01-foundry.md#issuance-recovery) | Implemented: recover after rejection or READY without saved issuance, verify original/current key continuity, never attach winner receipt to losing bytes (`foundry/active.go:166`, `:261`, `:286`, `:315`). | Empty/lagging history remains resumable; `foundry/issuance_recovery_test.go:1`. |
| Fresh public readiness and logged ACTIVE evidence | [Foundry: Fresh public readiness and logged ACTIVE evidence](../01-foundry.md#durable-setup) | Implemented: entity key from ek, fresh local verification, exact identity/key/log bindings, status and VerifyLogEvidence before durable completion (`foundry/active.go:63`, `:564`). | READY alone is not ACTIVE; application acceptance policy is unchanged. |
| Shared handle/profile signing pause | [Foundry: Shared handle/profile signing pause](../01-foundry.md#signing) | Implemented: stable normal manager after real publication and shared signing controller (`foundry/foundry.go:197`, `:210`, `:727`; `foundry/signing.go:44`, `:76`, `:83`). | No placeholders, new signature format or background task. Direct provider access bypasses the guard by design. |
| Completed restart and authorized successor binding | [Foundry: Completed restart and authorized successor binding](../01-foundry.md#completed-operation-resume) | Implemented: offline restart checks saved current binding; Active may authorize a changed provider through fresh signed ku and lifecycle evidence (`foundry/foundry.go:365`, `:486`, `:626`; `foundry/active.go:615`, `:658`). | Core rotation limitations remain separate. |
| Registry outcomes and retained name ownership | [Foundry: Registry outcomes and retained name ownership](../01-foundry.md#registry-states) | Implemented: workflow/terminal outcomes stop setup; unsafe observations persist pause (`foundry/foundry.go:568`, `:679`). | Unknown states never become ready; no name release or terminal replacement. |
| Default durable store and exclusive locks | [Foundry: Default durable store and exclusive locks](../04-storage-and-recovery.md) | Implemented on reviewed platform: digest-keyed default directory, lease-serialized saves, process locks, owner-only atomic fsync writes (`foundry/store.go:42`, `:59`, `:133`, `:297`; `foundry/lock_unix.go:38`, `:46`). | Tagged native/race tests passed on macOS; no cross-platform or destructive crash validation. |
| Portable recovery document | [Foundry: Portable recovery document](../04-storage-and-recovery.md#portable-recovery-document) | Implemented: strict schema/phase/Unicode/duplicates, public-only bindings, base64url, JCS and unknown preservation (`foundry/document.go:86`, `:155`, `:181`, `:210`; `foundry/json.go:162`, `:221`). | Cross-binding recovery-document import/export was not executed. |
| Finite deadlines and structured errors | [Foundry: Finite deadlines and structured errors](../01-foundry.md#retry-deadlines-and-errors) | Implemented: whole-call contexts, bounded polling/provider guards and typed phase/facts/status/code/resumability (`foundry/timing.go:15`, `:27`; `foundry/signing.go:170`; `foundry/errors.go:29`; `foundry/foundry.go:532`). | Non-cancellable providers still need their own finite timeout. |
| Server release gate, CLI and shared hosted acceptance | [Foundry: Server release gate, CLI and shared hosted acceptance](../conformance/README.md#foundry-implementation-acceptance-checklist) | Partial: build-gated source and native fake-registry recovery scenarios (`foundry/foundry.go:1`; `foundry/foundry_test.go:1`, `foundry/recovery_test.go:1`). | No released supported server revision, shared hosted daily run, or external CLI create/rerun/retire validation established. |


### Historical Configuration Coupling

| Design Item | Design Link | Evidence | Notes |
|---|---|---|---|
| Foundry data schema and composition | [Known: Loaded Configuration](../03-configuration.md#loaded-configuration), [Known: Foundry Composition](../03-configuration.md#foundry-composition) | Implemented: loader-owned FoundryConfig, file member/type checks and per-field merge (`config/config.go:34`, `:67`, `:305`; `config/deployment.go:21`), consumed only by Foundry (`foundry/foundry.go:60`, `:145`). | No Foundry environment aliases, ordinary identity selectors or implicit entity-acceptance policy; explicit config does not reread environment. |

### Historical Product Findings

- **Partial — Foundry acceptance:** implementation is build-gated (`foundry/foundry.go:1`). Native tests do not establish permanent server replay, hosted daily scenarios, supported server revision, external CLI or portable cross-binding recovery.
- Foundry's local filesystem/race paths passed on macOS. Other platforms, destructive crashes and shared/container storage were not validated.
