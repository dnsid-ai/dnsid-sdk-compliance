# TypeScript Known SDK Implementation Plan

No external Known artifact has been reviewed here. The historical records below
were moved from the DNSid tracker without rerunning tests or inspecting a new SDK
revision. Their `Implemented` and `Partial` labels describe the old in-repository
contract only, not compliance with this external-package design.

## Historical Baseline

| Field | Value |
|---|---|
| SDK repository | [dnsid-ts](https://github.com/dnsid-ai/dnsid-ts) |
| SDK commit | `47b362310f4ebea04d4b4a7514e780e2c1f21708` |
| SDK package version | `0.37.0` |
| dnsid design docs commit | `a3e81f0f0deb4379324aa5fa05b2aa3f34c3f937` (`docs/registry-compatibility`, before this tracker update) |
| Analysis date | 2026-11-24 |

## Extraction Plan

Publish separate Foundry and Verify entry points/packages with no eager creation imports. Replace the relative config-loading source import with published exports and test packed consumers.

The draft verifier implementation is [dnsid-ts#193](https://github.com/dnsid-ai/dnsid-ts/pull/193). It is a source for extraction,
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
| Separate module, facade and handle | [Foundry: Separate module, facade and handle](../01-foundry.md#module-placement) | Implemented: private `@dnsid-ai/foundry`, `create(name)` and handle (`packages/foundry/src/index.ts:66`, `:141`; `packages/foundry/package.json:5`). | Source package is not a published product release; no reverse core/registry/loader dependency. |
| Exact names and deterministic replay keys | [Foundry: Exact names and deterministic replay keys](../01-foundry.md#name-normalization) | Implemented: Unicode scalar validation and JCS/SHA-256/base64url derivation (`packages/foundry/src/store.ts:58`, `:65`, `:70`). | Native vectors: `test/vectors/foundry-registration.json:1`; no normalization. |
| Configuration, explicit trust and credential isolation | [Foundry: Configuration, explicit trust and credential isolation](../01-foundry.md#configuration-and-trust) | Implemented: merged-config composition, selector rejection, explicit trust and separate bounded registry/public transports (`packages/foundry/src/index.ts:66`, `:447`, `:507`). | Explicit config is not overridden by environment rereads. |
| Onboarding, organization and governance bindings | [Foundry: Onboarding, organization and governance bindings](../01-foundry.md#server-compatibility-and-enablement) | Implemented: unsupported versus resumable not-ready, configured/saved account and normalized GI checks (`packages/foundry/src/index.ts:540`, `:564`). | Verified GI, literal gate authorization and verified entity delegation required. |
| Existing key only and durable creation intent | [Foundry: Existing key only and durable creation intent](../01-foundry.md#durable-setup) | Implemented: provider open/validation, KEY_MISSING, Ed25519 and save-before-mutation (`packages/foundry/src/index.ts:88`, `:460`, `:569`). | No provisioning, fallback or generated repair key. |
| Named Live creation and unresolved replay | [Foundry: Named Live creation and unresolved replay](../01-foundry.md#organization-and-creation-replay) | Implemented: frozen named Live input, deterministic header key, exact request-ID/domain/challenge validation and unresolved replay (`packages/foundry/src/index.ts:103`, `:603`, `:607`). | Server permanent replay and account isolation remain separate acceptance gates. |
| Exact proof persistence and expiry recovery | [Foundry: Exact proof persistence and expiry recovery](../01-foundry.md#durable-setup) | Implemented: exact challenge bytes, saved proof, expiry/reissue and used-challenge reconciliation (`packages/foundry/src/index.ts:277`). | Same operation/key retained; cancellation does not cancel the identity. |
| Verified ISSUANCE countersignature and exact-byte retry | [Foundry: Verified ISSUANCE countersignature and exact-byte retry](../01-foundry.md#durable-setup) | Implemented: coordinator and durable adapters reverify complete signatures before persistence (`packages/foundry/src/index.ts:346`, `:362`, `:412`; `packages/sdk/src/managed-issuance.ts:144`, `:201`; `packages/log-c2sp-tlog/src/writer.ts:209`). | Unknown outcomes retry identical bytes and key. |
| Rejected/READY ISSUANCE and competing-replica recovery | [Foundry: Rejected/READY ISSUANCE and competing-replica recovery](../01-foundry.md#issuance-recovery) | Implemented: accepted-history recovery after rejection/READY, original/current key continuity and separate winner acceptance (`packages/foundry/src/index.ts:314`, `:346`, `:401`). | Empty/lagging history is resumable; `test/foundry-issuance-recovery.test.ts:1`. |
| Fresh public readiness and logged ACTIVE evidence | [Foundry: Fresh public readiness and logged ACTIVE evidence](../01-foundry.md#durable-setup) | Implemented: entity JWKS from ekUrl, isolated fresh publication/identity/key/log checks, logged ACTIVE and save-before-enable (`packages/foundry/src/index.ts:189`, `:211`, `:647`). | READY alone is not ACTIVE; application acceptance is unchanged. |
| Shared handle/profile signing pause | [Foundry: Shared handle/profile signing pause](../01-foundry.md#signing) | Implemented: stable manager after publication and one application signer for handle/profiles (`packages/foundry/src/index.ts:160`, `:170`, `:429`). | Direct provider access is outside this guard. |
| Completed restart and authorized successor binding | [Foundry: Completed restart and authorized successor binding](../01-foundry.md#completed-operation-resume) | Partial: offline restart checks saved current key and unsafe observations persist pause (`packages/foundry/src/index.ts:98`, `:99`, `:237`, `:590`). | Active rejects a provider differing from saved currentPublicKey before fresh verification (`:187`); it cannot itself accept a verified successor unless saved state was updated externally. |
| Registry outcomes and retained name ownership | [Foundry: Registry outcomes and retained name ownership](../01-foundry.md#registry-states) | Implemented: distinct workflow/terminal outcomes, unknown states never ready (`packages/foundry/src/index.ts:258`, `:624`). | No name release, automatic ERROR restart or terminal replacement. |
| Default durable store and exclusive locks | [Foundry: Default durable store and exclusive locks](../04-storage-and-recovery.md) | Implemented on reviewed platform: digest paths, default directory, exclusive lock directories, owner-only atomic fsync saves and pending-write drain (`packages/foundry/src/store.ts:191`, `:199`, `:251`, `:329`). | PID lock recovery assumes one host/PID namespace (`:322`); shared storage needs an injected store. |
| Portable recovery document | [Foundry: Portable recovery document](../04-storage-and-recovery.md#portable-recovery-document) | Implemented: strict schema/phase/Unicode/duplicates, canonical export, base64url, import conflict and unknown preservation (`packages/foundry/src/store.ts:102`, `:176`, `:275`, `:283`). | Cross-binding recovery-document import/export was not executed. |
| Finite deadlines and structured errors | [Foundry: Finite deadlines and structured errors](../01-foundry.md#retry-deadlines-and-errors) | Implemented: Deadline, provider guards, bounded retry and typed phase/facts/status/code/resumability (`packages/foundry/src/errors.ts:1`; `packages/foundry/src/index.ts:580`, `:665`, `:675`). | Native transport calls must also have finite timeouts. |
| Server release gate, CLI and shared hosted acceptance | [Foundry: Server release gate, CLI and shared hosted acceptance](../conformance/README.md#foundry-implementation-acceptance-checklist) | Partial: private package with native store/workflow/recovery tests (`packages/foundry/package.json:5`; `test/foundry.test.ts:1`, `test/foundry-store.test.ts:1`). | No released supported server revision, shared hosted daily run, or external CLI create/rerun/retire validation established. |


### Historical Configuration Coupling

| Design Item | Design Link | Evidence | Notes |
|---|---|---|---|
| Foundry data schema and composition | [Known: Loaded Configuration](../03-configuration.md#loaded-configuration), [Known: Foundry Composition](../03-configuration.md#foundry-composition) | Implemented: loader-owned FoundryConfig, partial file fields and merge (`packages/sdk/src/config-loading.ts:66`, `:176`, `:329`); Foundry consumes merged config without environment override (`packages/foundry/src/index.ts:66`, `:447`). | No Foundry environment aliases or ordinary identity selectors; trust/credentials remain separate. |

### Historical Product Findings

- **Partial — Foundry successor reconciliation:** Active compares the selected provider to saved currentPublicKey before fresh public verification (`packages/foundry/src/index.ts:187`, `:590`). A successor authorized by fresh lifecycle evidence cannot be adopted there unless saved state was updated externally.
- **Partial — Foundry release/hosted acceptance:** the package is private (`packages/foundry/package.json:5`). Native tests do not establish permanent server replay, a supported server release, shared hosted daily scenarios, external CLI or cross-binding recovery.
- Local store dead-lock recovery uses PID liveness on one host/PID namespace (`packages/foundry/src/store.ts:322`); inject a store for shared storage.
