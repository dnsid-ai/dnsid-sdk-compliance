# Python Known SDK Implementation Plan

No external Known artifact has been reviewed here. The historical records below
were moved from the DNSid tracker without rerunning tests or inspecting a new SDK
revision. Their `Implemented` and `Partial` labels describe the old in-repository
contract only, not compliance with this external-package design.

## Historical Baseline

| Field | Value |
|---|---|
| SDK repository | [dnsid-py](https://github.com/dnsid-ai/dnsid-py) |
| SDK commit | `a91d81474e413dadbe0479188b855cae2dce6b7a` |
| SDK package version | `0.36.0` |
| dnsid design docs commit | `a3e81f0f0deb4379324aa5fa05b2aa3f34c3f937` (`docs/registry-compatibility`, before this tracker update) |
| Analysis date | 2026-11-24 |

## Extraction Plan

Publish a separate distribution/import surface. Remove private SDK helper imports, decouple the generic registry error base, and test both wheel and sdist consumers without a source checkout.

The draft verifier implementation is [dnsid-py#166](https://github.com/dnsid-ai/dnsid-py/pull/166). It is a source for extraction,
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
| Separate module, facade and handle | [Foundry: Separate module, facade and handle](../01-foundry.md#module-placement) | Implemented: source-only `dnsid.foundry.create(name)` and handle (`dnsid/foundry/__init__.py:1`; `dnsid/foundry/_workflow.py:113`, `:243`). | Excluded from wheel/sdist (`pyproject.toml:70`, `:74`); no reverse core/registry/loader dependency. |
| Exact names and deterministic replay keys | [Foundry: Exact names and deterministic replay keys](../01-foundry.md#name-normalization) | Implemented: exact Unicode scalar validation and JCS/SHA-256/base64url keys (`dnsid/foundry/store.py:39`, `:53`, `:65`, `:70`). | Native name/hash vectors run in `tests/test_foundry.py:1`. |
| Configuration, explicit trust and credential isolation | [Foundry: Configuration, explicit trust and credential isolation](../01-foundry.md#configuration-and-trust) | Implemented: explicit/environment composition, selector rejection, provider validation, explicit trust and separate credentials/public manager (`dnsid/foundry/_workflow.py:113`, `:640`, `:891`). | Foundry expectations do not become counterparty acceptance or core identity. |
| Onboarding, organization and governance bindings | [Foundry: Onboarding, organization and governance bindings](../01-foundry.md#server-compatibility-and-enablement) | Implemented: unsupported endpoint/contract versus resumable absent GI, exact account and normalized GI expectations (`dnsid/foundry/_workflow.py:685`, `:730`). | Verified GI/gate/delegation required before mutation. |
| Existing key only and durable creation intent | [Foundry: Existing key only and durable creation intent](../01-foundry.md#durable-setup) | Implemented: open-only provider, KEY_MISSING, Live Ed25519 and saved public/provider intent (`dnsid/foundry/_workflow.py:146`, `:149`, `:657`, `:744`). | No provisioning, fallback or generated repair key. |
| Named Live creation and unresolved replay | [Foundry: Named Live creation and unresolved replay](../01-foundry.md#organization-and-creation-replay) | Implemented: frozen named Live request, deterministic header key, exact request/identity/domain validation, ID retention and unresolved replay (`dnsid/foundry/_workflow.py:170`, `:225`). | Ordinary registration replay is unchanged; permanent server replay is not established by mocks. |
| Exact proof persistence and expiry recovery | [Foundry: Exact proof persistence and expiry recovery](../01-foundry.md#durable-setup) | Implemented: exact proof persistence, same request/key, expired reissue and used-challenge reconciliation (`dnsid/foundry/_workflow.py:391`). | No background task or cancellation of the server identity. |
| Verified ISSUANCE countersignature and exact-byte retry | [Foundry: Verified ISSUANCE countersignature and exact-byte retry](../01-foundry.md#durable-setup) | Implemented: shared durable begin/resume/complete coordinator and adapters (`dnsid/c2sp_tlog/managed_issuance.py:121`, `:145`, `:186`, `:276`, `:327`; `dnsid/foundry/_issuance.py:36`, `:71`). | entry_bytes verifies all signatures before completed-byte persistence; failed countersigning preserves preparation. |
| Rejected/READY ISSUANCE and competing-replica recovery | [Foundry: Rejected/READY ISSUANCE and competing-replica recovery](../01-foundry.md#issuance-recovery) | Implemented: rejected/READY history recovery, verified accepted bytes and earlier genesis/current-key continuity (`dnsid/foundry/_workflow.py:469`, `:940`). | Winner acceptance is not assigned to losing bytes; post-rotation replica cases `tests/test_foundry.py:1069`. |
| Fresh public readiness and logged ACTIVE evidence | [Foundry: Fresh public readiness and logged ACTIVE evidence](../01-foundry.md#durable-setup) | Implemented: entity JWKS from ekUrl, fresh publication, exact identity/key/log checks, status and logged ACTIVE before save/enable (`dnsid/foundry/_workflow.py:319`, `:329`, `:923`, `:1021`). | READY alone is not ACTIVE; application acceptance is unchanged. |
| Shared handle/profile signing pause | [Foundry: Shared handle/profile signing pause](../01-foundry.md#signing) | Implemented: real-publication manager and shared ApplicationSigner (`dnsid/foundry/_workflow.py:257`, `:273`, `:277`; `dnsid/foundry/_signing.py:32`). | No placeholders or new signature format; direct provider access bypasses this guard by design. |
| Completed restart and authorized successor binding | [Foundry: Completed restart and authorized successor binding](../01-foundry.md#completed-operation-resume) | Partial: saved-current-key offline restart and durable terminal/mismatch pause (`dnsid/foundry/_workflow.py:261`, `:744`, `:817`). | Active rejects a provider differing from saved currentPublicKey before fresh verification (`:308`); it cannot itself accept a verified successor unless saved state was updated externally. |
| Registry outcomes and retained name ownership | [Foundry: Registry outcomes and retained name ownership](../01-foundry.md#registry-states) | Implemented: workflow/terminal outcomes retain names; unknown states never ready (`dnsid/foundry/_workflow.py:313`, `:1051`). | No automatic ERROR restart or terminal replacement. |
| Default durable store and exclusive locks | [Foundry: Default durable store and exclusive locks](../04-storage-and-recovery.md) | Implemented on reviewed POSIX path: default digest paths, owner-only files, process locks, atomic file/directory fsync and lock-owned access (`dnsid/foundry/store.py:261`, `:280`, `:344`, `:406`). | macOS native tests passed; Windows ACL/directory durability and destructive crash behavior not established. |
| Portable recovery document | [Foundry: Portable recovery document](../04-storage-and-recovery.md#portable-recovery-document) | Implemented: schema/phase/Unicode/duplicate validation, canonical export, base64url, unknown preservation and conflicting-import rejection (`dnsid/foundry/store.py:76`, `:90`, `:376`, `:383`). | Cross-binding recovery-document import/export was not executed. |
| Finite deadlines and structured errors | [Foundry: Finite deadlines and structured errors](../01-foundry.md#retry-deadlines-and-errors) | Implemented: whole-call budget, provider guards, bounded polling and typed facts/status/code/resumability (`dnsid/foundry/_workflow.py:137`, `:299`, `:1065`; `dnsid/foundry/_signing.py:19`; `dnsid/foundry/errors.py:10`). | Non-cooperative cloud calls retain their own native timeout. |
| Server release gate, CLI and shared hosted acceptance | [Foundry: Server release gate, CLI and shared hosted acceptance](../conformance/README.md#foundry-implementation-acceptance-checklist) | Partial: native source tests pass; distribution excludes Foundry (`pyproject.toml:70`, `:74`; `tests/test_foundry_config.py:1`). | No released supported server revision, shared hosted daily run, or external CLI create/rerun/retire validation established. |


### Historical Configuration Coupling

| Design Item | Design Link | Evidence | Notes |
|---|---|---|---|
| Foundry data schema and composition | [Known: Loaded Configuration](../03-configuration.md#loaded-configuration), [Known: Foundry Composition](../03-configuration.md#foundry-composition) | Implemented: loader-owned FoundryConfig, partial file schema and merge (`dnsid/config_loading.py:98`, `:245`, `:447`); Foundry consumes merged config (`dnsid/foundry/_workflow.py:113`, `:640`). | No Foundry environment aliases or ordinary identity selectors; credentials and trust remain separate. |

### Historical Product Findings

- **Partial — Foundry successor reconciliation:** Active rejects a changed provider against saved currentPublicKey before public verification (`dnsid/foundry/_workflow.py:308`, `:744`). A verified successor cannot be adopted there unless saved state was updated externally.
- **Partial — Foundry release/hosted acceptance:** wheel/sdist exclude Foundry (`pyproject.toml:70`, `:74`). Native source tests do not establish a supported released server, permanent replay, shared hosted daily scenarios, external CLI or cross-binding recovery.
- Store tests ran on macOS. Windows ACL/directory durability, destructive crashes and container/shared storage were not established.
