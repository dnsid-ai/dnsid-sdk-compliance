# Public SDK Integration and Extraction

Known depends on public, released DNSid SDK packages. A package move is not
complete while it needs an SDK checkout, source-tree import, internal module,
patched dependency, or copied protocol verifier. The contracts below identify
what each Known binding needs from its existing DNSid binding.

## Public Dependency Surface

| Use | Existing DNSid contract |
|---|---|
| Domain verification and fresh public readiness | [IdentityResolver, IdentityManager, VerifyLogEvidence](../sdk-design/01-core-identity-manager.md) |
| Per-call peer evidence and bounded verification | [Shared resolution and resource budgets](../sdk-design/README.md#verification-resource-budgets) |
| Signature presence, structured headers, and request authentication | [RFC 9421 helpers](../sdk-design/02-rfc9421-http-message-signatures.md) |
| Existing operational keys and shared application signer | [KeyProvider and managed rotation](../sdk-design/01-core-identity-manager.md#managed-rotation-recovery-contract) |
| Registry, account discovery, Live/proof, and typed errors | [RegistryClient](../sdk-design/05-transport-and-registry.md#registryclient) |
| Exact-byte issuance and verified accepted history | [Split issuance and submission](../sdk-design/11-c2sp-tlog-binding.md#split-issuance-flow) |
| Core configuration projection and existing-key/log-trust construction | [LoadDocument, Merge, and factories](../sdk-design/12-configuration-loading.md) |

Use the narrowest public package that supplies the contract. IdentityManager,
VerifiedDomain, VerificationError, and KeyProvider retain their existing type
identity. Do not wrap and rename generic APIs as Known equivalents. Known adds
only its product handle, config, store, outcomes, and product errors.

Reuse existing public operations first, including budget helpers or native
context/options and error types. For each binding, record the exact operation
that remains unavailable and expose only the needed existing helper, factory,
or document parser. Release that export before the dependent Known package.
No common helper layer, plugin mechanism, or verification/transport redesign is
required.

## Source Boundaries to Remove

These observations identify extraction work, not a complete implementation review.
The source locations are relative to the existing language repositories and must
be checked again against the commits chosen for extraction.

| Binding | Existing coupling | Required result |
|---|---|---|
| Go | Foundry signing/JSON helpers import `internal/cryptoutil`, `internal/joseutil`, and `internal/jsonutil`. | Use public SDK verification/canonicalization helpers or platform primitives without copying protocol logic; an external Go module builds without internal imports. |
| TypeScript | Foundry imports `../../sdk/src/config-loading.ts`. | Consume published exports for existing-key, trust, and config validation; package builds and packed consumers resolve no workspace source paths. |
| Python | Foundry imports private config, budget, normalization, manager, and registry helpers; the draft verifier uses private normalization and budget modules. | Use public APIs with the same validation, error, and deadline behavior; wheel/sdist consumers need no private imports or source checkout. |
| All | Core loaders own `FoundryConfig` and parse/merge `foundry`. | Known owns the type, parsing, and composition; core loaders reject product fields. |
| Python | Generic `UnsupportedRegistry` inherits from `FoundryError`. | Generic registry errors remain in DNSid without a product error base; Known owns workflow facts and preserves generic causes. |

The signing controller remains in Known and implements the existing public
KeyProvider/signing-pause contract. It must gate both the handle and the manager
used by profile helpers. Extraction must not introduce a bypass through a second
manager or lose pending rotation recovery.

## Package Boundaries

Each language publishes independently versioned Known bindings that declare
supported DNSid dependency ranges. Known Verify must be independently importable
without importing Known Foundry or requiring optional cloud-provider dependencies.
A shared Known entry point must not eagerly import Foundry. The main DNSid SDK
may aggregate registry APIs and provider modules; importing those existing exports
does not require a main-SDK package split.

Known Verify must not construct registry-write clients or key providers, read
Foundry configuration, credentials, or stores, or perform creation/registration
calls. Foundry constructs only the selected provider; an injected provider
suppresses resolution of the displaced provider's optional package.

Package names, Go module paths, and Python import roots remain unset until the
[distribution decisions](08-open-questions.md#distribution-and-extraction) close.
Examples use language-neutral names rather than claiming a package exists.
Source-only modules, build tags, and private workspace packages are not evidence
of independently installable releases.

No compatibility facade in an open-source SDK re-exports Known. Update consumers
and product examples to import the new distribution directly. Preserve public
recovery data and replay keys under [04](04-storage-and-recovery.md#package-extraction);
a package rename must not be interpreted as a new setup operation.

## Acceptance and Release

Before release, each binding must demonstrate:

1. A clean consumer installs the published/packed Known artifact and supported
   DNSid artifacts without sibling checkouts, workspace aliases, or private imports.
2. A verifier-only consumer meets the package-boundary rules above. The Known
   wrapper makes no credential/environment reads or product network calls on import.
3. [Known Verify conformance](conformance/README.md#known-verify-vectors) passes
   against real public SDK wiring.
4. [Foundry scenarios](conformance/README.md#foundry-workflow-scenarios) cover every
   persistence boundary, replica race, exact-byte recovery, signing gate, and
   supported server revision. Historical source tests do not establish hosted support.
5. Existing recovery documents resume after extraction without new keys, new
   domains, changed derivations, discarded terminal observations, or a changed
   default state directory.
6. Core DNSid packages neither import/re-export Known nor expose product config,
   `UNREGISTERED`, or the registration URL. Core verification behavior is unchanged.

Known release records include its revision, exact DNSid dependency revisions,
artifact versions, supported server revision, native/platform results, and any
remaining product limitations. Core conformance metadata is not rewritten to
report product-suite results. Missing prerequisites remain failures or explicit
unvalidated gates, never a passing release check.
