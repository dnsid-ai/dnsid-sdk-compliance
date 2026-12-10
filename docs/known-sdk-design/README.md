# Known SDK Design Documents

The Known SDK provides Known Foundry identity creation and Known Verify admission
policy on top of the existing open-source DNSid SDKs. These are product APIs of
Known Systems AI, Inc., not DNSid protocol requirements. This directory defines
the external SDK; it does not claim that extraction or publication is complete.

The dependency is one way. Known imports public DNSid SDK APIs and links to their
[design contracts](../sdk-design/README.md). The DNSid SDK design neither imports
Known nor links back to this directory. Product requirements, fixtures, release
gates, and implementation planning live here.

## Document Set

| Document | Scope |
|---|---|
| [01-foundry.md](01-foundry.md) | Create/Active, identity handle, signing control, named registration, proof, issuance, and public readiness. |
| [02-verifier.md](02-verifier.md) | Verify-only wrapper, UNREGISTERED, permanent registration URL, strict/optional admission, and observation. |
| [03-configuration.md](03-configuration.md) | Known-owned configuration, core loader composition, provider/trust wiring, and separate credentials. |
| [04-storage-and-recovery.md](04-storage-and-recovery.md) | Named operation store, locks, durable writes, portable recovery data, and extraction continuity. |
| [05-cli-and-quick-starts.md](05-cli-and-quick-starts.md) | Product CLI ownership, resumable commands, SDK examples, and rollout warnings. |
| [06-security.md](06-security.md) | Product trust assumptions, threats, data flows, credentials, and anonymous admission. |
| [07-server-requirements.md](07-server-requirements.md) | Foundry server assumptions, historical evidence, acceptance gates, and replacement restrictions. |
| [08-open-questions.md](08-open-questions.md) | Product and distribution decisions that remain open. |
| [09-sdk-integration.md](09-sdk-integration.md) | Public dependency boundary, extraction prerequisites, and package/release checks. |
| [conformance/](conformance/README.md) | Product-owned workflow scenarios and Known Verify vectors. |
| [implementations/](implementations/README.md) | Per-binding extraction plans and historical product evidence. |

## Reused DNSid Contracts

Known does not implement another transport, verifier, key provider, signature
format, or log binding. It imports these contracts:

| Contract | Source |
|---|---|
| IdentityManager, IdentityResolver, KeyProvider, signing-pause and rotation recovery | [Core](../sdk-design/01-core-identity-manager.md) |
| RFC 9421 signing, verification, and structured header parsing | [HTTP message signatures](../sdk-design/02-rfc9421-http-message-signatures.md) |
| JWT and JWS helpers used with the returned manager | [JOSE](../sdk-design/03-jose-jwt-jws.md) |
| Protected transport, registry clients, onboarding, and Live/proof wire types | [Transport and registry](../sdk-design/05-transport-and-registry.md) |
| LogRegistry and verified lifecycle history | [Log contracts](../sdk-design/06-log-bindings.md) |
| VerifiedDomain, JWK, status, normalization, and identity-record profiles | [Protocol data types](../sdk-design/07-protocol-data-types.md) |
| Profile helpers used with the returned manager | [OIDC](../sdk-design/09-oidc-federation.md), [Web Bot Auth](../sdk-design/10-web-bot-auth.md) |
| Split issuance, prepared-event validation, exact-byte submission, and log trust | [C2SP binding](../sdk-design/11-c2sp-tlog-binding.md) |
| Load, merge, public factories, and constructor rules | [Configuration loading](../sdk-design/12-configuration-loading.md) |

## Dependency Direction

```text
Known Foundry
  -> Known configuration and recovery store
  -> public DNSid core, registry, transport, log, and provider APIs

Known Verify
  -> public DNSid IdentityResolver and HTTP request verifier
```

Each language's binding imports its corresponding DNSid SDK. Foundry and Verify
share a repository under the [package-boundary rules](09-sdk-integration.md#package-boundaries).
Final repository and package names are [open](08-open-questions.md#distribution-and-extraction).

The existing low-level registry adapters remain in the DNSid SDKs, including
supported v1 onboarding and Live/proof transport. Known adds the named product
workflow, account/name ownership assumptions, durable replay, and readiness policy.
This extraction does not remove ordinary v1/v2 registration or generic managed
issuance/rotation from the open-source SDKs.

## Scope and Compatibility

The Foundry contract retains the existing name/hash rules and recovery schema.
The verifier contract is based on
[compliance PR #80](https://github.com/dnsid-ai/dnsid-sdk-compliance/pull/80).
Moving either product does not change DNSid wire profiles, ordinary registration,
core verification error codes, or counterparty acceptance.

Known Verify accepts a valid DNSid identity under the supplied resolver's policy;
it does not require a Known account or a Foundry-issued identity. `UNREGISTERED`
means missing HTTP-signature evidence or an absent DNSid record, not absence of
a Known customer account. Product registration never becomes protocol authority.

Product CI requirements are in [Known conformance](conformance/README.md).
