# Foundry Storage and Recovery

`FoundryStore` creates, loads, and updates named operations.
`FileFoundryStore(directory)` is the default, at `~/.dnsid/foundry/` when no
directory is given. It keys state by
`(registry URL, organization ID, exact name)`, using digests for paths. The SDK and
CLI share the default location; callers can inject a store. How stored operations
stay reachable after a name is reused is defined with replacement (SR-8).

An exclusive in-process and cross-process lock covers each `Create` or `Active` call.
A competing caller waits for the lock until its deadline, then gets a typed busy
error. Handles release the lock between calls and reload state when they take it
again. A write must not commit after the lock is released.

Files are owner-only and updated atomically and durably. Validate missing, corrupt,
or conflicting state before mutation. Never generate a key to repair state. Document
backup needs and the limits of container-local storage.

### Portable Recovery Document

Stores import and export UTF-8 RFC 8785 JSON. `schemaVersion` is `1`. Reject
duplicate members, invalid Unicode, and unknown versions or phases. Preserve unknown
members on rewrite. Omit optional members until known. Byte strings are unpadded
base64url; timestamps are RFC 3339 UTC.

| Member | Value |
|---|---|
| `schemaVersion`, `phase` | `1`; `creation-pending`, `identity-known`, `proof-pending`, `issuance-accepted`, or `complete`. |
| `registryUrl`, `organizationId`, `name` | Operation key. |
| `registryApi` | `v1`. Absent in records written before `v2` support; read as `v1`. Another value is rejected. |
| `governanceId`, `logTrust` | Resolved expected bindings, using the [DNSid configuration types](../sdk-design/12-configuration-loading.md#loaded-configuration). |
| `keySource`, `currentKeySource` | Non-secret provider reference; current reference after rotation if different. |
| `initialPublicKey`, `currentPublicKey` | Operational JWK from ISSUANCE (or the creation JWK until recovered); current JWK after verified rotation if different. |
| `creationInput` | Frozen Live request fields, including `public_key` used for [replay-key derivation](01-foundry.md#organization-and-creation-replay) ([wire names](../sdk-design/05-transport-and-registry.md#liveagentregistrationinput)). |
| `identityId`, `domain`, `requestId` | Creation facts. |
| `registryStatus`, `signingPaused` | Last observed registry status; `true` after an observed terminal state or key-binding mismatch. |
| `proof` | Exact challenge, signature request, and latest outcome. |
| `publicationConfig`, `oidcIssuerUrl`, `entityPublicKey` | Publication snapshot, issuer, and entity public JWK. |
| `issuance` | Prepared and completed bytes, `entryHash`, submission state ([log binding](../sdk-design/11-c2sp-tlog-binding.md#submission-and-idempotency)), log reference and index, acceptance facts. |

The outer `registryUrl` is required. Older nested `issuance` records may inherit
it when their URL is absent; a missing nested `registryApi` means `v1`. Reject
conflicting bindings.

`proof-pending` lasts until the proof outcome is saved. `identity-known` covers a
saved ID and domain with no unsettled proof, including ISSUANCE preparation and
submission; the `issuance` member records that progress. Each phase requires the
members needed to resume it. Drop proof and issuance bytes
only after their outcome is durably known. Documents never contain private keys or
credentials; the destination reopens the same provider key or a verified successor.

## Package Extraction

Moving the implementation does not change schema version 1, hash-domain strings,
operation keys, or the default `~/.dnsid/foundry/` directory. Read existing public
recovery data without requiring the old product module. Validate it before any
mutation. A package rename must not create a new identity or regenerate a key.

The initial and current provider references retain their existing meaning. Reopen
saved pending or superseded provider state under the
[core recovery contract](../sdk-design/01-core-identity-manager.md#managed-rotation-recovery-contract),
not from changed deployment settings. Import conflicts fail without overwriting
the destination. Private keys and credentials remain outside the document.

See [creation replay](01-foundry.md#organization-and-creation-replay) and
[completed-operation resume](01-foundry.md#completed-operation-resume).
