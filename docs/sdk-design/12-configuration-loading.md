# Configuration Loading

This document defines how SDK configuration reaches a constructor from
sources other than code: environment variables, a deployment file, and a
DNSid CLI identity directory. It owns the environment variable schema, the
merge rule, and the contract for convenience constructors. It does not change
protocol wire behavior or the types defined in
[01](01-core-identity-manager.md#initialization),
[05](05-transport-and-registry.md), and [11](11-c2sp-tlog-binding.md).

## Principle

**Loaders parse; constructors default.**

A loader returns a partial configuration containing only the fields that are
present in its source. A loader MUST NOT default, derive, infer, or fabricate a
value, and MUST NOT read a second source to fill a gap in the first. Defaults
and validation are applied exactly once, by the constructor of the owning type
(`IdentityManager`, `RegistryClient`, log-trust factories, profile verifiers).

Consequences:

- Missing required fields stay absent. Construction then fails with
  `ArgumentError` naming the field. No placeholder value (such as a no-op log
  reference) may be substituted to satisfy a required field.
- Empty or whitespace-only source values are treated as absent, so the
  constructor default applies. A loader MUST NOT pass an empty string, zero, or
  empty list in place of an omitted field, because the constructor treats
  explicit empty values as meaningful
  ([01: Configuration Ownership and Loading](01-core-identity-manager.md#configuration-ownership-and-loading)).
- Defaults documented in 01, 02, 03, 05, 09, 10, and 11 are constructor
  defaults. They follow one presence rule: `DefaultIfMissing` from
  [03](03-jose-jwt-jws.md#profile-configuration) tests presence, not
  truthiness. A loader never applies them.
- Constructors MUST NOT read environment variables or files.

## Loaded Configuration

Every source produces the same partial shape:

```
TYPE LoadedConfig
  dnsid?: DnsidConfig               // partial; sections and fields present only when sourced
  logTrust?: LogTrust               // atomic section, see below
  registry?: RegistryConfig         // partial
  foundry?: FoundryConfig           // partial Known Foundry expectations (13); not core identity or acceptance
  keySource?: KeySource
END

TYPE FoundryConfig                 // consumed only by Known Foundry create (13)
  organizationId?: string           // expected registry account ID
  governanceId?: string             // expected governance domain (gi)
END

TYPE LogTrust
  discovery?: boolean               // true trusts the authenticated lr's advertised HTTPS profile (11: Advertised-Log Trust)
  managed?: boolean                 // true selects the embedded managed catalog (11: DNSid-Managed Trust)
  profiles?: []object               // trust profile documents (11: Trust Profiles, Trust Profile Catalogs)
  policyDocument?: bytes            // trusted tlog-policy document (11: Verification Convenience Factory)
  policyUrl?: string                // explicit trust-policy URL (11: Verification Convenience Factory)
END

TYPE KeySource
  provider?: file | aws-kms | google-kms | azure-key-vault
  keyRef?: string                   // stable existing operational key reference
  settings?: object                // provider-specific non-secret settings
  cliDirectory?: string             // DNSid CLI identity directory (01: Initialization from DNSid CLI Configuration)
  entityKeyPath?: string            // accountable-entity key file; CLI loader resolves a relative entity_key_path against the directory of the config.json that carries it
  keyStorePath?: string             // binding-defined local key store file
END
```

`LogTrust` MUST contain exactly one variant when `Construct` uses it; zero or
more than one fails with `ArgumentError`. The one permitted combination is
`managed: true` with `profiles`, which adds caller profiles to the managed
catalog. `discovery: true` is a separate variant and MUST NOT be combined with
any other trust member. Check deployment-file member presence before applying
native defaults. A present but blank `policyUrl` is invalid, not omitted.
`discovery: false`, `managed: false`, and an empty
`profiles` list are rejected with `ArgumentError`; omit the field instead.
When the caller supplies `deps.logRegistry`, `logTrust` is not inspected. `logTrust` is atomic under
merge: a later source that sets any variant replaces the whole section.

`dnsid.identity` is present only when the source supplies at least one identity
field. A source that supplies no identity field yields a verification-only
configuration.

`cliDirectory` takes precedence over `keyStorePath` when both are supplied, as
under `dnsid local run`. These file inputs cannot combine with cloud selection or
`keyRef`. `entityKeyPath` independently supplies an entity provider;
Foundry create does not load an entity private key.

### Operational Key Source Selection

- Missing `provider` selects `file` in the factory. Both default and explicit
  file selection MUST warn that local keys are unsuitable for production and
  point to cloud configuration. Key files remain separate from recovery data.
- `keyRef` opens an existing key; cloud factories require it. References must
  resolve the same signing key across restarts; unexplained alias/version changes
  fail binding checks. `Construct` opens existing keys only, never generates.
- Factories validate provider settings, authentication configuration, and supported
  algorithms before opening a key or registration. Settings include non-secret region,
  project/location, vault URL, or credential references; credentials come from
  ambient chains or referenced sources, never raw secrets/private JWKs in the file.
- Foundry create uses the provider's signing key. If `ListKeyIds()` is empty,
  `Create` returns `KEY_MISSING`; it never generates, provisions, or selects a key.
  A binding conflict is a typed error, never a reason to generate.
- Injected `keyProvider` wins; displaced source settings/packages are not resolved.
  Otherwise an unavailable provider returns `ArgumentError` naming the provider
  and install/build remedy before discovery or mutations, without file fallback.
  Names select known factories, not arbitrary module paths. Native loading is
  defined in [Key-Provider Packages](../key-provider-packages.md).

Changing configuration does not import a local private key or replace an established
signer. Local-to-cloud transition requires explicit authorized
[key rotation](01-core-identity-manager.md#operational-key-rotation) using the old provider.
Before enabling application signing for an established identity, the setup/recovery
boundary MUST validate the opened provider's `SigningKey()` against the saved
binding or a successor authorized by fresh verified lifecycle evidence. Foundry
create owns this check under [13](13-known-foundry.md#completed-operation-resume);
callers using low-level
construction own the equivalent check. `Construct` only opens/wires dependencies;
it does not establish identity continuity. Missing or conflicting evidence fails
closed. First setup instead persists the initial public binding before registration.

A successful local provider open, including reference-only restart with local
Active signing eligibility, does not establish identity continuity or authorize
application signing for an established identity. The setup/recovery boundary
returns a binding error for configuration-only signer replacement, including
when the selected key conflicts with an existing verified `ku` publication.
Initial unpublished identity setup remains allowed under the
[ordered initial setup](01-core-identity-manager.md#publication-and-issuance).
Saved provider state and managed-rotation recovery bindings remain authoritative.
These rules do not specify a universal startup publication-discovery algorithm,
a policy for absent or unreachable publication evidence, or whether the
application or SDK establishes initial-versus-existing identity and publication
binding; they do not permit configuration-only signer replacement.

These unspecified startup discovery, evidence, and ownership points are tracked
as an [open question in 08](08-open-questions.md#startup-identity-discovery-publication-evidence-and-ownership).

#### AWS KMS

AWS initial creation uses the common
[KMS-first operational key creation contract](01-core-identity-manager.md#kms-first-operational-key-creation),
including validation of the requested resource, algorithm, readiness, and public
key, handoff of the immutable created key ARN rather than a mutable alias,
pending activation, failure reconciliation, and deliberate reference selection for
subsequent open-only startup without persisted proof of prior activation.

For KMS-first reference-only startup, `keyRef` MUST be the handed-off immutable
created key ARN, not a mutable alias. This requirement is scoped to that startup
path; it does not define allowed reference forms for ordinary AWS existing-key
opens. Those opens remain subject to the stable-reference and binding rules
above.

AWS KMS providers MUST expose the unpadded base64url RFC 7638 SHA-256
public-key thumbprint as the `KeyProvider` `kid` on public JWKs from
`SigningKey()` and `JWK(kid)`, in `ListKeyIds()` and `GenerateKey()` results,
and in any binding-returned signature metadata, and MUST accept that thumbprint
`kid` in `JWK(kid)`, `SignKey(kid, payload)`, `Activate(kid)`, and
`Supersede(kid)` while retaining canonical AWS KMS key identifiers (typically
key ARNs) in persisted provider state and KMS API calls. Because related
multi-Region keys share public key material, regional providers produce the
same RFC 7638 thumbprint `kid`, MUST retain each region's canonical ARN in that
regional provider's state, and MUST reject a mismatched `KeyId` returned by
`GetPublicKey`. Loading persisted state with duplicate canonical KMS keys,
loading or generating distinct KMS keys that expose duplicate public key
material, returning an already-tracked key from key creation, or receiving an
unexpected key identifier in a `Sign` response MUST fail closed without
mutating provider state or caches or scheduling deletion of a tracked key.

The [AWS lifecycle acceptance cases](#aws-kms-lifecycle-acceptance-cases)
enumerate these common requirements using immutable key ARNs and the selected
supported algorithm; they do not restrict AWS to Ed25519.

#### Google Cloud KMS Ed25519

For `google-kms`, `keyRef` MUST be the fully qualified immutable version name
`projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{cryptoKey}/cryptoKeyVersions/{version}`.
A parent `CryptoKey` reference or mutable selector is not sufficient. The opened
version MUST use `EC_SIGN_ED25519` and be usable for signing; invalid references,
unsupported algorithms, unavailable versions, and authorization failures MUST
fail without generating a replacement or falling back to another signer.

For explicit [initial creation](01-core-identity-manager.md#kms-first-operational-key-creation),
the operator supplies an existing compatible `CryptoKey` parent with signing
purpose and an `EC_SIGN_ED25519` version template. No prior `CryptoKeyVersion`
is required or opened. The operation validates the parent and template and
creates an `EC_SIGN_ED25519` version remotely, not a project, key ring, or
`CryptoKey`. The caller must provide the existing resources and permissions for
creation, metadata/public-key access, and signing. The resulting immutable
version reference is handed off for subsequent open-only startup; a parent
reference is not a valid configured `keyRef`.

For rotation, an explicit operator call to `GenerateKey()` creates an
`EC_SIGN_ED25519` version under the configured version's parent `CryptoKey`,
not a new `CryptoKey`. It returns the new key ID and leaves the key locally
pending. It MUST NOT change
the current active signer, configuration, or live publication. The new key is
available through `JWK` and `SignKey` for the existing
[rotation flow](01-core-identity-manager.md#operational-key-rotation).
Opening the configured version never invokes generation, and cloud-enabled
state alone does not establish local activation or authorize replacing an
established signer. Deliberate selection of the immutable version reference for
reference-only startup authorizes local signing under the
[KMS-first contract](01-core-identity-manager.md#kms-first-operational-key-creation),
without requiring prior local activation or persisted proof of it. The selected
reopened key is locally Active: `SigningKey()` returns its JWK and
`ListKeyIds()` returns its key ID alone. This does not
bypass saved pending or superseded provider state. Managed-rotation recovery uses
the existing [application-owned state and exact bindings](01-core-identity-manager.md#managed-rotation-recovery-contract).

## Sources

| Source | Encoding | Defined in |
|---|---|---|
| Environment | `DNSID_*` variables | [Environment Variables](#environment-variables) |
| Deployment file | JSON document | [Deployment File](#deployment-file) |
| DNSid CLI directory | `config.json` plus key files | [01: Initialization from DNSid CLI Configuration](01-core-identity-manager.md#initialization-from-dnsid-cli-configuration) |
| Code | `DnsidConfig` and `IdentityManagerDependencies` supplied by the caller | [01: Initialization](01-core-identity-manager.md#initialization) |

Each configuration source has one loader. Registry credentials are secrets,
not loaded configuration: they are supplied explicitly to `RegistryClient` or
read directly by `RegistryClientFromEnvironment`, never stored in `LoadedConfig`.
The CLI directory loader maps the persisted
snake_case publication fields into `dnsid.identity` and records the directory
as `keySource.cliDirectory`; it MUST NOT derive `statusUrl` from `server_url`
or substitute any log reference.

### Environment Variables

Variables are read by exact name. A variable that is unset, empty, or
whitespace-only is absent. Values are trimmed. The `DNSID_` namespace is shared
with deployment tooling, so unknown `DNSID_*` variables are ignored rather than
rejected.

| Variable | Maps to | Parse |
|---|---|---|
| `DNSID_DOMAIN` | `dnsid.identity.domain` | string |
| `DNSID_GOVERNANCE_ID` | `dnsid.identity.governanceId` | string |
| `DNSID_STATUS_URL` | `dnsid.identity.statusUrl` | string |
| `DNSID_LOG_REF` | `dnsid.identity.logRef` | string |
| `DNSID_EK_URL` | `dnsid.identity.ekUrl` | string |
| `DNSID_KU_URL` | `dnsid.identity.kuUrl` | string |
| `DNSID_PUBLISH_PROFILE` | `dnsid.identity.publishProfile` | string |
| `DNSID_CAPABILITIES_URL` | `dnsid.identity.capabilitiesUrl` | string |
| `DNSID_DNSSEC_MODE` | `dnsid.verification.dnssecMode` | `auto`, `validated`, or `required`; anything else is `ArgumentError` |
| `DNSID_DNS_SERVER` | `dnsid.transport.dnsServer` | string |
| `DNSID_CA_BUNDLE` | `dnsid.transport.caBundlePath` | string |
| `DNSID_PRIVATE_HOSTS` | `dnsid.transport.privateAddressHosts` | comma-separated; entries trimmed, empties dropped; absent when nothing remains |
| `DNSID_LOG_POLICY_URL` | `logTrust.policyUrl` | string |
| `DNSID_LOG_POLICY_FILE` | `logTrust.policyDocument` | path; loader reads the file bytes |
| `DNSID_LOG_TRUST_PROFILE_FILE` | `logTrust.profiles` | path; loader reads and parses one profile document as a one-element list |
| `DNSID_REGISTRY_URL` | `registry.registryUrl` | string |
| `DNSID_REGISTRY_API` | `registry.api` | `v1` or `v2`; another nonempty value is an `ArgumentError` |
| `DNSID_API_KEY` | `RegistryClientFromEnvironment` only; not `LoadedConfig` | trimmed secret, absent if empty |
| `DNSID_CONFIG_DIR` | `keySource.cliDirectory` | string |
| `DNSID_KEY_STORE` | `keySource.keyStorePath` | string |

Configuration fields without a variable (`policyFlags`, `maxKeyAge`,
`statusCheckInterval`, `trustedEntities`, `logTrust.discovery`, `logTrust.managed`,
`keySource.entityKeyPath`, `foundry.organizationId`, `foundry.governanceId`, and all
profile settings) are set through the deployment file or the code overlay.
Foundry create rejects configuration that contains `dnsid.identity`, including
`DNSID_DOMAIN` or `DNSID_GOVERNANCE_ID` from the environment, before any registry
call. Foundry's expected GI is `foundry.governanceId`. Add a variable here when a consumer needs one; do not add
binding-local names.

Variables that deployment tooling exports for the hosted application
(`DNSID_PUBLIC_URL`, `DNSID_AGENT_NAME`, `DNSID_AGENT_PORT`,
`DNSID_AGENT_UPSTREAM`, `DNSID_SERVER`) are not SDK configuration. SDK loaders
do not read or return them. Tooling that exports an environment for SDK
consumers SHOULD emit `DNSID_REGISTRY_URL`, not only the CLI's `DNSID_SERVER`.

### Deployment File

The deployment file encodes `LoadedConfig`, including non-secret key-source settings,
never credentials/private material. Each section maps to its owning type;
`foundry` is consumed only by [Foundry create](13-known-foundry.md),
not core identity construction or counterparty policy.

```json
{
  "dnsid": { "verification": { "dnssecMode": "required", "trustedEntities": [{ "governanceId": "acme.example" }] } },
  "logTrust": { "managed": true },
  "registry": { "registryUrl": "https://registry.example" }
}
```

| Section | Maps to |
|---|---|
| `dnsid` | `DnsidConfig`, validated by the `IdentityManager` constructor. |
| `logTrust` | `LogTrust`; exactly one of `discovery: true`, `managed: true`, `profiles` (inline array of documents), or `policyUrl`, or `managed: true` together with `profiles`. `policyDocument` has no file member; supply it through `DNSID_LOG_POLICY_FILE` or code. |
| `registry` | `RegistryConfig`, validated by the `RegistryClient` constructor. |
| `foundry` | `FoundryConfig`, a plain data type owned by this loader; the loader checks members and types, and the [Foundry module](13-known-foundry.md#configuration-and-trust) validates and resolves values. |
| `keySource` | `KeySource`; availability and provider settings validated by the selected factory. |

Discovery trusts the advertised HTTPS endpoint to select current log, witness,
and bundle-signing keys. It does not establish independent witness operation.
Use a managed or pinned catalog if you need independent roots.

To accept only a specified counterparty while allowing its choice of log:

```json
{
  "dnsid": {
    "verification": { "trustedEntities": [{ "governanceId": "partner.example" }] }
  },
  "logTrust": { "discovery": true }
}
```

To allow any counterparty that passes mandatory verification:

```json
{ "logTrust": { "discovery": true } }
```

Omitting `trustedEntities` removes the entity restriction. An empty list rejects
all counterparties. Each accepted counterparty can consume finite checkpoint
capacity by introducing new logs. In both configurations, private-host allowances
permit requests to counterparty-selected paths and ports on matching hosts
before entity acceptance. See [Advertised-Log Trust](11-c2sp-tlog-binding.md#advertised-log-trust).

For Foundry create, a file can add:

```json
{
  "dnsid": { "verification": { "dnssecMode": "required" } },
  "logTrust": { "managed": true },
  "registry": { "registryUrl": "https://registry.example" },
  "foundry": {
    "organizationId": "11111111-1111-4111-8111-111111111111",
    "governanceId": "acme.example"
  },
  "keySource": {
    "provider": "aws-kms",
    "keyRef": "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111",
    "settings": { "region": "us-east-1" }
  }
}
```

This is illustrative, not a service preset. The Live adapter requires an Ed25519
key. `foundry` members are optional expectations, not selectors; the server
allocates the domain. Credentials and state-store locations are supplied separately.

The file loader MUST reject unknown members and mistyped values, and SHOULD
reject duplicate members where the platform parser makes that available.
Profile settings (`jose`, `oidc`, `webBotAuth`, `httpMessageSignatures`) are
not sections today; add them as siblings when a consumer needs them. Runtime
objects such as checkpoint stores and injected fetchers stay code-only.
Checkpoint-store paths, initialization flags, and recovery settings are not
`LogTrust` members or SDK environment variables. A binding MUST NOT add local
loader names for them. Unknown environment variables still follow the ignore
rule above; unknown deployment-file members are rejected.

## Merge

```
FUNCTION Merge(base: LoadedConfig, overlay: LoadedConfig) -> LoadedConfig
```

- Field-wise: a field present in `overlay` replaces the same field in `base`;
  a field absent in `overlay` leaves `base` unchanged.
- Presence, not truthiness: an explicit empty list, empty string, or zero in
  `overlay` replaces the base value.
- Lists replace; they are never concatenated or deduplicated across sources.
- `logTrust` is replaced as a whole section when `overlay` sets any variant.
- Operational `keySource` fields (`provider`, `keyRef`, `settings`, `cliDirectory`,
  `keyStorePath`) are replaced as a group when the overlay supplies any of them.
  `entityKeyPath` merges independently.
- A section absent from both stays absent.

A binding whose partial configuration uses value fields that cannot distinguish
omission from a scalar's zero value (such as `0` or `""`) treats that zero value
as absent in `Merge`. A code overlay cannot use that value to clear a loaded
nonzero field; this exception does not apply to an explicitly empty list where
presence can be represented. Bindings MUST document which fields are affected.
Callers that need to clear one can set the desired value on the merged config
before passing it to `Construct`.

When a convenience constructor combines sources, the order is fixed: DNSid CLI
directory, deployment file, environment, code overlay; later wins. Callers
composing sources themselves may choose any order.

## Construction

Construction consumes a merged `LoadedConfig` and caller-supplied dependencies.
It fills only dependencies the caller did not supply; caller dependencies win
and any loaded value they displace is ignored. Bindings whose dependency
injection is opaque (functional options) expose `logRegistry`, `keyProvider`,
and `entityKeyProvider` in an inspectable form so `Construct` can observe
presence.

```
FUNCTION Construct(loaded: LoadedConfig, deps: IdentityManagerDependencies) -> IdentityManager
  ValidateDnsidConfig(loaded.dnsid)       // SHOULD: fail on configuration before reading key files or fetching policy
  IF deps.logRegistry ABSENT AND loaded.logTrust PRESENT THEN
    deps.logRegistry = LogRegistryFromTrust(loaded.logTrust, loaded.dnsid.transport)
  END
  IF loaded.dnsid.identity PRESENT AND loaded.keySource PRESENT THEN
    IF deps.keyProvider ABSENT THEN
      deps.keyProvider = OperationalKeyProviderFrom(loaded.keySource, loaded.dnsid.identity.domain)
    END
    IF deps.entityKeyProvider ABSENT AND loaded.keySource.entityKeyPath PRESENT THEN
      deps.entityKeyProvider = FileKeyProvider(loaded.keySource.entityKeyPath)
    END
  END
  RETURN IdentityManager(loaded.dnsid, deps)
END
```

`Construct` adds no configuration values. The factories it calls are
constructors and apply their own defaults, like any other constructor.

`LogRegistryFromTrust` dispatches on the `LogTrust` variant.
`managed: true` calls the
[managed factory](11-c2sp-tlog-binding.md#dnsid-managed-trust) with `resourceFetcher`
set to a bounded safe fetcher constructed from `loaded.dnsid.transport`, and with
`additionalProfiles` set to `profiles` when present. All
selected log readers therefore honor the effective DNS resolver, `caBundlePath`,
and `privateAddressHosts`, without changing managed trust or freshness defaults.
`discovery: true`, `profiles` alone, `policyDocument`, and `policyUrl` call the
[generic factory](11-c2sp-tlog-binding.md#verification-convenience-factory)
with that one trust input (`profiles` as `trustProfiles`), `transport` set to
`loaded.dnsid.transport` so policy/profile fetches honor `caBundlePath` and
`privateAddressHosts`, and the same fixed defaults the managed factory documents: checkpoint maximum age 10
minutes, maximum stream-bundle lifetime 10 minutes, allowed clock skew zero.
Discovery construction performs no profile fetch; retrieval starts only when a
bound reader is used, after record authentication in `VerifyDomain`. Automatic
retention of new origins is authorized by `discovery: true` after successful
protocol, status, current-peer, and freshness checks, subject to the finite store
limit under [Discovery Admission](11-c2sp-tlog-binding.md#discovery-admission).
`trustedEntities` is optional; when configured, acceptance must also succeed,
with `[]` denying all. Construction remains lazy and does not install selectors.

Private-host allowances apply to counterparty-selected discovery destinations,
not only logs the operator intended to reach. A hostname or suffix allowance
permits matching hosts at any valid HTTPS prefix path or port, subject to TLS
and all other safe-fetch rules. Use narrow host entries and trusted CA settings;
`sg` authentication and later entity acceptance do not prevent earlier GETs to
allowed private hosts. No separate discovery-only private-network option is
introduced.

Freshness, limits, and bundle requirements are not loadable; a deployment that
needs different values constructs the registry with the generic factory and
injects `deps.logRegistry`.

For durable checkpoint trust, application code explicitly opens the store,
constructs either the generic (including discovery) or managed registry with
`trustedCheckpointStore`, and injects that registry as `deps.logRegistry`.
Neither loader construction path initializes or resets checkpoint storage.
Discovery stores must preserve the checkpoint's `discoveryScope` and finite
origin-admission accounting across reopening. Existing records without discovery
ownership fail closed; the loader never migrates or adopts them. Discovery and
independently pinned registries MUST NOT share a store for the same origin. Both factories use the same [checkpoint-store contract](11-c2sp-tlog-binding.md#trusted-checkpoint-store-contract);
managed trust does not prevent durable-store injection. A loader MUST NOT accept
and silently ignore a persistence setting for managed trust.

`OperationalKeyProviderFrom` resolves the selected provider factory. The file
factory uses `cliDirectory` when present, otherwise `keyStorePath`, and locates CLI
key files under the effective identity domain as
[01](01-core-identity-manager.md#initialization-from-dnsid-cli-configuration)
requires. Cloud factories open existing keys.
`IdentityManager(config, deps)` applies core defaults and validation.

The registry path takes `loaded.registry` and an independently supplied
credential. `RegistryClientFromEnvironment` reads `DNSID_API_KEY` directly,
trims it, and passes it to `RegistryClient` without storing it in `LoadedConfig`.
Explicit caller credentials take precedence. The constructor applies the
[05](05-transport-and-registry.md#registry-responsibilities) loopback default
when `registryUrl` is absent and `api` is `v1`. Explicit code options take
precedence over loaded values for `api`, as for `registryUrl`.

## Foundry Create Composition

[Foundry Create/Active](13-known-foundry.md) lives in its own module and uses the merged `LoadedConfig`,
separate credentials, and a default or injected store. The one-argument facade,
explicit injection, and the CLI use the same composition. Build the registry client
from `loaded.registry`, credentials, and transport settings; do not re-read the
environment. Account discovery, key provisioning, and registration happen in
`Create`, never in the loader or `Construct`.

## Convenience Constructors

Bindings MAY offer one-call identity-manager constructors. Each MUST be
expressible as `Load → Merge → Construct` with no defaulting, derivation, or
dependency selection of its own. The registry convenience constructor follows
the separate credential path above.

```
IdentityManagerFromEnvironment(env?, overlay?: DnsidConfig, deps?) -> IdentityManager
  = Construct(Merge(LoadEnvironment(env), {dnsid: overlay}), deps)

IdentityManagerFromDnsid(directory?, overlay?: DnsidConfig, deps?) -> IdentityManager
  = Construct(Merge(LoadCliDirectory(directory), {dnsid: overlay}), deps)

IdentityManagerFromFile(path, overlay?: DnsidConfig, deps?) -> IdentityManager
  = Construct(Merge(LoadFile(path), {dnsid: overlay}), deps)

RegistryClientFromEnvironment(env?) -> RegistryClient
  = RegistryClient(LoadEnvironment(env).registry, Trim(env["DNSID_API_KEY"]))
```

Names and argument passing are binding-idiomatic. `LoadCliDirectory` with no
directory reads `~/.dnsid`; that is a source-location default, not a
configuration default, and is permitted. It does not consult
`DNSID_CONFIG_DIR`; that variable reaches `Construct` through
`LoadEnvironment` as `keySource.cliDirectory`, so under `dnsid local run` the
one-liner is `IdentityManagerFromEnvironment()`. An environment with no
`DNSID_DOMAIN` yields a verification-only manager; an environment exported by
`dnsid local env` (transport, DNSSEC mode, `DNSID_LOG_POLICY_URL`) yields a
manager that can verify draft 01 identities without further wiring. The
environment variable names for log trust are the same ones `dnsid record
verify` reads; there are no SDK-local aliases.

## Validation Scenarios

| Scenario | Required result |
|---|---|
| Only transport and verification variables set | Verification-only manager; `identity` absent. |
| `DNSID_DOMAIN` set, `DNSID_LOG_REF` absent | Construction fails with `ArgumentError`; no placeholder log reference. |
| `DNSID_STATUS_URL` absent, `DNSID_REGISTRY_URL` set | `statusUrl` absent; not derived from the registry URL. |
| CLI `config.json` without `status_url`, with `server_url` | `statusUrl` absent; not derived. |
| `DNSID_DNS_SERVER` empty or whitespace | Field absent; constructor default applies. |
| `DNSID_API_KEY` set | `LoadEnvironment` contains no credential; `RegistryClientFromEnvironment` passes it only to the registry client. |
| `DNSID_PRIVATE_HOSTS=" , "` | Field absent. |
| `DNSID_DNSSEC_MODE=bogus` | Loader fails with `ArgumentError` before construction. |
| File sets `trustedEntities: [a]`, overlay sets `[]` | Result is `[]`, deny all. |
| File sets `trustedEntities: [a]`, overlay omits it | Result is `[a]`. |
| File `logTrust.managed`, environment `DNSID_LOG_POLICY_URL` | Result is `policyUrl` only. |
| File/code `logTrust.discovery: true` | Lazy discovery registry using the effective transport and fixed 10-minute checkpoint/bundle defaults; no discovery I/O or admission during construction. |
| Discovery manager encounters an unseen origin with `trustedEntities` absent | Admit after all mandatory checks pass, subject to the finite store limit; no entity acceptance decision or prior direct-reader approval is required. |
| Discovery manager encounters an unseen origin and configured `trustedEntities` accepts the verified entity | Admit only after all mandatory checks pass, including for verified migration predecessors. |
| Discovery manager encounters an unseen origin and configured `trustedEntities` rejects the entity or is `[]` | `CounterpartyNotAccepted`; no new-origin slot, checkpoint, or reusable provisional evidence. |
| `logTrust.discovery: false`, or discovery combined with any other trust member (including `policyUrl: ""`) | `ArgumentError` before network I/O. |
| File `logTrust.discovery: true`, environment `DNSID_LOG_TRUST_PROFILE_FILE` | Result is the environment profile only; the atomic section replacement disables discovery. |
| Discovery selected with custom DNS, CA bundle, or private hosts | Profile and log reads use those transport settings, even for counterparty-selected paths and ports on allowed private hosts; HTTP prefixes, redirects, and disallowed addresses remain rejected. |
| `DNSID_LOG_POLICY_FILE` and `DNSID_LOG_POLICY_URL` both set | Construction fails with `ArgumentError`; the loader does not pick one. |
| `logTrust` loaded, `deps.logRegistry` supplied | Caller's registry used; loaded trust ignored. |
| Caller injects a generic or managed registry with a durable checkpoint store | The same registry/store is used; loaders do not initialize, replace, or reset it. |
| Deployment file adds a checkpoint-store path or recovery member to `logTrust` | Rejected as an unknown member; store setup remains code-only. |
| `DNSID_LOG_POLICY_URL`, `DNSID_CA_BUNDLE`, `DNSID_PRIVATE_HOSTS=.test` set | Policy fetch uses the CA bundle and private-host allowance; verification of a `.test` draft 01 identity succeeds with no further wiring. |
| `DNSID_LOG_TRUST_PROFILE_FILE` set, profile carries bundle verifier keys | Registry constructs with the 10-minute bundle lifetime default; no `ArgumentError`. |
| Deployment file `logTrust.profiles` has two profiles for different logs | One registry; each `lr` selects its own profile; an `lr` for neither log fails closed. |
| File `logTrust` sets `managed: true` and `profiles` | Managed catalog plus the caller profiles, under the managed fixed defaults. |
| File `logTrust` sets `managed: true` and a profile with a managed selector or origin | Construction fails with `ArgumentError`; the managed entry is not replaced. |
| `logTrust.profiles` has two profiles with the same selector, or with the same derived origin (such as `http` and `https` for one host) | Construction fails with `ArgumentError`. |
| `logTrust.profiles` is `[]` | Construction fails with `ArgumentError`. |
| File `logTrust` sets `managed: true` and `profiles`, environment sets `DNSID_LOG_TRUST_PROFILE_FILE` | Result is the one environment profile only; managed entries are dropped because `logTrust` is replaced as a whole. |
| `logTrust.managed: true` with custom DNS, CA bundle, or private hosts | Managed log fetches use effective transport settings through `resourceFetcher`; trust and freshness defaults remain fixed. |
| `DNSID_CONFIG_DIR` and `DNSID_KEY_STORE` both set | Operational key from the CLI directory; key store unused. |
| CLI `config.json` with `entity_key_path`, no caller `entityKeyProvider` | Entity key provider loaded from the resolved path. |
| `IdentityManagerFromDnsid()` with `DNSID_CONFIG_DIR` set | Reads `~/.dnsid`; the variable is not consulted. |
| Same inputs through a convenience constructor and through manual `Load → Merge → Construct` | Identical validated snapshot and dependency wiring. |
| `DNSID_PUBLIC_URL`, `DNSID_AGENT_PORT`, `DNSID_SERVER` set | Ignored by SDK loaders. |
| Deployment file with unknown member, or `logTrust` with zero variants or a combination other than `managed` with `profiles`, and no caller `logRegistry` | Loader or construction fails with `ArgumentError`. |
| Deployment file selects an available cloud provider and existing key | Same provider/key as explicit configuration; credentials remain outside deployment/recovery data. |
| Selected provider package is absent or not linked | ArgumentError with install/build remedy before account discovery or mutations; no file fallback. |
| Caller injects a provider while file selects an unavailable provider | Injected provider wins; displaced provider package is not loaded. |
| CLI source selects local files; a later source selects cloud | Replace all operational source fields; retain any independent `entityKeyPath`. |
| Invalid/conflicting key selection or unsupported algorithm | Reject invalid settings before mutation. |
| Foundry create opens an empty provider | `KEY_MISSING`; no key generated or selected. |
| Foundry create opens a key conflicting with saved state | Typed binding error; no generation or replacement. |
| Construction uses local key files | Emit the production-safety warning. |
| Existing identity changes provider/key through configuration alone, including a selected key conflicting with an existing verified `ku` publication | Binding error at setup/recovery before application signing; explicit authorized rotation required, never implicit import or key replacement, even if local provider open succeeds. |
| File/code supplies `foundry` | Preserve only supplied setup fields; identity-manager construction does not infer identity or acceptance from them. |
| Foundry create uses local key files | Emit the production-safety warning; private key files remain separate from recovery data. |
| Foundry setup supplies expected GI but no ordinary selectors | Use named Live creation; compare GI with onboarding; no sandbox or root fallback. |
| Same merged config reaches setup from file or environment plus code overlay | Same registry endpoint, transport, explicit trust, and setup behavior; no environment re-read overrides a file. |
| Invalid `dnsid` config together with a `policyUrl` | Construction fails with `ArgumentError` without fetching the policy. |
| Any constructor invoked with environment variables or files present | Constructor reads neither. |

### AWS KMS Lifecycle Acceptance Cases

These are acceptance requirements, not executable coverage or release claims.
They apply the [common KMS-first contract](01-core-identity-manager.md#kms-first-operational-key-creation)
with AWS-native immutable key ARNs and the selected supported algorithm.
Managed-rotation cases belong to the existing orchestration, not a new
provider-owned persistence mechanism. The reference-only restart case asserts
local provider behavior, not identity continuity or authorization for application
signing with a conflicting existing identity signer.

| Case | Mode | Required caller-observable result |
|---|---|---|
| Explicitly create the initial key with no prior key or active signer | real-capable | New remote key with the requested supported algorithm, validated readiness and public key, and immutable key ARN (not an alias); key remains locally Pending in the creating provider process, with no active signer until explicit activation enables signing. |
| Initial creation fails or has an indeterminate outcome | real-capable | No local keystore, identity-file, or temporary-key-file writes, local fallback, implicit recreate/delete, or partial activation; operator owns remote-resource reconciliation. |
| Restart before local activation with only the handed-off immutable key ARN and deliberately select it as signer | real-capable | Same key ID and public key; selected key is locally Active, `SigningKey()` returns its JWK, `ListKeyIds()` returns its ID alone, and local signing succeeds without saved state or proof of prior activation; no new remote key, automatic discovery, or implicit publication or issuance. |
| Open the same valid immutable key ARN across restarts | real-capable | Same key ID and public key; no new remote key; ordinary existing-key Active signer behavior. |
| Supply an invalid reference, unsupported algorithm, or mismatched resource/public-key binding | real-capable | Opening fails without replacement generation or fallback. |
| Key is unavailable, access is denied, or the KMS service fails | real-capable | Operation fails; no substituted signer or successful signature. |
| Explicitly generate a key for rotation | real-capable | New remote key using the selected supported algorithm remains Pending; configuration, active signer, active listing, and live publication unchanged; `JWK` and rotation `SignKey` work for the pending key. |
| Retain pending or superseded keys | real-capable | `ListKeyIds()` returns only the active ID, or an empty list when none is active; retained keys are not live inventory. |
| Publish a pending successor during rotation | fake-only | Explicit rotation publication exposes only the successor while application signing stays paused; the successor remains pending until activation. |
| Supersede a previous key after successor activation | real-capable | Previous-key signing fails; successor remains active; previous key is absent from the active listing and live publication. |
| Reopen saved pending or superseded provider state | fake-only | Saved eligibility is preserved; neither cloud availability nor reference selection bypasses it or managed-rotation recovery checks. |
| Resume an accepted rotation after a crash with stale deployment settings | fake-only | Exact saved bindings are used; activation and supersession reconcile forward; saved target is restored before signing resumes. |

Reference-only startup has the [history limits defined in 01](01-core-identity-manager.md#kms-first-operational-key-creation):
a valid ARN/public-key binding is not proof of current publication or rotation
eligibility, and unavailable supersession history cannot be reconstructed.

### Google Cloud KMS Lifecycle Acceptance Cases

These are acceptance requirements, not executable coverage or release claims.
They use the shared KeyProvider and managed-rotation contracts; they do
not require a new persistence mechanism. Pending-key publication and crash-resume
cases exercise the existing managed-rotation orchestration; they do not require
the provider package to implement that orchestration. The reference-only restart
case asserts local provider behavior, not identity continuity or authorization
for application signing with a conflicting existing identity signer.

| Case | Mode | Required caller-observable result |
|---|---|---|
| Explicitly create the initial version under a compatible parent with no prior version or active key | real-capable | New remote `EC_SIGN_ED25519` version and immutable version reference; key remains locally Pending in the creating provider process with no active signer until explicit activation enables signing. |
| Initial creation fails or has an indeterminate outcome | real-capable | No local keystore, identity-file, or temporary-key-file writes, local fallback, implicit recreate/delete, or partial activation; operator owns remote-resource reconciliation. |
| Restart after initial creation but before local activation, with only the handed-off immutable version reference, and deliberately select it as signer | real-capable | Same key ID and public key; selected key is locally Active, `SigningKey()` returns its JWK, `ListKeyIds()` returns its ID alone, and local signing succeeds without saved provider state or persisted proof of prior activation; no new cloud version, automatic key discovery, or implicit publication or issuance; the parent alone is not a valid configured `keyRef`. |
| Open the same valid version across restarts | real-capable | Same key ID and public key; no new cloud version; ordinary existing-key Active signer behavior. |
| Supply a parent-only or mutable reference, or a non-Ed25519 version | real-capable | Opening fails without replacement generation or fallback. |
| Version is unavailable, access is denied, or the KMS service fails | real-capable | Operation fails; no substituted signer or successful signature. |
| Explicitly generate a key | real-capable | New `EC_SIGN_ED25519` version under the configured parent; configuration, active signer, active listing, and live publication unchanged; `JWK` and rotation `SignKey` work for the pending key. |
| Retain pending or superseded keys | real-capable | `ListKeyIds()` returns only the active ID, or an empty list when none is active; retained keys are not live inventory. |
| Publish a pending successor during rotation | fake-only | Explicit rotation publication exposes only the successor while application signing stays paused; the successor remains pending until activation. |
| Supersede a previous key after successor activation | real-capable | Previous-key signing fails; successor remains active; previous key is absent from the active listing and live publication; cloud version state is unchanged. |
| Reopen saved pending or superseded provider state | fake-only | Saved eligibility is preserved; neither cloud availability nor reference selection bypasses it or managed-rotation recovery checks. |
| Resume an accepted rotation after a crash with stale deployment settings | fake-only | Exact saved bindings are used; activation and supersession reconcile forward; saved target is restored before signing resumes. |
