# Known Configuration

The Known SDK owns product configuration. It composes the public
[DNSid loaders and constructors](../sdk-design/12-configuration-loading.md)
without adding product fields to their types or teaching them about Known.
Constructors do not read environment variables or files. Explicit loading and
convenience facades use the same validated configuration and dependencies.

## Loaded Configuration

```text
TYPE KnownConfig
  dnsid?: DnsidConfig
  logTrust?: LogTrust
  registry?: RegistryConfig
  keySource?: KeySource
  foundry?: FoundryConfig
END

TYPE FoundryConfig
  organizationId?: string  // expected account, not a selector
  governanceId?: string    // expected GI, not a selector
END
```

The first four members are the existing
[DNSid LoadedConfig](../sdk-design/12-configuration-loading.md#loaded-configuration)
sections, with their existing validation and presence rules. Known owns only
`foundry`. It does not fork `DnsidConfig`, `LogTrust`, `RegistryConfig`, or
`KeySource`. Credentials, stores, fetchers, providers, and callbacks are runtime
dependencies, not configuration file members.

A Foundry call rejects any supplied `dnsid.identity`, including fields sourced
from `DNSID_DOMAIN` or `DNSID_GOVERNANCE_ID`, before a registry call. The server
allocates the identity. `foundry.governanceId` is an expectation checked against
authenticated onboarding; it never selects a domain, root, or trust policy.

## Sources and Parsing

| Source | Behavior |
|---|---|
| Environment | Delegate the exact `DNSID_*` schema to the DNSid environment loader. It produces no `foundry` section. |
| Deployment file | Parse the Known document below; validate the product section, then pass only the core sections to the public DNSid document loader. |
| CLI identity directory | Available through the DNSid loader for ordinary identity use; a resulting `dnsid.identity` is not valid for Foundry creation. |
| Code | Accept partial Known configuration and explicit dependencies. |

There are no Known-specific environment aliases in this design.
`DNSID_API_KEY` follows the existing separate credential path: a convenience
facade may read and trim it, but must not put it in `KnownConfig` or saved state.
An explicitly supplied credential wins. An explicit-config constructor does not
read the environment to obtain a missing credential.

```json
{
  "dnsid": { "verification": { "dnssecMode": "required" } },
  "logTrust": { "managed": true },
  "registry": { "registryUrl": "https://registry.example", "api": "v1" },
  "foundry": {
    "organizationId": "11111111-1111-4111-8111-111111111111",
    "governanceId": "acme.example"
  },
  "keySource": {
    "provider": "google-kms",
    "keyRef": "projects/example/locations/global/keyRings/agents/cryptoKeys/billing/cryptoKeyVersions/1"
  }
}
```

This is an illustrative configuration, not a hosted-service preset. The selected
Live adapter requires Ed25519; the operator must have created the key already.
Local file selection retains the DNSid production-safety warning. Foundry does
not load an entity private key, even if the shared key-source type can represent one.

The Known file loader accepts only `dnsid`, `logTrust`, `registry`, `keySource`,
and `foundry`. It validates types and rejects unknown members. Reject duplicate
JSON members where the parser makes them available, before projecting the core
sections; projection must not hide invalid input. Within `foundry`, only the two
optional string members above are accepted. Empty or whitespace-only source
strings are absent under the existing loader rules. Code overlays retain explicit
values under the constructor and merge presence rules.

```text
LoadKnownFile(path) -> KnownConfig
  document = ReadAndParseJson(path)
  ValidateKnownMembersAndFoundryTypes(document)
  core = LoadDocument(RemoveMember(document, "foundry"), source=path)
  return KnownConfig(core, parsedFoundry)
```

`LoadDocument` is the public
[DNSid document loader](../sdk-design/12-configuration-loading.md#deployment-file).
The Known loader must not pass the full document to a core loader that rejects
`foundry`, weaken unknown-member rejection, or write a temporary sanitized file.
A missing public helper is an [extraction prerequisite](09-sdk-integration.md),
not permission to import an internal parser or config factory.

## Merge

Project the four core sections and delegate their merge to the public DNSid
`Merge`. Merge `foundry` per field with the same presence rule: a supplied overlay
member replaces the base member; an absent member leaves it unchanged. Do not
use truthiness, infer expectations from ordinary identity fields, or merge a
credential into either object. Bindings document any native zero-value presence
limits exactly as the DNSid loader does.

The convenience composition order is CLI directory, deployment file, environment,
then code overlay; later wins, and only explicitly selected sources are read.
Callers may load and merge sources themselves. Supplying a merged `KnownConfig`
to the facade suppresses all further configuration-source reads.

## Foundry Composition

```text
KnownFoundry(config: KnownConfig, dependencies) -> FoundryClient
  ValidateFoundryConfiguration(config, dependencies)
  core = ProjectCoreSections(config)
  registry = InjectedRegistryOrPublicRegistryFactory(core.registry, credential, core.dnsid.transport)
  provider = InjectedProviderOrPublicExistingKeyFactory(core.keySource)
  logRegistry = InjectedLogRegistryOrPublicTrustFactory(core.logTrust, core.dnsid.transport)
  store = InjectedStoreOrFileFoundryStore()
  return FoundryClient(config.foundry, registry, provider, logRegistry, store, core)
```

Validate the configured and injected management API selection as `v1` before
onboarding or provider/network effects. Reject unsupported settings and missing
provider packages before mutation; do not load a displaced provider package when
a caller supplied the provider. Runtime objects supplied by the caller win.
The implementation must retain the existing trust, transport, and binding checks
when an injected object displaces loaded configuration.

Account discovery, key binding, registration, and readiness belong to
[Create/Active](01-foundry.md), never a loader. Provider factories open existing
keys only. `Create` returns `KEY_MISSING` for an empty active inventory and never
provisions, generates, or selects a replacement key. Saved recovery bindings
remain authoritative over changed deployment settings.

Log trust must be explicit or injected. Use the existing generic or managed
log-trust factory; do not add a Known trust bypass or new trust format. Durable
checkpoint stores remain explicitly opened and injected by application code under
the [DNSid construction contract](../sdk-design/12-configuration-loading.md#construction).
A loader does not initialize, reset, or silently ignore checkpoint storage.

Construct an authenticated, no-redirect registry client with the loaded transport
settings. Public readiness uses a separate credential-free client and fresh,
isolated core verification. Registry credentials must not reach DNS, JWKS,
status, log hosts, or redirect targets. Isolation must not weaken the application's
`trustedEntities` policy or populate it from account discovery.

After publication configuration is saved, the handle constructs its ordinary
DNSid `IdentityManager` from the real assigned domain, GI, and publication
snapshot. The Known signing controller gates the supplied `KeyProvider`, including
profile helpers. There are no placeholder identity values or per-signature network
calls. See [signing](01-foundry.md#signing).

## Verifier Configuration

[KnownVerifierConfig](02-verifier.md#types-and-interfaces) is code-only and uses
caller-supplied DNSid resolver and HTTP verifier objects. It does not consume
Foundry configuration, registry credentials, key-source settings, or the store.

## Validation Scenarios

| Scenario | Required result |
|---|---|
| File, environment plus overlay, or explicit config describes the same setup | Same provider, endpoint, transport, trust, and account expectations; no environment reread. |
| Known file contains `foundry`; core file contains `foundry` | Known validates and consumes it; core rejects it as unknown. |
| Unknown top-level or product member, mistyped value, or detectable duplicate | ArgumentError before registry mutation. |
| Config supplies ordinary identity selectors | ArgumentError before any registry call. |
| Selected provider is unavailable; caller injects no provider | ArgumentError with install/build remedy; no file fallback. |
| Caller injects a provider while config names an unavailable provider | Caller provider used; displaced package is not loaded. |
| Empty provider or saved/current key conflict | KEY_MISSING or binding error; no generation or replacement. |
| Loaded checkpoint persistence setting | Rejected as unknown; persistence remains an injected object. |
| Verifier-only import and construction | No Foundry dependency, credential read, store open, registration, or key-provider construction. |
| Configuration contains a registration URL override | Rejected by verifier configuration validation; compiled-in URL unchanged. |
