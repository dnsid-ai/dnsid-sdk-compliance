# DNSid SDK Data & Network Inventory

Covers `dnsid-go`, `dnsid-ts`, `dnsid-py`. The development hosts below reflect the
new domain; SDK source still using the former development hosts needs updating.
The host list is checked by the allowlist in `ci/readiness.sh` ("network destinations" check).

Scope reminder: these are libraries. Nothing runs unless the integrator calls it; nothing is sent
anywhere the integrator (or the domain being verified) did not designate. No telemetry, usage
reporting, update checks, or crash reporting exist in any SDK.

## Provider coverage and availability

Cloud-provider entries identify implementation/source-coverage surfaces to
inventory, not released-package availability in every listed SDK. In particular,
the Google KMS entries do not establish that companion Go, TypeScript, and
Python provider changes have merged or been released. Availability claims require
the corresponding companion implementation merges and releases, plus coverage
review under the [shared implementation-coverage procedure](../sdk-design/AGENTS.md#updating-sdk-implementation-coverage).
The [implementation trackers](../sdk-design/implementations/README.md) record
exact reviewed baselines. Inventory entries, tracker omissions, and placeholder
wording cannot establish availability beyond those baselines. Reconciling them
requires a separate source audit; tracker coverage must not be marked complete
from this inventory. All-SDK availability requires both reviewed implementation
coverage and release evidence.

## Network destinations

Not a destination: `witness.dnsid.ai` / `witness.dev.dnsid.ai` appear in source only as witness *key names* inside
the bundled tlog policy. Witness cosignatures are delivered inside the log's checkpoint and verified offline; no
SDK ever opens a connection to a witness.

| Host | Trigger | Default or opt-in | Data sent | Data received | SDKs |
|---|---|---|---|---|---|
| System DNS resolver | `verify(domain)` | Default — resolver is the OS/configured one; **no hardcoded public resolver** | TXT query for `_dnsid.<domain>` | TXT record: key URL, status URL, entity key URL, log ref, profile | go, ts, py |
| JWKS URL from the TXT record (`ku`, `ek`) | `verify(domain)` | Default — host chosen by the domain owner | HTTPS GET, no body, no auth | Public keys | go, ts, py |
| Status URL from the TXT record | `verify(domain)` | Default — host chosen by the domain owner | HTTPS GET, no body, no auth | Agent lifecycle state (active / suspended / revoked …) | go, ts, py |
| `api.dnsid.ai` / `api.dev.dnsid.ai` | Registry client (issuance, rotation, publication) | **Opt-in** — `DEFAULT_REGISTRY_URL` in ts/py registry packages; go has no default and requires the URL. Only reached from control-plane calls, never from `verify` | Signed publication requests: domain, public keys, governance ID | Status, receipts | ts, py (go: caller-supplied URL only) |
| `log.dnsid.ai` / `log.dev.dnsid.ai` | C2SP transparency-log read/write | **Opt-in** — only when a `c2sptlog` log registry is configured. Public trust roots for these logs are bundled in source | Log entries (public keys, domain, event type); checkpoint reads | Checkpoints (with embedded witness cosignatures), inclusion proofs | go, ts, py |
| Log prefixes and policy URLs named in caller log trust | C2SP transparency-log read | **Opt-in** — only hosts the integrator configures through a trust profile, policy document, or policy URL | Checkpoint, tile, bundle, and policy reads | Checkpoints (with embedded witness cosignatures), tiles, stream bundles, policy | go, ts, py for one caller trust input; several caller profiles are design only |
| HTTPS log prefix from authenticated `lr`, including migration predecessors | Advertised-log trust discovery and subsequent C2SP reads | **Opt-in, design only** — `logTrust.discovery: true`; not a fallback for pinned trust | Profile GET without registry API credentials, then existing checkpoint/tile/bundle reads | Version 1 trust profile with endpoint-selected policy and bundle keys; normal log evidence | Required design for go, ts, py; implementation and endpoint deployment not established |
| OIDC issuer / `token_endpoint` (integrator-supplied) | OIDC token exchange helper | **Opt-in** — integrator passes the issuer | Signed client assertion (DNSid JWT) | Access token | go, ts, py |
| AWS KMS (`kms.<region>.amazonaws.com`) | Signing with `key/aws` (go), `@dnsid-ai/key-aws` (ts), `AwsKmsKeyProvider` (py) | **Opt-in** — only if that provider is constructed | Raw message for Ed25519; raw message or digest for ECDSA; AWS credentials from the integrator's environment | Signature | go, ts, py |
| GCP Cloud KMS | Signing with `key/gcp` (go), `@dnsid-ai/key-gcp` (ts), `GoogleKmsKeyProvider` (py) | **Opt-in** — only if that provider is constructed | Raw Ed25519 message; GCP credentials from the integrator's environment | Signature | go, ts, py |

Every default that reaches the network can be changed or disabled: resolver, HTTP transport, proxy, TLS options,
timeouts, and registry/log URLs are all injectable (`OPERATIONS.md` in go, `docs/security.md` in ts/py).
TLS certificate verification cannot be disabled through any SDK option (enforced: `readiness.sh` "TLS verification never disabled").
Advertised-log discovery also uses configured `privateAddressHosts` allowances:
counterparties can select matching private hosts and HTTPS paths or ports before
entity acceptance. Admission approval controls retained checkpoint state, not
these earlier requests; see the [discovery threat model](THREAT_MODEL.md#advertised-log-trust-design-not-shipped-coverage).

## Data inventory

"Personal data" here is limited to domain names and the public keys/URLs their owners publish; the SDKs hold
no user identifiers, IP logs, device IDs, or account data. IP addresses are visible only to the remote hosts
above in the ordinary course of DNS/HTTPS, exactly as for any client.

| Data | Collected / generated | Transmitted | Stored | Logged |
|---|---|---|---|---|
| Domain names verified | Supplied by integrator | To resolver, JWKS host, status host | In-memory verified-domain cache (below) | No |
| Counterparty public keys, status, evidence expiry | Fetched | No | In-memory cache | No |
| **Agent / entity private keys** (local key provider) | Generated on demand | **Never** — only signatures leave the process. KMS providers never see the private key at all | **`~/.dnsid/<domain>/keys.json`** (or `DNSID_CONFIG_DIR`), see below | No |
| Identity config (`domain`, `governance_id`, status/JWKS/entity/capabilities URLs, `log_ref`, `publish_profile`, `max_key_age`) | Generated by the CLI, read by the SDK | URLs are used as fetch targets; fields are included in signed publication requests when the registry client is used | `~/.dnsid/config.json`, `~/.dnsid/<domain>/config.json` | No |
| Transparency-log checkpoints (trusted tree size + root) | Fetched | No | In-memory by default; `TrustedC2spCheckpointStore` interface for integrator persistence | No |
| Signed JWTs, HTTP signatures, OIDC assertions | Generated per call | To the counterparty the integrator addresses | No | No |
| Cloud credentials (AWS/GCP) | Not handled — read by the cloud SDK from the environment | To the cloud KMS endpoint | No | No |
| Telemetry, usage, errors | **None** | **None** | **None** | **None** |

**Logging.** None of the three SDKs emit logs. go and ts return/throw errors; py declares a `logging`
logger under `dnsid` but never writes to it. Error messages carry domain names and key thumbprints, never
key material or tokens.

## Local files: `~/.dnsid`

| Property | Value |
|---|---|
| Location | `$DNSID_CONFIG_DIR`, else `~/.dnsid`. Layout: `config.json` (current-identity pointer) + `<domain>/{config.json,keys.json[,entity key]}` |
| Writer | The DNSid CLI (out of scope here) and the SDK local key provider on generation/rotation |
| Permissions | Files created `0600`, `O_EXCL`, written atomically via temp file + rename (go `keyprovider.go`, ts `local-key-provider.ts`, py `local_key_provider.py`) |
| Format | Plaintext JSON (JWK private keys) |
| Encryption at rest | **None. No passphrase option.** Protection is file mode + OS user boundary only |
| Production alternative | AWS KMS (go, ts, py) / GCP KMS (go, ts, py) providers: private key material remains in the remote KMS service; the Google implementation requires SOFTWARE Ed25519 protection, not HSM protection. |

**Position:** local keys are stored unencrypted. Accepted: the local provider is for development/single-host use;
KMS providers are recommended for production. Same posture as `ssh-keygen` without a passphrase, `gcloud`, `aws`
CLI credential files.

## Known Foundry design (not shipped coverage)

The [Foundry create/active design](../sdk-design/13-known-foundry.md) adds
these data flows. They are design requirements, not shipped coverage.

- Registry requests carry the organization credential, account name, public JWK,
  replay key, proof signature, and ISSUANCE countersignature. The name is not
  published. Public DNS, JWKS, status, and log requests carry no credentials.
- Owner-only recovery files hold registry/org/name, provider references, public
  keys, identity and domain, proof and submission bytes, outcomes, and publication
  fields. They hold no credentials or private keys. Bindings document retention,
  backups, and the limits of container-local storage.
- `Create` never creates or selects a key; an empty provider returns `KEY_MISSING`.
  Private material stays in the provider. Loading configuration alone creates no keys
  or identities.

## In-memory caches

| Cache | Contents | Lifetime | Persistence |
|---|---|---|---|
| Verified-domain cache (`IdentityCache`, `_InMemoryCache`) | `VerifiedDomain`: domain, keys, status, evidence expiry | Until evidence expiry or process exit; bounded capacity | Interface is pluggable; if an integrator persists it, that store and its retention are theirs |
| tlog checkpoint store | Latest trusted checkpoint per log | Process lifetime | Same — memory default, interface for persistence |

Retention: nothing is retained by the SDKs beyond process lifetime except the `~/.dnsid` files the
integrator explicitly creates. No deletion process is needed on the SDK side.
