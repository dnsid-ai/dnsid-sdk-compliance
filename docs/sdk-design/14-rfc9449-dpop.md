# RFC 9449: Demonstrating Proof of Possession (DPoP)

## Draft status and scope

This is an initial SDK design draft for
[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html). It describes reusable
SDK capabilities and the initial design decisions. It does not claim
implementation or conformance.

DPoP sender-constrains OAuth access tokens and, in specified cases, refresh
tokens to a client-held asymmetric key. A client sends a signed proof for each
HTTP request. A resource server checks both the proof and the token's binding
to that key. A proof alone does not authenticate a DNSid domain or grant access.

This draft also proposes using the proof format and checks in RFC 9449
sections 4.2–4.3 for standalone request authentication. The caller supplies
trust rules without requiring an OAuth exchange or authorization decision.
The same rules can supplement OAuth protected-resource verification.
This document does not require a new authorization server, grant type,
DNS record, key-discovery endpoint, or DNSid protocol change. Authorization-code
and Pushed Authorization Request (PAR) integration are deferred, not implicitly
covered by the initial scope.

RFC requirements below cite their source sections. SDK defaults and the ANS
composition example are local policy, not RFC requirements.

## Existing building blocks

The SDKs already have the cryptographic primitives needed for DPoP. No new
asymmetric key family is required.

| Requirement | Existing foundation | DPoP-specific work |
|---|---|---|
| Asymmetric key pair | Local key providers support Ed25519 and ECDSA P-256. | Select a key accepted by the recipient; preserve the binding for the credential lifetime. |
| JWS signing and verification | JOSE primitives support `EdDSA` and `ES256`. | Use DPoP headers, claims, and verification policy. |
| Embedded public key | `KeyProvider.SigningKey()` returns a public JWK. | Serialize a public-only `jwk` protected-header member. |
| Key binding | RFC 7638 JWK thumbprints. | Compare the proof key's SHA-256 thumbprint with authenticated `cnf.jkt`. |
| Token binding | SHA-256 and unpadded base64url encoding. | Compute and verify `ath` over the exact access-token value. |
| Proof identifiers | Cryptographically random identifiers. | Generate a fresh `jti` for every proof. |
| Parsing and verification bounds | Strict JOSE parsing and shared resource-budget contracts. | Apply DPoP-specific header, claim, size, and time checks. |
| OAuth exchange and token verification | Existing OIDC discovery, exchange, and issuer-token helpers. | Add explicit DPoP exchange behavior; current exchange contracts require Bearer responses. |
| Replay integration | WBA has a caller-supplied atomic replay-policy pattern. | Track DPoP `jti`, separately from server-provided nonce validation. |

These are source-level reuse candidates, not evidence of DPoP interoperability.
For OAuth, the authorization server must support the algorithm and token
binding; having a suitable key pair does not establish that support.

## Standards and dependencies

- RFC 9449: DPoP proofs, OAuth token binding, nonce challenges, and HTTP use.
- RFC 7515, RFC 7517, RFC 7518, and RFC 7519: JWS, JWK, algorithms, and JWT.
- RFC 7638 and RFC 7800: JWK thumbprints and JWT confirmation semantics.
- RFC 3986: URI comparison and normalization.
- RFC 6749, RFC 6750, RFC 7662, and RFC 8414: OAuth, challenges,
  introspection, and authorization-server metadata where integrated.
- RFC 8725: JWT security and separation between token types.

Reuse [`KeyProvider`](01-core-identity-manager.md#keyprovider-interface), JWK
values, and lower-level [JOSE primitives](03-jose-jwt-jws.md). Proof verification
uses the embedded public key and does not require `IdentityResolver`. DPoP does
not depend on RFC 9421 signature-base construction or WBA directory discovery.

Do not implement DPoP by calling the existing DNSid `CreateJWT`, `VerifyJWT`,
`CreateJWS`, or `VerifyJWS` profile methods. Their domain, key-ID, header, and
claim rules differ. Reuse their underlying parsing and cryptography without
changing existing profile acceptance rules.

## Keys and algorithms

The initial algorithm set is `ES256` with P-256 and `EdDSA` with
Ed25519, matching existing JOSE support. RFC 9449 does not require this exact
set. Verification needs a local algorithm allowlist; signing also needs a key
compatible with the recipient's policy. Reject `none`, symmetric algorithms,
unsupported algorithms, and algorithm/key mismatches.

Use JOSE algorithm identifiers, not RFC 9421 algorithm names. ES256 signatures
use JWS's fixed-width `R || S` encoding, not ASN.1 DER. Existing key-provider
adapters remain responsible for returning the correct signature bytes.

RFC 9449 permits a client-chosen key and does not require its publication in
DNSid `ku` or any JWKS endpoint. The caller explicitly supplies a `KeyProvider`
and owns key selection, persistence and rotation. The SDK never selects a
DNSid key automatically. Any provider that exposes the public JWK and signs
the JWS input with the matching key in the required format can participate.
Private-key export and provider-specific SDK integration are unnecessary.

A dedicated key avoids coupling OAuth token use to DNSid operational rotation.
Reusing `ku` also exposes a key that authorizes operational KEY_ROTATION to an
additional signing workload. Using the accountable-entity `ek` key is outside
this profile.

For OAuth, keep the selected key usable for the lifetime of its bound
credentials. In particular, refresh tokens issued to public clients are bound
to the original DPoP key (RFC 9449 section 5). Rotating a provider's active key
does not rebind existing tokens. Do not silently switch keys, generate a
replacement after restart, or sign with superseded keys to recover token use.

Proof creation must bind the protected-header JWK to the key that actually
signs. Concurrent activation must produce a valid matching-key proof or an
explicit failure. A successful signature under a different current key is not
valid output. Token/key association must also survive client retries and restart
where credentials are persisted.

## Proof wire format

RFC 9449 sections 4.1 and 4.2 require one compact signed JWT in the `DPoP`
request header. Header field names are case-insensitive; JWT values are not.

| Location | Member | Requirement |
|---|---|---|
| Protected header | `typ` | `dpop+jwt`. |
| Protected header | `alg` | Allowed asymmetric JWS algorithm compatible with the key. |
| Protected header | `jwk` | The client's public JWK, with no private key material. |
| Claims | `jti` | Fresh opaque identifier with negligible collision probability. The SDK generates 128 cryptographically random bits. |
| Claims | `htm` | HTTP method of this request. Methods are case-sensitive. |
| Claims | `htu` | Absolute HTTP target URI without query or fragment. |
| Claims | `iat` | Proof creation time as a NumericDate. |
| Claims | `ath` | Required for protected-resource access: unpadded base64url of SHA-256 over the ASCII access-token value. |
| Claims | `nonce` | Required when the receiving server has supplied a DPoP nonce. |

The SDK generates `jti` and `iat`. It derives `htm`, `htu`, and, where needed,
`ath` from the actual outgoing request and token. Application-supplied extra
claims must not override these values or the selected nonce.

DPoP does not require `iss`, `sub`, `aud`, `exp`, or `kid`. An embedded JWK
without `kid` is valid; do not apply DNSid JWKS inventory requirements to it.
Do not add a domain-qualified key ID or infer a DNSid domain from an optional
header or claim. Only protected-resource proofs carry `ath`.

Serialize only public key material. On receipt, reject private-key members
rather than stripping them and accepting the proof. Validate key structure and
any supplied algorithm, use, and operation restrictions before verification.

## Proposed public surface

Names are language-neutral draft names, not settled exports.

| Operation | Inputs | Result |
|---|---|---|
| `CreateDPoPProof` | Purpose, profile policy, method and absolute URI, explicit key provider, optional server nonce, permitted extra headers and claims; exact access token for protected resources. | Compact DPoP JWT. |
| `VerifyDPoPProof` | Purpose, profile policy, request preserving header multiplicity and raw target, trusted absolute target URI, nonce and replay dependencies; caller-supplied token evidence or validator for protected resources. | Verified public JWK, RFC 7638 SHA-256 thumbprint, and checked claims. |

The caller selects the purpose and policy from trusted configuration before
processing the request. Never infer either from the proof, token, or a failed
check. Do not retry under another purpose or a less restrictive policy.

- **Standalone:** verify request possession without OAuth. Reject access-token
  inputs, presented access tokens and `ath`. No grant or client authentication
  semantics apply.
- **Token endpoint:** omit `ath` and reject access-token arguments. Preserve
  OAuth client authentication and grant handling.
- **Protected resource:** require a nonempty access token and matching `ath`.
  Verification also requires authenticated token binding, even when a separate
  protocol authenticates the caller.

A successful result is not a `VerifiedDomain`, verified token, or authorization
decision. Standalone and token-endpoint proofs can look identical on the wire;
use distinct targets or enforce a signed profile discriminator where needed.

For resource access, require trusted validation evidence for the exact token
extracted from `Authorization`. That evidence includes its
DPoP binding, validity, and authorization context. The caller owns JWT validation
or authenticated introspection. It supplies trusted evidence bound to the
exact token or a validator that returns it. The SDK checks `ath` and `cnf.jkt`;
a decoded unverified JWT or untrusted request field is never evidence.

### Profile policy

Use the same two operations for all profiles. A local policy can narrow the
algorithm set, set size and time limits, select target normalization and replay
rules, and supply two checks. It cannot disable the chosen purpose's checks.
Apply the same normalization to the original target on creation and verification.
Replay policy selects the store scope, entry key and retention deadline; the
SDK controls when the atomic check-and-record runs.

- On creation, accept only explicitly allowed additional protected header and
  claim names. Reject duplicates and collisions before signing. Reserve
  `typ`, `alg`, `jwk` and `jti`, `htm`, `htu`, `iat`, `ath`, `nonce` in their
  respective objects even when omitted. Extensions cannot change key selection,
  JWS encoding or critical-extension handling.
- By default serialize only the public JWK members used for the RFC 7638
  thumbprint. Do not change the provider's JWK. On receipt validate the
  original member sets before any projection. A profile may require exact
  header and nested JWK member sets.
- **Before signature:** a local check inspects the untrusted protected header
  and claims for structure and key consistency. Run it on creation before
  signing and on receipt before signature verification. It cannot replace the
  embedded key, fetch trust evidence or establish identity.
- **After signature:** a caller check receives the signed header and claims,
  verified key and thumbprint, and request context. It must finish all required
  external trust and content checks before the SDK commits replay state.

Pass read-only snapshots to both checks. Reject incomplete policy configuration,
check failures and timeouts. Neither check may act on the request or commit
replay state. The caller can capture protocol-specific dependencies in the
checks; the SDK needs no certificate, registration or log interfaces.

## Proof verification

For protected-resource requests, require exactly one `Authorization` field
containing one credential matching `"DPoP" 1*SP token68` (RFC 9449 section 7.1).
Match the scheme case-insensitively. Reject duplicate or combined credentials.
Use the unchanged `token68` bytes for both `ath` and token validation.

Apply RFC 9449 section 4.3 with DPoP-specific rules:

1. Require exactly one `DPoP` field containing one well-formed compact JWS.
   Reject duplicate fields or combined values, even if one proof is valid.
2. Enforce bounded, strict base64url and JSON parsing. Require object headers
   and claims, reject duplicate JSON members, and validate claim types without
   coercion. Require non-empty string `jti`, `htm`, and `htu`, and a finite
   numeric `iat`, not a Boolean or string.
3. Require `typ=dpop+jwt`, an allowed asymmetric `alg`, and a valid public
   `jwk`. Apply this profile's own header rules. The proposed initial profile
   implements no critical extensions or detached/unencoded payloads. Run the
   before-signature check here.
4. Verify the signature against that embedded key. Do not follow `jku`, `x5u`,
   or other proof-controlled discovery references.
5. Match `htm` to the actual request method and `htu` to the trusted target URI,
   excluding query and fragment. By default apply RFC 3986 syntax- and scheme-based
   normalization as recommended by RFC 9449 section 4.3. Do not lowercase paths
   or decode reserved delimiters into different resources.
   For protected resources, check `ath` against the extracted token now.
6. Check `iat` against the selected freshness window. Do not depend on an
   `exp` claim or a server timestamp in a nonce for proof freshness.
7. The server decides whether to issue a nonce. Once it supplies one to the
   client, reject proofs with a missing, invalid, or stale nonce (RFC 9449
   sections 4.3 and 11.3).
8. For protected resources, obtain validation evidence now, invoking the token
   validator only after local checks pass. Compare the verified key's thumbprint
   with authenticated `cnf.jkt`. Require the token's issuer, audience, expiry,
   active state where applicable, and application permissions.
9. Run the after-signature check. Require all evidence to remain valid through
   completion, including any caller-supplied validity deadlines.
10. Recheck freshness and atomically check and record replay state last. Reject
    duplicates and store failures. Recheck time limits after slow dependencies,
    including the store, before returning success.

The host must supply the externally visible target URI through trusted server
configuration or authenticated proxy metadata. Do not trust arbitrary incoming
`Forwarded`, `X-Forwarded-*`, or authority fields to reconstruct it.

## OAuth and HTTP integration

DPoP requires HTTPS. The base claims do not protect request bodies, query
parameters or general headers. DPoP does not replace HTTP Message Signatures
for integrity of those components (RFC 9449 sections 3 and 11.7).

At the token endpoint, attach the proof independently of grant and client
credentials. Preserve existing client authentication. An invalid proof uses
`invalid_dpop_proof`; nonce challenges use the behavior below. A successful
DPoP-bound token response uses `token_type=DPoP` (section 5).

When a public client presents a valid DPoP proof, the authorization server must
bind any refresh token it issues to the verified proof key. On each redemption,
the server must require a valid proof and match its key to the stored binding
before issuing tokens (RFC 9449 section 5). The OAuth integration owns this
check; token-endpoint proof verification alone cannot establish the binding.

At a protected resource, send exactly one `Authorization: DPoP <access-token>`
field and one `DPoP` proof field. An attachment helper must reject existing
Authorization or DPoP fields, including empty fields and client defaults,
before signing or sending; it must not replace or combine credentials. This
Authorization conflict rule does not prohibit token-endpoint client credentials.

Resource servers supporting both Bearer and DPoP must reject a DPoP-bound token
presented as Bearer (section 7.2). OIDC exchange requires explicit opt-in
to DPoP. Once selected, reject Bearer token responses rather than silently
downgrading. Otherwise the existing Bearer-only contract remains unchanged.

Use issuer metadata `dpop_signing_alg_values_supported` and resource challenges'
`algs` values when available, intersected with local policy and key capability.
Client registration's `dpop_bound_access_tokens` setting, when supported by the
server, requires DPoP on token requests. None of these advertisements replaces
proof or token verification.

JWT access tokens convey `cnf.jkt` in signed claims. Opaque access tokens can
convey it through authenticated introspection (section 6). A DPoP proof is not
required on the introspection request itself. ID tokens are not access tokens.

## Nonces, replay, and retries

Server nonces are opaque, unpredictable values using RFC 9449 section 8.1's
syntax. Reject multiple `DPoP-Nonce` response fields. A nonce may arrive on a
successful response and must be used on subsequent requests to that server.

Authorization-server challenges use HTTP 400 with OAuth error
`use_dpop_nonce` and a `DPoP-Nonce` field. Resource-server challenges use HTTP
401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"` and `DPoP-Nonce`.
Preserve these semantic errors for callers. Browser integrations must expose
`DPoP-Nonce` and `WWW-Authenticate` through CORS response policy.

Client nonce state must be isolated by issuing server and server role. Do not
send an authorization server's nonce to a resource server, another issuer, or
an unrelated origin. Nonce state is separate from OIDC ID-token nonces.

DPoP server nonces can be reused with different proofs. They must not be treated
as WBA's single-use request nonces. Verification requires a caller-supplied
atomic replay store. By default, check and record `(proof-key thumbprint, jti)`
within the verifier's protection space through the last acceptable proof time
plus grace. Replicas accepting the same requests must share replay state.
Reject missing, unavailable or full stores. The SDK controls commitment and
does not supply distributed storage. RFC 9449 requires limited proof lifetimes
but does not mandate this store design.

Return nonce challenges to the caller without automatic retry. Never follow
redirects or resend a prepared proof automatically. A caller retry requires
a fresh proof, an approved target and the remaining overall deadline. Check
body replayability and whether the server might already have acted.

## DNSid integration boundary

DPoP does not require the proof key to match the token issuer's signing key or a
DNSid operational key. `cnf.jkt` identifies the token holder's key, not the
issuer's key.

Existing DNSid assertions can authenticate an agent during token exchange while
a separately supplied DPoP proof constrains the resulting token. At resource
access, optional DNSid-subject verification continues to follow
[09](09-oidc-federation.md) and the
[shared identity contracts](README.md#identity-resolution), including acceptance,
freshness, and current application-peer evidence. Proof verification alone
cannot return or substitute for successful DNSid verification.

A caller can require a match to a separately verified DNSid operational key.
Compare RFC 7638 SHA-256 thumbprints, never key IDs. The SDK does not infer
that binding from the proof or define delegation.

## Composition example: ANS Method B

This example maps ANS-6 (`spec/ans-6-agent-authentication.md`) sections
7.2–7.8 and 7.13 to caller policy. It adds no ANS mode. Use **standalone** without
OAuth, or **protected resource** with all OAuth checks, including `cnf.jkt`.
Use one parser for the token bytes. In the standalone example reject
`Authorization` and `ath`; never fall back to standalone on a token error.

### Request and proof policy

- At startup require an authority allowlist or a trusted external authority
  joined to each request's actual path. Reject untrusted authorities and
  repeated `DPoP`, `Authorization`, `X-SCITT-Receipt` or `X-ANS-Status-Token`
  fields before proof work. Never use a constant target for multiple paths.
- On both sides lowercase scheme and host, drop the default port, query and
  fragment, and replace an empty path with `/`. Preserve every other path byte,
  including dot segments and percent escapes. Require the signed `htu` to equal
  that target. Reject if the original path is unavailable. Keep authority-bearing
  parameters out of the query.
- Bound the proof before parsing (8 KiB in the reference profile). Require
  Unix seconds and `abs(now - iat) <= skew` (default 120 seconds), without
  adding a separate age allowance. Limit `jti` to 128 bytes.
- Inject the agent's P-256 signing provider. Require exactly `typ=dpop+jwt`,
  `alg=ES256`, `jwk` and `x5c`. The JWK contains exactly `kty=EC`, `crv=P-256`,
  `x` and `y` (32 bytes each, unpadded base64url). The caller supplies `x5c`
  as an array of one standard-base64 DER Identity Certificate.
- Before signature work the caller checks the leaf's validity interval under
  the profile's skew policy and compares its P-256 coordinates byte-for-byte
  with the JWK. Require a well-formed `ans_content_digest` and, if present,
  integer `ans_profile` equal to 1. Absence means revision 1. Ignore unknown
  payload claims. The closed header set and ANS registration trust in place
  of normal `x5c` path validation are ANS-specific deviations (ANS-6 §7.9).

### Caller checks after signature and before replay

1. Verify the live ANS registration, status token and transparency receipt
   under ANS-6 §7.5. Require the receipt unless explicitly waived; always
   verify a supplied receipt. Match the leaf DER SHA-256 fingerprint against
   `validIdentityCerts`, the `ans://` SAN host against the authenticated name,
   and the receipt's full versioned name and agent identifier as applicable.
2. For the dual-identity use case, independently verify the expected DNSid
   under draft-ihsanullah-dnsid-01, “Operational Key Service” and “Interactive
   Verification”, and the [shared identity contracts](README.md#identity-resolution).
   Require fresh ACTIVE status, applicable peer and bilateral binding evidence,
   and exactly one current operational signing key at `ku`. Check algorithm
   compatibility and compare its RFC 7638 SHA-256 thumbprint with the verified
   proof key's. The caller owns the identity mapping. A matching name, `kid`,
   certificate fingerprint or superseded key cannot establish this binding.
3. Only after trust succeeds, enforce content limits and compare the signed
   `ans_content_digest` with unpadded base64url SHA-256 of the received content.
   The signer supplies this claim on every request, including the digest of
   zero bytes for empty content. Both sides hash after transfer decoding but
   before content decoding (gzip stays compressed). Finish any streaming
   comparison before replay commitment or application use. A `Content-Digest`
   header cannot substitute for the claim.

Finally, atomically record a fixed-width digest of `jti` across all replicas
serving the same authority, not separately per key. Retain it through at least
`iat + skew + grace` (for example, five seconds of grace). Reject on capacity
or error; never evict live entries to admit a proof.

## Initial design decisions and defaults

The SDK uses the same two operations and validation callbacks for all profiles.
The following defaults apply unless the selected profile specifies otherwise.

| Setting | SDK default |
|---|---|
| Proof freshness | `now - 120 s <= iat <= now + 30 s` |
| Compact proof size before parsing | 8 KiB maximum |
| `jti` | 128 random bits on creation; 128 UTF-8 bytes maximum on receipt |
| Replay retention | Through `iat + maximum age + 5 s` (grace) |
| Server nonce | Optional until issued, then required |

Future skew does not extend the maximum age. Method B replaces the freshness
window with its symmetric bound and uses that bound for replay retention.

### Configuration and resource bounds

DPoP settings belong to this profile, not `DnsidConfig`. Reuse the shared
[configuration ownership](README.md#profile-configuration-ownership) and
[resource-budget](README.md#verification-resource-budgets) contracts. Validate
and freeze the selected policy for each operation. Age limits must be positive
and finite; skew and grace must be finite and non-negative. Preserve explicit zero
where allowed.

Bound proof/header/claim sizes, JWK parsing, identifier and nonce lengths,
replay-store allocation, nonce state, and verification concurrency before costly
work. Network integration shares a finite deadline across discovery, exchange,
nonce retries, token validation, caller checks and replay storage. Do not log
access tokens, complete proofs, or private key material in errors.

## Planned conformance coverage

Shared vectors should cover exact JWS inputs and signatures for both proposed
algorithms, RFC 7638 thumbprints, and `ath` bytes. Native profile checks must
also cover:

- Missing, duplicate, malformed, oversized, or incorrectly typed proof fields;
  private JWKs; unsupported algorithms and extensions; algorithm/key mismatch.
- Public JWKs without `kid`; no required DNSid claims or domain discovery;
  rejection of other JWT/JWS profile types as DPoP proofs.
- Method case, URI normalization, query/fragment exclusion, reserved escapes,
  and trusted-proxy URI reconstruction.
- Invalid signatures, inclusive age and future-skew boundaries, zero skew,
  expiry during work, proof size at and above 8 KiB, and missing replay storage.
- Missing or unexpected access-token arguments for the selected purpose;
  mixed-case DPoP schemes; duplicate, combined, or malformed credentials.
- No validator call for malformed, expired, or `ath`-mismatched proofs.
- Public-client refresh with the original key, a different key, or no proof.
- Correct `ath` with wrong `cnf.jkt`, correct key binding with wrong `ath`,
  unverified token claims, and expired/inactive/wrong-audience access tokens.
- Nonce omission after issuance, invalid nonces, successful-response nonce updates,
  cross-server isolation, repeated nonce with fresh `jti`, replay races, and
  replay-store failure.
- Token-endpoint and resource-server error/challenge differences, header
  conflicts, Bearer downgrade rejection, fresh retry proofs, and redirect refusal.
- Key activation during signing, token/key mismatch after rotation, restart
  with persisted credentials, and failed key-provider operations.

Exercise the composition contract with caller-supplied Method B checks:

- Standalone success without OAuth; composed success with OAuth; no fallback
  on unexpected `ath`, missing token, invalid binding or failed profile checks.
- Reserved-field collisions, minimal signing JWK without provider mutation,
  extra header or JWK members, multiple leaves, expired or mismatched leaf
  before signature work, unsupported revision and ignored unknown claims.
- Raw paths differing only by escapes or dot segments, default ports, empty
  paths, untrusted authority and duplicate evidence fields.
- Failed registration, stale DNSid status or rotated `ku` prevents hashing.
  Missing, malformed or changed content digests reject; cover empty and gzip
  content. No failed trust or content check consumes a replay entry.
- Exact skew and 128-byte identifier boundaries, grace retention, saturation,
  and concurrent reuse across replicas and keys. Only one request succeeds.

These are proposed coverage requirements. This draft adds no executable vectors
and makes no claim that existing tests establish these behaviors.

## Deferred work

Automatic nonce retries and authorization-code binding with `dpop_jkt` and
PAR (RFC 9449 section 10) are outside the initial scope. Code binding does
not replace PKCE. Interoperability checks against particular OAuth issuers
and signing providers are not prerequisites for the interface design.
