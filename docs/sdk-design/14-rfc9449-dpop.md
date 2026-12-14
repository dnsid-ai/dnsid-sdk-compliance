# RFC 9449: Demonstrating Proof of Possession (DPoP)

## Draft status and scope

This is an initial SDK design draft for
[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html). It describes reusable
SDK capabilities, required DPoP behavior, and decisions still needed before
implementation. It is not an implementation or conformance claim.

DPoP sender-constrains OAuth access tokens and, in specified cases, refresh
tokens to a client-held asymmetric key. A client sends a signed proof for each
HTTP request. A resource server checks both the proof and the token's binding
to that key. A proof alone does not authenticate a DNSid domain or grant access.

The proposed initial scope is proof creation, token-endpoint proof verification,
and protected-resource proof verification. OAuth integration is explicit and
additive. This document does not require a new authorization server, grant type,
DNS record, key-discovery endpoint, or DNSid protocol change. Authorization-code
and Pushed Authorization Request (PAR) integration are deferred, not implicitly
covered by the initial scope.

RFC requirements below cite their source sections. Additional SDK choices are
identified as proposals; unresolved choices are listed at the end.

## Existing building blocks

The SDKs already have the cryptographic primitives needed for DPoP. No new
asymmetric key family is required.

| Requirement | Existing foundation | DPoP-specific work |
|---|---|---|
| Asymmetric key pair | Local key providers support Ed25519 and ECDSA P-256. | Select a key accepted by the recipient; define token/key lifetime ownership. |
| JWS signing and verification | JOSE primitives support `EdDSA` and `ES256`. | Use DPoP headers, claims, and verification policy. |
| Embedded public key | `KeyProvider.SigningKey()` returns a public JWK. | Serialize a public-only `jwk` protected-header member. |
| Key binding | RFC 7638 JWK thumbprints. | Compare the proof key's SHA-256 thumbprint with authenticated `cnf.jkt`. |
| Token binding | SHA-256 and unpadded base64url encoding. | Compute and verify `ath` over the exact access-token value. |
| Proof identifiers | Cryptographically random identifiers. | Generate a fresh `jti` for every proof. |
| Parsing and verification bounds | Strict JOSE parsing and shared resource-budget contracts. | Apply DPoP-specific header, claim, size, and time checks. |
| OAuth exchange and token verification | Existing OIDC discovery, exchange, and issuer-token helpers. | Add explicit DPoP exchange behavior; current exchange contracts require Bearer responses. |
| Replay integration | WBA has a caller-supplied atomic replay-policy pattern. | Track DPoP `jti`, separately from server-provided nonce validation. |

These are source-level reuse candidates, not evidence of DPoP interoperability.
An authorization server must also support the selected algorithm and token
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

The proposed initial algorithm set is `ES256` with P-256 and `EdDSA` with
Ed25519, matching existing JOSE support. RFC 9449 does not require this exact
set. Verification needs a local algorithm allowlist; signing also needs a key
compatible with the recipient's policy. Reject `none`, symmetric algorithms,
unsupported algorithms, and algorithm/key mismatches.

Use JOSE algorithm identifiers, not RFC 9421 algorithm names. ES256 signatures
use JWS's fixed-width `R || S` encoding, not ASN.1 DER. Existing key-provider
adapters remain responsible for returning the correct signature bytes.

RFC 9449 permits a client-chosen key and does not require its publication in
DNSid `ku` or any JWKS endpoint. The draft proposes explicit key-provider
injection, allowing a dedicated DPoP key without creating a DNSid identity.
It does not require a dedicated key or automatically select the operational
identity key.

A dedicated key avoids coupling OAuth token use to DNSid operational rotation.
Reusing `ku` also exposes a key that authorizes operational KEY_ROTATION to an
additional signing workload. Using the accountable-entity `ek` key is outside
this profile.

The client must keep the selected key usable for the lifetime of its bound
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
| Claims | `jti` | Fresh opaque identifier with negligible collision probability. Use at least 96 random bits or a UUIDv4. |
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
header or claim. Token-endpoint proof creation omits `ath`; protected-resource
proof creation requires the access token.

Serialize only public key material. On receipt, reject private-key members
rather than stripping them and accepting the proof. Validate key structure and
any supplied algorithm, use, and operation restrictions before verification.

## Proposed public surface

Names are language-neutral draft names, not settled exports.

| Operation | Inputs | Result |
|---|---|---|
| `CreateDPoPProof` | Explicit token-endpoint or protected-resource purpose, request method and absolute URI, selected key provider, optional server nonce; exact access token for resource access. | Compact DPoP JWT. |
| `VerifyDPoPProof` | Request with original header multiplicity, trusted absolute target URI, explicit token-endpoint or protected-resource purpose, local time/algorithm policy, nonce and replay dependencies; validated token evidence or a caller-supplied token validator for resource access. | Verified proof key, SHA-256 thumbprint, and checked proof claims. |

Creation rejects a missing or empty access token for protected-resource use and
any access-token argument for token-endpoint use. Never infer the purpose from
the presence of a token.

A verified proof result is not a `VerifiedDomain`, verified access token, or
authorization decision. The resource-access purpose must reject missing token
validation evidence; it must not silently run token-endpoint checks instead.

For resource access, require trusted validation evidence for the exact token
extracted from `Authorization`. That evidence includes its
DPoP binding, validity, and authorization context. It comes from issuer signature
verification or authenticated introspection, not a decoded unverified JWT or an
untrusted request field. The final API must make this trust boundary explicit.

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
   implements no critical extensions or detached/unencoded payloads.
4. Verify the signature against that embedded key. Do not follow `jku`, `x5u`,
   or other proof-controlled discovery references.
5. Match `htm` to the actual request method and `htu` to the trusted target URI,
   excluding query and fragment. Apply RFC 3986 syntax- and scheme-based
   normalization as recommended by RFC 9449 section 4.3. Do not lowercase paths
   or decode reserved delimiters into different resources.
6. Require freshness within the configured finite age/skew window. This draft
   proposes checking `iat`; a server-timestamped nonce alternative would need
   an explicit policy. Do not depend on an `exp` claim for proof freshness.
7. The server decides whether to issue a nonce. Once it supplies one to the
   client, reject proofs with a missing, invalid, or stale nonce (RFC 9449
   sections 4.3 and 11.3).
8. For resource access, verify `ath` before invoking any caller-supplied token
   validator. This avoids introspection for proofs that fail local checks.
   Require validation evidence and compare the proof key's RFC 7638 SHA-256
   thumbprint with authenticated `cnf.jkt`. Independently require the token's issuer,
   audience, expiry, active state where applicable, and application permissions.
9. Apply the replay policy atomically before returning. Recheck proof, token,
   and nonce validity after dependencies complete so slow verification cannot
   return expired evidence.

The host must supply the externally visible target URI through trusted server
configuration or authenticated proxy metadata. Do not trust arbitrary incoming
`Forwarded`, `X-Forwarded-*`, or authority fields to reconstruct it.

## OAuth and HTTP integration

DPoP requires HTTPS and does not protect request bodies, query parameters, or
general headers. It does not replace HTTP Message Signatures when an application
needs integrity for those components (RFC 9449 sections 3 and 11.7).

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
presented as Bearer (section 7.2). The proposed client integration requires DPoP
protection and rejects Bearer token responses rather than silently downgrading.
Existing Bearer-only OIDC behavior remains unchanged when DPoP is not selected.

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
as WBA's single-use request nonces. For replay detection, the draft proposes an
atomic check-and-record of `(proof-key thumbprint, jti)` within the verifier's
protection space, retained through the proof acceptance deadline including skew.
Replicas accepting the same requests need shared replay state or an equivalent
guarantee. Store failures reject; time checks alone do not detect replay.
RFC 9449 requires limited proof lifetimes but does not mandate this exact replay
store design.

Generate a fresh proof for every retry, including a nonce-challenge retry.
Transport helpers must bound retries under one overall deadline and must not
follow redirects or resend a prepared proof automatically. A caller can prepare
a new request for an approved target. A new proof does not make repeating an
application operation safe; automatic retry policy must account for body
replayability and whether the server might already have performed the operation.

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

No DNSid-specific delegation, embedded domain claim, or direct proof-key-to-`ku`
binding is proposed here. Such behavior would need separate authenticated
binding rules beyond RFC 9449.

## Configuration and resource bounds

DPoP settings belong to this profile, not `DnsidConfig`. Reuse the shared
[configuration ownership](README.md#profile-configuration-ownership) and
[resource-budget](README.md#verification-resource-budgets) contracts. Validate
and snapshot policy before work. Age limits must be positive and finite; skew
must be finite and non-negative, with explicit zero preserved.

Bound proof/header/claim sizes, JWK parsing, identifier and nonce lengths,
replay-store allocation, nonce state, and verification concurrency before costly
work. Network integration shares a finite deadline across discovery, exchange,
nonce retries, token validation, and optional DNSid verification. Do not log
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
- Invalid signatures, stale/future proofs, zero skew, and expiry during work.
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

These are proposed coverage requirements. This draft adds no executable vectors
and makes no claim that existing tests establish these behaviors.

## Open decisions

1. Final public API and token-validation evidence contract, including whether
   JWT validation and introspection remain entirely caller-owned initially.
2. Default proof age, clock skew, input limits, and replay-store ownership.
3. Final initial algorithm policy and a target issuer for interoperability
   checks; existing Ed25519/P-256 support does not establish issuer support.
4. Exact opt-in integration with OIDC exchange and nonce handling, without
   changing existing Bearer contracts or adding a general OAuth client.
5. Token/key persistence ownership and deployment guidance for dedicated versus
   shared operational keys. Non-extractable browser keys and cloud-provider
   support need separate capability checks.
6. Later authorization-code binding with `dpop_jkt` and PAR support under
   RFC 9449 section 10, without replacing PKCE or claiming those flows today.
