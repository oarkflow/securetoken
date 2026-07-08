# Security and compliance alignment

This package is designed to align with modern application-security guidance, but source code alone does not make a product formally certified. Formal compliance for FIPS 140, SOC 2, ISO 27001, PCI DSS, HIPAA, or similar regimes depends on deployment controls, runtime cryptographic module validation, key custody, monitoring, change management, and third-party assessment.

## Implemented controls

| Area | Implemented |
| --- | --- |
| JWT algorithm confusion | No token-selected algorithm. Protocol prefix maps to fixed implementation. |
| Unsigned JWT/`alg=none` | Not supported. |
| Authenticated encryption | `s1.local` and `s1.seal` use AES-256-GCM. |
| Nonce safety | Random 96-bit AES-GCM nonce plus per-key usage cap in `LocalCodec`. |
| Token authentication | Ed25519 public tokens and HMAC-SHA256 symmetric auth tokens. |
| PAE binding | Header, payload/body, footer, and implicit assertion are cryptographically bound. |
| Strict claims | Duplicate registered claims are rejected; unknown claims can be rejected with `RejectUnknownClaims`. |
| Required claims | Policy can require `exp`, `sub`, `iat`, and `jti`; strict profiles require all of them. |
| Issuer/audience | Exact issuer/audience validation. |
| TTL and clock skew | Max TTL and leeway support. |
| Access token revocation | `RevocationChecker`/`RevocationStore` with JTI, session, family, and subject blacklist support. Use Redis/SQL in multi-node systems. |
| Refresh token rotation | `ReplayChecker` consume-on-validation semantics for one-time refresh tokens; optional family revocation on reuse. |
| Key purpose | Typed keys enforce public/auth/local/seal purpose in high-level APIs. |
| Key rotation | Key ring supports add, rotate, retire, compromise, active-key lookup, and key-store verification by authenticated footer `kid`. |
| API keys | High-entropy generated keys, checksum, lookup prefix, keyed hash storage, revocation, expiry, scope metadata. |
| Password storage | Argon2id default; PBKDF2-HMAC-SHA256 FIPS-oriented mode; salt, pepper, rehash detection, blocklist support. |
| Password rules | Length-first policy and blocklist checking; no forced composition rules. |
| Parser robustness | Token size cap, malformed token rejection, fuzz tests, duplicate-claim rejection. |

## Profiles

### OWASP-style password profile

Use `password.OWASPPolicy(pepper, blocklist)`. It selects Argon2id by default.

### FIPS-oriented password profile

Use `password.FIPSPolicy(pepper, blocklist)`. It selects PBKDF2-HMAC-SHA256 with 600,000 iterations. This is FIPS-oriented but not a FIPS certification; certification depends on the cryptographic module/runtime.

### Strict access token profile

Use `securetoken.StrictAccessPolicy(issuer, audience, revocation)` for reusable access tokens. Do not attach a consume-on-validation replay checker to normal access tokens.

It requires:

- `exp`
- `sub`
- `iat`
- `jti`
- issuer
- audience
- max TTL
- revocation/blacklist checks
- unknown claim rejection by default
- small leeway
- 4 KiB max token size


### Strict refresh token profile

Use `securetoken.StrictRefreshPolicy(issuer, audience, replay, revocation)` for refresh tokens. It requires `typ=refresh`, `exp`, `sub`, `iat`, `jti`, issuer, audience, max TTL, blacklist checks, and replay/one-time-use consumption. Reuse returns `ErrReplayDetected`; with `RevokeFamilyOnReplay`, the refresh family can be blacklisted.

### Custom claims

Custom claims are supported by embedding `securetoken.Claims` and implementing `RegisteredClaims() *securetoken.Claims`, using `securetoken.ExtendableClaims`, or implementing `JSONAppender` for zero-allocation encoding. Built-in validation still applies to the registered claims returned by the custom type.

## Remaining deployment responsibilities

- Store private/symmetric keys and peppers in KMS, HSM, Vault, or equivalent secure custody.
- Use distributed replay/revocation storage in multi-node systems.
- Rotate keys before AES-GCM usage caps are reached.
- Use TLS/mTLS for transport.
- Log audit events without secrets.
- Run SAST, dependency scanning, fuzzing, race tests, and external cryptographic review before public security claims.
- Use a validated FIPS module/runtime when making FIPS claims.
