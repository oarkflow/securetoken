# securetoken task status

## Completed

- Core protocol prefixes: `s1.public`, `s1.local`, `s1.auth`, `s1.seal`.
- Ed25519 public signing and verification.
- HMAC-SHA256 symmetric auth tokens.
- AES-256-GCM local/seal encrypted tokens.
- PASETO-style pre-authentication encoding for header/payload/footer/implicit assertion binding.
- Strict registered claims parsing with duplicate-claim rejection.
- Optional unknown-claim rejection.
- Access-token profile using revocation/blacklist checks, not replay consumption.
- Refresh-token profile using one-time replay/rotation semantics.
- Refresh family blacklist on reuse through `RevokeFamilyOnReplay`.
- JTI, session, refresh-family, and subject revocation/blacklist interfaces.
- Single-process `MemoryTokenStore` for examples/tests; production interfaces are ready for Redis/SQL implementations.
- Custom/extensible claims through embedded `Claims`, `RegisteredClaimsProvider`, `ExtendableClaims`, and `JSONAppender`.
- Typed-key APIs with purpose enforcement.
- Key-ring active/rotate/retire/compromise/snapshot support.
- Key-store verification through authenticated `kid` footer.
- AES-GCM per-key usage limit in `LocalCodec`.
- API-key generation, checksum, lookup prefix, hash-only storage, revocation/expiry metadata.
- API-key string and byte APIs.
- Allocation-free API-key byte parsing and verification: `ParseBytes`, `VerifyFormatBytes`, `VerifyHashBytes`, `VerifyKeyBytes`, `AuthenticateBytes`.
- Password generation and passphrase generation.
- Argon2id password hashing profile.
- PBKDF2-HMAC-SHA256 600k FIPS-oriented profile.
- Password blocklist support.
- net/http middleware.
- CLI commands.
- Examples: keyring, strict, access/refresh, API keys, passwords, net/http.
- Unit tests, fuzz tests, and benchmarks.
- Generic JSON auth-sign regression fixed: `AuthSignJSON` built-in `Claims` path is back to one allocation for returned token storage.
- JWT/PASETO comparison benchmark module.
- Security/compliance documentation.

## Deployment responsibilities / not source-code-certifiable

- Use Redis/SQL/KV implementations for revocation/replay in multi-node production.
- Store keys and peppers in KMS/HSM/Vault.
- Use TLS/mTLS for transport.
- Run SAST, dependency scanning, fuzzing, race tests, and external cryptographic review before public security claims.
- FIPS 140-3, SOC 2, ISO 27001, PCI DSS, HIPAA, and similar certifications require deployment/runtime/organizational audit evidence and cannot be delivered by a source package alone.
