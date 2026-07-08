# Security notes

## Safe defaults

- Prefer high-level typed-key APIs: `SignClaimsWithKey`, `VerifyClaimsWithKeyStore`, `AuthSignClaimsWithKey`, `AuthVerifyClaimsWithKeyStore`, `EncryptClaimsWithKey`, and `DecryptClaimsWithKeyStore`.
- Use `StrictAccessPolicy` for API access tokens with a revocation/blacklist store. Access tokens should not be consumed on every request.
- Use `StrictRefreshPolicy` for refresh/session tokens with a distributed replay store and revocation store.
- Use `password.OWASPPolicy` for normal production password storage. It uses Argon2id by default.
- Use `password.FIPSPolicy` only when your compliance profile requires PBKDF2-HMAC-SHA256.
- Store peppers and token keys in KMS, HSM, Vault, or equivalent secure custody.
- Store API-key hashes and lookup prefixes only; show raw API keys once.

## Operational requirements

- Rotate `s1.local`/`s1.seal` keys before `LocalCodec` usage caps are reached.
- Use a distributed `RevocationStore` for access-token blacklists and a distributed `ReplayChecker` for refresh-token rotation in multi-node systems. Memory stores are only for single-process examples/tests.
- Use TLS/mTLS for token transport.
- Do not log raw private keys, symmetric keys, API keys, peppers, passwords, or decrypted token payloads.
- Do not disable expiry, issuer, audience, subject, token type, JTI, revocation, and max-TTL checks for access tokens.
- Run `go test ./...`, fuzz tests, static analysis, dependency scanning, and benchmarks in CI.

## Compliance note

The package is designed to align with OWASP/NIST guidance, but formal compliance is deployment-specific. FIPS 140 requires a validated cryptographic module/runtime. SOC 2, ISO 27001, PCI DSS, and HIPAA require organizational controls and audit evidence beyond this source package.

## 2026-07-08 convenience API performance hardening


The raw-key convenience APIs use a bounded 64-slot process-local codec cache by default. The cache stores normalized HMAC key material and AES-GCM state to avoid repeated key-schedule allocations. This is a performance/security tradeoff common in long-running services.

Security controls:

- call `ClearCryptoCaches()` after key rotation, compromise, tenant unload, or shutdown-sensitive workflows;
- call `SetConvenienceCodecCacheEnabled(false)` to disable convenience caching entirely;
- prefer explicit `AuthCodec` and `LocalCodec` instances when the application already has key lifecycle ownership;
- continue using typed key APIs and key-ring rotation for enterprise deployments.

The cache is bounded and does not change token semantics, validation, revocation, or blacklist behavior.
