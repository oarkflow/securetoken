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

## 2026-07-12 secure memory hardening

### securemem package

The `securemem` package provides compiler-barrier-safe memory wiping for sensitive data:

- `WipeBytes(b)` — zeroes a byte slice with a compiler barrier that prevents dead-store elimination.
- `WipeString(s)` — zeroes a string's backing memory (unsafe; ensure no other references exist).
- `Wipe(ptr)` — zeroes any value via reflection: structs, arrays, slices, maps, and primitives. Walks nested types recursively.
- `SecureZero(b)` — overwrites with 0xFF then 0x00 with compiler barrier (defense-in-depth against DRAM residue).
- `Wiper(target)` / `WiperBytes(b)` / `WiperString(s)` — return cleanup functions for use with `defer`.
- `ZeroStruct(s)` — convenience wrapper for struct zeroing.
- `WipeSlice[S]` / `WipeMap[M]` — generic helpers for slice and map zeroing.

### What is wiped automatically

| Data | Where | Mechanism |
|---|---|---|
| `Key.Private` / `Key.Symmetric` | `Key.Zero()` | `securemem.WipeBytes` with compiler barrier |
| `Key` on GC | `GenerateEd25519Key`, `GenerateSymmetricKey` | `runtime.SetFinalizer` calls `Key.Zero()` |
| `Key` on compromise | `KeyRing.Compromise` | `Key.Zero()` before state change |
| `AuthCodec.ipad` / `opad` | `AuthCodec.Close()` | `securemem.Wipe` (reflection-based) |
| `AuthCodec` on GC | `NewAuthCodec` | `runtime.SetFinalizer` calls `Close()` |
| `LocalCodec.aead` | `LocalCodec.Close()` | `nil` reference (Go GC collects cipher state) |
| `LocalCodec` on GC | `NewLocalCodec` | `runtime.SetFinalizer` calls `Close()` |
| HMAC intermediate state | `hmacSHA256PAE4`, `AuthCodec.sumPAE4` | `securemem.Wipe` on k0, ipad, opad, outer |
| HMAC cache key material | `cachedAuthCodec`, `cachedLocalCodec` | `securemem.Wipe` on normalized key after use |
| Codec cache slots | `ClearCryptoCaches` | `securemem.Wipe` on key slots, `Close()` on codec |
| PBKDF2 intermediate state | `pbkdf2Key` | `wipeBytes` on u, t buffers |
| API key HMAC intermediates | `hmacSHA256` (apikey) | `wipeBytes` on k0, ipad, opad, outer |
| Pool buffers on return | `putPooledBuffer` | `securemem.WipeBytes` on buffer contents |

### What is NOT wiped (by design)

- **AES-GCM nonces**: Nonces are public in PASETO/AES-GCM. They are embedded in the token body and provide no security benefit when wiped.
- **Token ciphertext/signatures**: These are the output tokens, not secrets.
- **CLI string inputs**: Go strings are immutable; CLI flag values cannot be wiped after use. Use byte-buffer APIs where possible.

### Side-channel hardening

- All cryptographic signature/MAC comparisons use `hmac.Equal` or `crypto/subtle.ConstantTimeCompare`.
- Footer comparisons (previously `bytes.Equal`) now use `subtle.ConstantTimeCompare` for defense-in-depth (8 locations).
- `audContains` now uses `subtle.ConstantTimeCompare` for audience claim matching.
- `Key.Zero()` uses `securemem.WipeBytes` which includes a compiler barrier (`WipeBytesRead`) to prevent dead-store elimination.
