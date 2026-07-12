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

## Latest optimization pass

- Reduced `SignJSON`/public token signing allocations by keeping built-in `Claims` and `CompactClaims` on direct fast paths instead of routing through generic payload encoding.
- Reduced `EncryptJSON` for built-in claims to the same allocation profile as `EncryptClaims` by using pooled payload/scratch buffers with inline claim encoding.
- Added zero-allocation JSON append APIs:
  - `AuthSignJSONAppendScratch`
  - `SignJSONAppendScratch`
  - `EncryptJSONAppendScratch`
  - `(*LocalCodec).EncryptJSONAppendScratch`
- Added benchmarks for the new JSON append APIs.
- Confirmed raw `EncryptJSONAppendScratch` still allocates for AES-GCM key-schedule construction; `LocalCodec` is the zero-allocation repeated-key path.

## 2026-07-08 convenience API performance hardening

Done:

- Added bounded auth/local codec cache for raw-key convenience APIs.
- Added `ClearCryptoCaches()`.
- Added `SetConvenienceCodecCacheEnabled(bool)` and `ConvenienceCodecCacheEnabled()`.
- Reworked raw-key local encryption/decryption to reuse cached AES-GCM state.
- Reworked local string-returning encryption paths to use pooled scratch buffers instead of escaping stack buffers.
- Preserved zero-allocation `AppendScratch` APIs.

## 2026-07-12 secure memory hardening

Done:

- Created `securemem` package with compiler-barrier-safe memory wiping.
- `Key.Zero()` now uses `securemem.WipeBytes` with compiler barrier.
- `GenerateEd25519Key`/`GenerateSymmetricKey` set `runtime.SetFinalizer` for key zeroing on GC.
- `KeyRing.Compromise` calls `Key.Zero()` before marking key compromised.
- `AuthCodec.Close()` wipes ipad/opad; `NewAuthCodec` sets finalizer for GC cleanup.
- `LocalCodec.Close()` nils AEAD and marks closed; `NewLocalCodec` sets finalizer.
- HMAC intermediate state wiped in `hmacSHA256PAE4`, `AuthCodec.sumPAE4`, cache lookup paths.
- `ClearCryptoCaches` uses `securemem.Wipe` on slot keys and `Close()` on codecs.
- `putPooledBuffer` wipes buffer contents before returning to pool.
- PBKDF2 intermediate buffers wiped in `pbkdf2Key`.
- API key HMAC intermediates wiped in `hmacSHA256`.
- All footer comparisons changed to `subtle.ConstantTimeCompare` (8 locations).
- `audContains` changed to `subtle.ConstantTimeCompare`.

Remaining optional optimization areas:

- platform-specific assembly/base64 optimizations if required;
- optional XChaCha20-Poly1305 backend benchmarking on ARM64;
- optional no-output validation APIs that avoid retaining parsed claim strings;
- optional `mlock`/`mprotect` integration for key pages (requires syscall, platform-specific).
