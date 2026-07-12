# Threat Model

This document describes the threat model for the `securetoken` package. It identifies adversaries, attack surfaces, assets at risk, security controls, and residual risks.

## 1. Adversaries

| Adversary | Capability | Goal |
|---|---|---|
| **Network attacker** | Intercept, modify, replay network traffic | Steal tokens, impersonate users, forge claims |
| **Compromised service** | Full access to one service's memory and logs | Extract keys, forge tokens for other services |
| **Malicious tenant** | Craft arbitrary tokens and API keys | Escalate privileges, access other tenants' data |
| **Memory forensics attacker** | Read process memory (cold-boot, core dump, memory dump) | Recover keys, passwords, secrets from RAM |
| **Insider threat** | Access to deployment configs, logs, databases | Extract secrets, bypass access controls |
| **Automated scanner** | Probe for known JWT/token vulnerabilities | Exploit algorithm confusion, injection, replay |

## 2. Assets at Risk

| Asset | Sensitivity | Location |
|---|---|---|
| Ed25519 private keys | Critical | Process memory, KMS, key ring |
| AES-256-GCM symmetric keys | Critical | Process memory, codec cache, KMS |
| HMAC-SHA256 keys | Critical | Process memory, codec cache |
| Password hashes + peppers | Critical | Database, KMS |
| API key secrets | High | Transmitted once, then hashed |
| Decrypted token payloads | Medium | Process memory (transient) |
| Token ciphertext/signatures | Low | Public in transit |

## 3. Attack Surface

### 3.1 Token protocol attacks

| Attack | Threat | Control |
|---|---|---|
| Algorithm confusion (`alg=none`) | JWT-specific; not applicable to PASETO-style protocols | Fixed protocol prefix (`s1.public`, `s1.local`, `s1.auth`, `s1.seal`) maps to one primitive. No `alg` header. |
| Algorithm substitution | Token claims its own algorithm | Protocol prefix selects implementation; no algorithm negotiation |
| Header manipulation | Change token type after signing | PAE cryptographically binds header, payload, footer, and implicit assertion |
| Footer injection | Append/modify footer to bypass validation | Footer is part of PAE and authenticated by the MAC/signature |
| Cross-protocol attack | Use a public token as an auth token | Different prefixes, different primitives; PAE binds the header |

### 3.2 Cryptographic attacks

| Attack | Threat | Control |
|---|---|---|
| Timing side-channel | Distinguish valid/invalid signatures via timing | All comparisons use `hmac.Equal` or `subtle.ConstantTimeCompare` |
| Nonce reuse (AES-GCM) | Recover plaintext if nonce repeats | Random 96-bit nonce + per-key usage cap (2^32) via `LocalCodec` |
| Birthday bound (random nonce) | Nonce collision after ~2^48 encryptions | Usage cap set to 2^32, well below birthday bound |
| Key recovery | Recover key from ciphertext | AES-256-GCM and Ed25519 are quantum-resistant against key recovery with current technology |
| Password offline attack | Brute-force password hash | Argon2id (64 MiB, 3 iterations) or PBKDF2 (600k iterations) + pepper |

### 3.3 Replay and revocation attacks

| Attack | Threat | Control |
|---|---|---|
| Token replay | Reuse a stolen access token | Access tokens are bearer; rely on short TTL, TLS, revocation blacklist |
| Refresh token reuse | Use a stolen refresh token after rotation | `ReplayChecker` consume-on-validation; `RevokeFamilyOnReplay` blacklists entire family |
| Refresh token replay after rotation | Attacker and legitimate user both use same refresh token | First use succeeds, second use triggers `ErrReplayDetected` and family revocation |
| Revoked token use | Use a token after revocation | `RevocationChecker` called on every access token validation |

### 3.4 Memory and process attacks

| Attack | Threat | Control |
|---|---|---|
| Core dump extraction | Keys visible in core dumps | `Key.Zero()` with compiler barrier; `runtime.SetFinalizer` for GC cleanup |
| Cold-boot attack | Recover keys from DRAM after power loss | `securemem.SecureOverwrite` available for extreme threat models; `WipeBytes` with compiler barrier |
| Memory dump during runtime | Keys visible in process memory scan | Codec `Close()` wipes internal state; cache slots wiped on eviction; pool buffers wiped on return |
| Dead-store elimination | Compiler optimises away zeroing loops | `WipeBytesRead` creates opaque read dependency via package-level sink variable |
| Garbage collector retention | Keys remain in unreachable-but-not-collected memory | `runtime.SetFinalizer` triggers zeroing on GC; explicit `Close()` for immediate cleanup |
| Swap/page to disk | Keys written to swap space | Deployment responsibility: use `mlock` or disable swap for sensitive processes |

### 3.5 API key attacks

| Attack | Threat | Control |
|---|---|---|
| Key truncation | Truncated API key passes format check | Peppered HMAC-SHA256 checksum appended to key string; `VerifyFormat` validates checksum |
| Key brute-force | Guess API key by trial | 32 bytes of `crypto/rand` entropy (256 bits) |
| Hash extraction | Steal hash store, offline attack on API keys | HMAC-SHA256 with external pepper; lookup prefix prevents full-key storage |
| Timing attack on hash | Distinguish hash matches via timing | All hash comparisons use `hmac.Equal` |

### 3.6 Claims validation attacks

| Attack | Threat | Control |
|---|---|---|
| Expired token use | Use token after `exp` | `RequireExp` policy; `exp + leeway` check |
| Future-dated token | Use token before `nbf` | `nbf - leeway` check |
| Issuer spoofing | Forge token with wrong issuer | Exact issuer match required |
| Audience mismatch | Use token for wrong service | Exact audience match required |
| Unknown claim injection | Add unexpected claims to bypass logic | `RejectUnknownClaims` policy; duplicate claim rejection via bitmask |
| Critical claim bypass | Ignore `crit` header extensions | Unrecognized critical claims cause rejection |

## 4. Security Controls Summary

### 4.1 Memory safety (implemented)

- **Compiler-barrier zeroing**: `securemem.WipeBytes` uses `WipeBytesRead` (go:nosplit, go:nocheckptr) to create an opaque read dependency that prevents dead-store elimination.
- **Reflection-based struct wiping**: `securemem.Wipe` walks struct fields recursively via `reflect` and zeroes each one.
- **Automatic cleanup**: `runtime.SetFinalizer` on `Key`, `AuthCodec`, and `LocalCodec` ensures zeroing on GC.
- **Explicit cleanup**: `Key.Zero()`, `AuthCodec.Close()`, `LocalCodec.Close()` for immediate wiping.
- **Cache slot wiping**: `ClearCryptoCaches()` wipes key material from cache slots.
- **Pool buffer wiping**: `putPooledBuffer` wipes buffer contents before returning to pool.
- **Intermediate state wiping**: HMAC pads, PBKDF2 temporaries, API key HMAC state all wiped after use.
- **Constant-time comparisons**: All cryptographic comparisons use `subtle.ConstantTimeCompare` or `hmac.Equal`.

### 4.2 Cryptographic controls (implemented)

- **Fixed-protocol design**: No algorithm agility; prefix maps to exactly one primitive.
- **Authenticated encryption only**: AES-256-GCM for `s1.local` and `s1.seal`.
- **PAE binding**: Header, payload, footer, and implicit assertion are cryptographically bound.
- **Key purpose enforcement**: Typed keys enforce public/auth/local/seal purpose.
- **Key state management**: Active/Retired/Compromised states with immediate rejection of compromised keys.
- **Nonce safety**: Random 96-bit nonces with per-key usage caps.
- **Password hashing**: Argon2id (OWASP) or PBKDF2 (FIPS-oriented) with salt and optional pepper.

### 4.3 Deployment controls (not source-code-enforceable)

- Keys and peppers in KMS/HSM/Vault.
- TLS/mTLS for transport.
- Distributed revocation/replay stores for multi-node.
- Disable swap or use `mlock` for memory-resident keys.
- No logging of secrets.
- SAST, dependency scanning, fuzzing, race tests, external crypto review.

## 5. Residual Risks

| Risk | Severity | Mitigation |
|---|---|---|
| Go GC does not guarantee immediate finalization | Medium | Call `Close()` / `Zero()` explicitly for critical paths |
| `reflect.StringHeader` / `reflect.SliceHeader` are deprecated in Go 1.21+ | Low | Migrate to `unsafe.StringData` / `unsafe.SliceData` when Go version is updated |
| No `mlock`/`mprotect` integration | Medium | Deployment responsibility; can be added as platform-specific extension |
| AES-GCM tag verification not constant-time in Go stdlib | Low | Go standard library limitation; cannot be fixed without assembly |
| String-returning APIs create immutable copies of key material | Low | Use byte-buffer `AppendScratch` APIs for highest security |
| CLI tool accepts keys as string flags (immutable) | Low | Use byte-buffer APIs in production; CLI is for development |
| No formal cryptographic audit | Medium | Recommended before production claims |

## 6. Out of Scope

- **Network-level attacks** beyond token transport (TLS is a deployment concern).
- **Side-channel attacks** at the CPU level (Spectre, Meltdown) — these are hardware/OS concerns.
- **Quantum computing** — current primitives (Ed25519, AES-256, SHA-256) are considered quantum-resistant for the foreseeable future, but post-quantum migration is a future consideration.
- **Physical security** of servers running the code.
- **Social engineering** and phishing attacks.
