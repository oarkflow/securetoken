# securetoken

`securetoken` is a hardened Go token, API-key, and password toolkit designed as a safer JWT/PASETO-style replacement for services that need strict protocol semantics, authenticated encryption, key rotation, password storage, middleware, CLI tooling, and benchmarkable hot paths.

It avoids JWT-style algorithm agility. The protocol prefix selects a fixed implementation:

| Prefix | Purpose | Primitive |
| --- | --- | --- |
| `s1.public.` | Public signed token | Ed25519 |
| `s1.local.` | Confidential encrypted token | AES-256-GCM |
| `s1.auth.` | High-throughput internal auth token | HMAC-SHA256 |
| `s1.seal.` | Sealed payload/envelope | AES-256-GCM |

## What changed in the hardening pass

- Added Argon2id password hashing directly in the module using vendored Go crypto code.
- Kept PBKDF2-HMAC-SHA256 as a FIPS-oriented profile, not the preferred default.
- Added NIST-style blocklist support for new passwords.
- Added strict duplicate-claim rejection.
- Added `RejectUnknownClaims` policy support.
- Added strict access-token and refresh-token profiles with separate revocation and replay semantics.
- Added revocation/blacklist store interfaces for JTI, session, subject, and refresh-token family.
- Added extensible/custom claims support through embedded `Claims`, `RegisteredClaimsProvider`, `ExtendableClaims`, and `JSONAppender`.
- Added allocation-free API-key byte parsing and verification APIs.
- Fixed generic JSON auth-sign regression by isolating reflective/custom encoding from the built-in `Claims` fast path.
- Added typed-key high-level APIs that enforce key purpose.
- Added key-store verification using authenticated footer `kid`.
- Added key-ring rotate/retire/compromise helpers.
- Added AES-GCM per-key usage limits in `LocalCodec`.
- Added complete examples for key ring, strict auth, API keys, passwords, and net/http middleware.
- Added `COMPLIANCE.md` and `THIRD_PARTY_NOTICES.md`.

## Security properties

- No `alg=none`.
- No token-selected algorithm.
- Authenticated encryption only.
- PASETO-style pre-authentication encoding binds header, payload/body, footer, and implicit assertion.
- Constant-time MAC/API-key hash checks.
- Strict validation policy for issuer, audience, expiry, not-before, subject, JTI, token type, max TTL, footer, revocation/blacklist, refresh-token replay, critical claims, duplicate claims, and unknown claims.
- Key purpose enforcement in high-level APIs.
- Key rotation/retirement/compromise states.
- API keys are generated with high entropy and stored as keyed hashes, never raw secrets.
- Password storage supports Argon2id, PBKDF2-HMAC-SHA256, salt, pepper, rehash checks, max password byte limits, and blocklists.
- Token hot paths support caller-owned zero-allocation APIs.
- Fuzz tests cover token parsers.

## Important compliance statement

This package is designed to align with OWASP and NIST guidance, but source code alone cannot make a product “fully compliant with all standards.” FIPS 140, SOC 2, ISO 27001, PCI DSS, HIPAA, and similar claims require deployment controls, validated cryptographic modules, operational process, audit evidence, and usually third-party assessment. See [`COMPLIANCE.md`](COMPLIANCE.md).

## Install and test

```bash
go test ./...
go test -run '^$' -bench=. -benchmem ./...

cd benchmarks/compare
go mod tidy
go test -bench=. -benchmem
```


## Custom claims and generic JSON signing

`AuthSignJSON` keeps a zero-copy fast path for built-in `Claims`, `CompactClaims`, raw JSON bytes, and `json.RawMessage`. Generic structs and maps are encoded by an internal reflection encoder so the common `Claims` path does not regress into heap-allocated `encoding/json` behavior. For custom zero-allocation encoders, implement `JSONAppender` and call `AuthSignAppenderJSON`, or use the scratch APIs directly.

```go
type MyClaims struct {
    securetoken.Claims
    Project string `json:"project,omitempty"`
}

tok, err := securetoken.AuthSignJSON(key, MyClaims{
    Claims: securetoken.NewAccessClaims("user-123", 15*time.Minute),
    Project: "care",
}, securetoken.TokenOptions{})
```

## Strict token validation

Access tokens and refresh tokens are intentionally handled differently. Access tokens are reusable bearer tokens until expiry, so they use revocation/blacklist checks. Refresh tokens are one-time tokens, so they use replay/consume-on-validation semantics and can blacklist the whole refresh-token family on reuse.

```go
tokens := securetoken.NewMemoryTokenStore() // use Redis/SQL in multi-node deployments

accessPolicy := securetoken.StrictAccessPolicy("https://auth.example.com", "care-api", tokens)
accessPolicy.ImplicitAssertion = []byte("optional-mtls-cert-thumbprint")

refreshPolicy := securetoken.StrictRefreshPolicy("https://auth.example.com", "auth-api", tokens, tokens)
```

The strict access profile requires `typ=access`, `exp`, `sub`, `iat`, `jti`, issuer, audience, max TTL, revocation checks, rejects unknown claims, and limits token size. The strict refresh profile requires `typ=refresh`, consumes the refresh JTI through `ReplayChecker`, and can revoke the refresh family when reuse is detected.

## Public signed token with typed key ring

```go
ctx := context.Background()
ring := securetoken.NewKeyRing()
key, _ := securetoken.GenerateEd25519Key("access-2026-07")
_ = ring.Add(key, true)

claims := securetoken.NewAccessClaims("user-123", 15*time.Minute)
claims.Issuer = "https://auth.example.com"
claims.Audience = []string{"care-api"}
claims.ID = "unique-jti"
claims.SessionID = "session-id"

token, err := securetoken.SignClaimsWithKey(key, &claims, securetoken.TokenOptions{})

var out securetoken.Claims
err = securetoken.VerifyClaimsWithKeyStore(ctx, token, ring, &out,
    securetoken.StrictAccessPolicy("https://auth.example.com", "care-api", securetoken.NewMemoryTokenStore()))
```

`SignClaimsWithKey` automatically adds `kid:<key-id>` as the token footer when no footer is supplied. The footer is used for lookup and then cryptographically authenticated during verification.

## Access and refresh token lifecycle

```go
ctx := context.Background()
store := securetoken.NewMemoryTokenStore() // replace with Redis/SQL in production
codec, _ := securetoken.NewAuthCodec(authKey)

access := securetoken.NewAccessClaims("user-123", 15*time.Minute)
access.Issuer = "https://auth.example.com"
access.Audience = []string{"care-api"}
access.ID = "access-jti"
access.SessionID = "session-123"

refresh := securetoken.NewRefreshClaims("user-123", "session-123", "family-123", 30*24*time.Hour)
refresh.Issuer = "https://auth.example.com"
refresh.Audience = []string{"auth-api"}
refresh.ID = "refresh-jti"

accessToken, _ := codec.SignClaims(&access, securetoken.TokenOptions{})
refreshToken, _ := codec.SignClaims(&refresh, securetoken.TokenOptions{})

// Access token: reusable until expiry unless blacklisted.
var accessOut securetoken.Claims
err := codec.VerifyClaims(ctx, accessToken, &accessOut,
    securetoken.StrictAccessPolicy("https://auth.example.com", "care-api", store))

// Revoke one access token, an entire session, a subject, or a refresh family.
_ = store.RevokeJTI(ctx, access.ID, time.Unix(access.ExpiresAt, 0))
_ = store.RevokeSession(ctx, access.SessionID, time.Unix(refresh.ExpiresAt, 0))

// Refresh token: one-time use. Reuse returns ErrReplayDetected and can revoke family.
var refreshOut securetoken.Claims
err = codec.VerifyClaims(ctx, refreshToken, &refreshOut,
    securetoken.StrictRefreshPolicy("https://auth.example.com", "auth-api", store, store))
```

## Custom and extendable claims

Embed `securetoken.Claims` to extend claims while still using built-in validation and revocation. Set `RejectUnknownClaims=false` when your token intentionally contains custom top-level fields.

```go
type OrgClaims struct {
    securetoken.Claims
    OrgID string `json:"org_id"`
}

func (c *OrgClaims) RegisteredClaims() *securetoken.Claims { return &c.Claims }

claims := OrgClaims{
    Claims: securetoken.NewAccessClaims("user-123", 15*time.Minute),
    OrgID: "org-123",
}
claims.Issuer = "https://auth.example.com"
claims.Audience = []string{"care-api"}
claims.ID = "unique-jti"

policy := securetoken.StrictAccessPolicy("https://auth.example.com", "care-api", store)
policy.RejectUnknownClaims = false
```

For dynamic custom fields, use `securetoken.ExtendableClaims`. For zero-allocation custom encoding, implement `AppendJSON(dst []byte) []byte` on your claim type.

## High-throughput symmetric auth token

```go
key := make([]byte, 32)
rand.Read(key)
codec, _ := securetoken.NewAuthCodec(key)

claims := securetoken.NewAccessClaims("service-a", 5*time.Minute)
claims.Issuer = "https://issuer.example"
claims.Audience = []string{"internal-api"}
claims.ID = "unique-jti"

dst := make([]byte, 0, 512)
payloadScratch := make([]byte, 0, 512)
macScratch := make([]byte, 0, 512)
verifyScratch := make([]byte, 0, 512)

dst, err := codec.SignClaimsAppendScratch(dst[:0], payloadScratch, macScratch, &claims, securetoken.TokenOptions{})

var out securetoken.Claims
err = codec.VerifyClaimsScratch(context.Background(), dst, verifyScratch, &out,
    securetoken.StrictAccessPolicy("https://issuer.example", "internal-api", securetoken.NewMemoryTokenStore()))
```

## Encrypted local token

```go
key := make([]byte, 32)
rand.Read(key)
codec, _ := securetoken.NewLocalCodecWithLimits(key, securetoken.LocalCodecLimits{
    MaxEncryptions: 1 << 32,
})

token, err := codec.EncryptClaims(&claims, securetoken.TokenOptions{})
err = codec.DecryptClaims(context.Background(), token, &out, securetoken.ValidationPolicy{RequireExp: true})
```

`LocalCodec` enforces a per-key encryption cap to reduce random-nonce AES-GCM operational risk. Rotate keys before the cap is reached.

## API keys

```go
pepper := []byte("load-from-kms-or-vault")
generated, err := apikey.Generate(apikey.Policy{Environment: apikey.Live}, pepper)

// Show generated.Key once to the user/operator.
// Store only generated.LookupPrefix and generated.Hash.
store := apikey.NewMemoryStore()
_ = store.Create(context.Background(), apikey.Record{
    ID: "key-1",
    LookupPrefix: generated.LookupPrefix,
    Hash: generated.Hash,
    Scopes: []string{"messages:send"},
    CreatedAt: time.Now(),
})

record, err := apikey.Authenticate(context.Background(), store, generated.Key, pepper, time.Now())

// Allocation-free byte hot path. Returned Parsed fields are slices into keyBytes.
keyBytes := generated.KeyBytes() // read-only zero-copy []byte view
mutableKeyBytes := generated.AppendKeyBytes(nil) // mutable copy when needed
hashBytes := generated.HashBytes()
parsed, err := apikey.ParseBytes(keyBytes)
err = apikey.VerifyFormatBytes(keyBytes, pepper)
parsed, err = apikey.VerifyKeyBytes(keyBytes, hashBytes, pepper)
record, err = apikey.AuthenticateBytes(context.Background(), store, keyBytes, pepper, time.Now())
_ = parsed
```

## Passwords

### Preferred OWASP-style Argon2id profile

```go
blocklist := password.NewMemoryBlocklist("password", "company2026", "admin123")
policy := password.OWASPPolicy([]byte("load-pepper-from-kms"), blocklist)

hash, err := password.HashWithPolicy([]byte("correct horse battery staple"), policy)
err = password.VerifyWithPolicy(hash, []byte("correct horse battery staple"), policy)
```

### FIPS-oriented PBKDF2 profile

```go
policy := password.FIPSPolicy([]byte("load-pepper-from-kms"), blocklist)
hash, err := password.HashWithPolicy([]byte("correct horse battery staple"), policy)
```

PBKDF2 mode uses PBKDF2-HMAC-SHA256 with 600,000 iterations by default. FIPS validation still depends on the runtime cryptographic module and deployment, not this package alone.

## CLI

```bash
securetoken gen-ed25519 -id k1
securetoken gen-symmetric -id local -purpose local
securetoken sign -private <base64-private> -payload claims.json
securetoken verify -public <base64-public> -token '<token>'
securetoken auth-sign -key <base64-32-byte-key> -payload claims.json
securetoken auth-verify -key <base64-32-byte-key> -token '<token>'
securetoken encrypt -key <base64-32-byte-key> -payload claims.json
securetoken decrypt -key <base64-32-byte-key> -token '<token>'
securetoken gen-api-key -env live -pepper '<pepper>'
securetoken gen-password -length 32
securetoken gen-password -passphrase
securetoken hash-password -password 'secret' -pepper '<pepper>' -algorithm argon2id
securetoken hash-password -password 'secret' -pepper '<pepper>' -algorithm pbkdf2
securetoken verify-password -hash '<hash>' -password 'secret' -pepper '<pepper>'
```

## Examples

```bash
go run ./examples/keyring
go run ./examples/strict
go run ./examples/access_refresh
go run ./examples/apikey
go run ./examples/passwords
go run ./examples/nethttp
```

## Benchmarks

Root benchmarks cover securetoken native paths. The comparison module covers external JWT/PASETO libraries:

- `github.com/golang-jwt/jwt/v5` HS256.
- `github.com/o1egl/paseto` v2 public/local.

```bash
go test -run '^$' -bench=. -benchmem ./...
cd benchmarks/compare && go test -bench=. -benchmem
```

Interpret results carefully. HMAC-SHA256, Ed25519, AES-GCM, and PASETO local/public modes are different primitives with different security/performance tradeoffs.

## Package layout

```txt
securetoken/             core token, claims, keys, validation, codecs
apikey/                 API-key generation, parsing, verification, store
password/               Argon2id, PBKDF2, generation, passphrases, policy
middleware/             net/http middleware
cmd/securetoken/         CLI
examples/               runnable examples
benchmarks/compare/     JWT/PASETO comparison module
internal/argon2/         vendored Argon2 implementation
internal/blake2b/        vendored BLAKE2b implementation
```

## Performance API selection

String-returning convenience APIs such as `AuthSignJSON`, `SignJSON`, and `EncryptJSON` must allocate at least once for the returned token string. Verification APIs that fill `Claims` from a token string also keep decoded payload memory alive so returned string fields remain valid after the call. For zero-allocation hot paths, use caller-owned `AppendScratch` APIs and consume parsed claims before reusing scratch.

Recommended hot paths:

```go
// s1.auth, zero allocation when buffers are sized correctly.
dst = dst[:0]
tok, err := securetoken.AuthSignJSONAppendScratch(dst, payloadScratch, macScratch, key, claims, securetoken.TokenOptions{})

// Reused HMAC codec for claims.
auth, _ := securetoken.NewAuthCodec(key)
dst = dst[:0]
tok, err = auth.SignClaimsAppendScratch(dst, payloadScratch, macScratch, &claims, securetoken.TokenOptions{})

// Reused AES-GCM codec for local encrypted tokens.
local, _ := securetoken.NewLocalCodec(localKey)
dst = dst[:0]
tok, err = local.EncryptJSONAppendScratch(dst, payloadScratch, cryptoScratch, claims, securetoken.TokenOptions{})
```

For local encrypted tokens, the raw-key convenience APIs intentionally rebuild AES-GCM state on every call. Use `LocalCodec` per key version in servers and load-test clients; it removes repeated AES key-schedule allocations while preserving per-key usage limits.

## 2026-07-08 convenience API performance hardening


Raw-key convenience APIs now use a small bounded in-process codec cache so repeated use of the same symmetric key does not rebuild HMAC pads or AES-GCM state every operation. This reduces convenience API allocations while preserving the explicit zero-allocation `AppendScratch` and reusable `AuthCodec` / `LocalCodec` APIs.

Use this when you want maximum performance with convenience functions:

```go
key := make([]byte, 32)
token, err := securetoken.EncryptJSON(key, claims, securetoken.TokenOptions{})
```

Use reusable codecs when you want explicit lifecycle control:

```go
codec, _ := securetoken.NewLocalCodec(key)
dst := make([]byte, 0, 768)
payloadScratch := make([]byte, 0, 512)
cryptoScratch := make([]byte, 0, 512)
dst, err := codec.EncryptClaimsAppendScratch(dst, payloadScratch, cryptoScratch, claims, securetoken.TokenOptions{})
```

If your deployment policy prohibits process-level retention of symmetric key material in convenience caches, disable it:

```go
securetoken.SetConvenienceCodecCacheEnabled(false)
securetoken.ClearCryptoCaches()
```

With the cache enabled, raw-key local convenience APIs avoid rebuilding AES-GCM state on every call. The string-returning APIs still allocate once for the returned token string. Verify/decrypt convenience APIs still allocate once when parsing `Claims`, because returned string fields must remain valid after the function returns. The `Scratch` APIs remain the zero-allocation hot path.
