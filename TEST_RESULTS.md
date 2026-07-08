# Test results

This container has Go 1.23.2 and no network/toolchain download access, while the project `go.mod` targets Go 1.25.0 and imports `golang.org/x/crypto`. Because of that, full `go test ./...` with the original module file cannot be executed in this sandbox.

For syntax and root-package regression validation, I copied the project to a temporary directory, temporarily changed only `go.mod` to `go 1.23` with no external dependencies, and ran the root package tests/benchmarks. The production ZIP keeps the original `go.mod` unchanged.

## Root package validation performed here

```bash
GOTOOLCHAIN=local go test .
```

Result: passed.

## Focused benchmark validation performed here

```bash
GOTOOLCHAIN=local go test . -run '^$' \
  -bench='Benchmark(AuthSignJSON|AuthVerifyJSON|PublicSignJSON|PublicVerifyJSON|LocalEncryptJSON|LocalDecryptJSON|AuthSignJSONAppendScratch|PublicSignJSONAppendScratch|LocalCodecEncryptJSONAppendScratch)$' \
  -benchmem
```

Observed in this Linux/amd64 sandbox:

```txt
BenchmarkAuthSignJSON                         903.6 ns/op    288 B/op    1 allocs/op
BenchmarkAuthVerifyJSON                      1221 ns/op      416 B/op    1 allocs/op
BenchmarkPublicSignJSON                     25910 ns/op      320 B/op    1 allocs/op
BenchmarkPublicVerifyJSON                   56536 ns/op      448 B/op    1 allocs/op
BenchmarkLocalEncryptJSON                    7246 ns/op     1540 B/op    4 allocs/op
BenchmarkLocalDecryptJSON                    1350 ns/op     1248 B/op    3 allocs/op
BenchmarkAuthSignJSONAppendScratch            787.7 ns/op      0 B/op    0 allocs/op
BenchmarkPublicSignJSONAppendScratch        25145 ns/op        0 B/op    0 allocs/op
BenchmarkLocalCodecEncryptJSONAppendScratch  6135 ns/op        0 B/op    0 allocs/op
```

## Important benchmark interpretation

- String-returning sign/encrypt APIs allocate for the returned token string. That is expected.
- String verification APIs allocate decoded payload storage so returned claim strings remain valid after the function returns.
- Raw-key local encryption/decryption rebuild AES-GCM state and therefore allocate. Use `LocalCodec` per key version for the repeated-key server hot path.
- `AppendScratch` APIs are the target zero-allocation APIs.

## Run in your environment

```bash
go test ./...
go test . -bench=. -benchmem

cd benchmarks/compare
go mod tidy
go test -bench=. -benchmem
```

## 2026-07-08 convenience API performance hardening


Sandbox validation note: the container has Go 1.23.2 and no network/toolchain download access, while the project `go.mod` targets Go 1.25.0. I validated the root package by temporarily using the local Go toolchain for `go test .`; the original `go.mod` was restored in the ZIP.

Focused benchmark validation in this sandbox showed the intended allocation reductions for raw-key local convenience APIs:

```txt
BenchmarkLocalEncryptJSON              288 B/op   1 allocs/op
BenchmarkLocalDecryptJSON              416 B/op   1 allocs/op
BenchmarkLocalEncryptClaims            288 B/op   1 allocs/op
BenchmarkLocalDecryptClaims            416 B/op   1 allocs/op
BenchmarkLocalEncryptJSONAppendScratch   0 B/op   0 allocs/op
```

On ARM64/M2, the expected improvements are primarily allocation reductions:

- `LocalEncryptJSON`: from around `1568 B/op / 3 allocs/op` to the returned-string path, around `288 B/op / 1 allocs/op`.
- `LocalDecryptJSON`: from around `1696 B/op / 3 allocs/op` to the retained-claims payload path, around `416 B/op / 1 allocs/op`.
- `LocalEncryptJSONAppendScratch`: from around `1280 B/op / 2 allocs/op` to `0 B/op / 0 allocs/op`.
