# Test results

Environment used for validation in this container:

```txt
goos: linux
goarch: amd64
```

## Unit/examples compile validation

```bash
go test ./...
```

Result: passed.

Validated packages/examples:

- `github.com/oarkflow/securetoken`
- `github.com/oarkflow/securetoken/apikey`
- `github.com/oarkflow/securetoken/password`
- `github.com/oarkflow/securetoken/middleware`
- `cmd/securetoken`
- `examples/keyring`
- `examples/strict`
- `examples/access_refresh`
- `examples/apikey`
- `examples/passwords`
- `examples/nethttp`

## Selected zero-allocation benchmark validation

```bash
go test -run '^$' -bench='Benchmark(AuthSignBytesAppendScratch|AuthVerifyBytesScratch|AuthCodecSignClaimsAppendScratch|AuthCodecVerifyClaimsScratch|LocalCodecDecryptBytesScratch)$' -benchmem .
go test -run '^$' -bench='Benchmark(ParseAPIKeyBytes|VerifyAPIKeyBytes)$' -benchmem ./apikey
```

Observed in this container:

```txt
BenchmarkAuthSignJSON                      958.5 ns/op   288 B/op  1 allocs/op
BenchmarkAuthVerifyJSON                    1284 ns/op    416 B/op  1 allocs/op
BenchmarkAuthSignBytesAppendScratch        486.3 ns/op     0 B/op  0 allocs/op
BenchmarkAuthCodecSignClaimsAppendScratch  745.6 ns/op     0 B/op  0 allocs/op
BenchmarkAuthCodecVerifyClaimsScratch      1038 ns/op      0 B/op  0 allocs/op
BenchmarkParseAPIKeyBytes                   29.57 ns/op    0 B/op  0 allocs/op
BenchmarkVerifyAPIKeyBytes                 845.4 ns/op     0 B/op  0 allocs/op
```

Full benchmark suites that include password hashing can take longer because Argon2id and PBKDF2 are intentionally expensive.

## External JWT/PASETO comparison

The comparison module is included in `benchmarks/compare`. Run it locally with module download access:

```bash
cd benchmarks/compare
go mod tidy
go test -bench=. -benchmem
```

## Generic JSON auth signing regression check

The `AuthSignJSON` path was specifically checked after the regression where generic signing rose to roughly `1728 B/op` and `3 allocs/op`. The fix keeps built-in `Claims` on the fast path and isolates reflection/custom appenders from that path.

```txt
BenchmarkAuthSignJSON    958.5 ns/op    288 B/op    1 allocs/op
```
