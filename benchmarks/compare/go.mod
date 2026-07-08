module securetoken_compare_bench

go 1.25.0

require (
	github.com/golang-jwt/jwt/v5 v5.2.2
	github.com/o1egl/paseto v1.0.0
	github.com/oarkflow/securetoken v0.0.0
	golang.org/x/crypto v0.53.0
)

require (
	github.com/aead/chacha20 v0.0.0-20180709150244-8b13a72661da // indirect
	github.com/aead/chacha20poly1305 v0.0.0-20170617001512-233f39982aeb // indirect
	github.com/aead/poly1305 v0.0.0-20180717145839-3fee0db0b635 // indirect
	github.com/pkg/errors v0.8.0 // indirect
	golang.org/x/sys v0.46.0 // indirect
)

replace github.com/oarkflow/securetoken => ../../
