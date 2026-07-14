package securetoken

import "context"

// Sign is a minimal convenience wrapper around AuthSignJSON with default
// TokenOptions. It accepts any claims payload — Claims, *Claims, Map,
// ExtendableClaims, or a custom struct — making it easy to swap claim types
// without touching call sites:
//
//	claims := securetoken.NewAccessClaims("alice", time.Hour)
//	claims.TenantID = "tenant-a"
//	token, err := securetoken.Sign(claims, secret)
//
//	claims := securetoken.Map{"sub": "alice", "tenant_id": "tenant-a"}
//	token, err := securetoken.Sign(claims, secret)
func Sign(claims any, secret []byte) (string, error) {
	return AuthSignJSON(secret, claims, TokenOptions{})
}

// Verify is the counterpart to Sign. It decodes and validates the token,
// populating out (a pointer, e.g. *Claims or *Map), using a permissive
// default ValidationPolicy. Use AuthVerifyJSON directly for control over the
// context or policy.
func Verify(token string, secret []byte, out any) error {
	return AuthVerifyJSON(context.Background(), token, secret, out, ValidationPolicy{})
}
