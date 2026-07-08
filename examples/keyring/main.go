package main

import (
	"context"
	"fmt"
	"time"

	securetoken "github.com/oarkflow/securetoken"
)

func main() {
	ctx := context.Background()
	ring := securetoken.NewKeyRing()

	key, err := securetoken.GenerateEd25519Key("access-2026-07")
	if err != nil {
		panic(err)
	}
	if err := ring.Add(key, true); err != nil {
		panic(err)
	}

	claims := securetoken.NewAccessClaims("user-123", 15*time.Minute)
	claims.Issuer = "https://auth.example.com"
	claims.Audience = []string{"care-api"}
	claims.ID = "request-unique-jti"

	token, err := securetoken.SignClaimsWithKey(key, &claims, securetoken.TokenOptions{})
	if err != nil {
		panic(err)
	}

	var out securetoken.Claims
	policy := securetoken.StrictAccessPolicy("https://auth.example.com", "care-api", securetoken.NewMemoryTokenStore())
	if err := securetoken.VerifyClaimsWithKeyStore(ctx, token, ring, &out, policy); err != nil {
		panic(err)
	}
	fmt.Println(out.Subject, out.KeyID)
}
