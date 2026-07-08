package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"time"

	securetoken "github.com/oarkflow/securetoken"
)

func main() {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	claims := securetoken.NewAccessClaims("service-a", 5*time.Minute)
	claims.Issuer = "https://issuer.example"
	claims.Audience = []string{"internal-api"}
	claims.ID = "unique-jti"

	codec, _ := securetoken.NewAuthCodec(key)
	token, err := codec.SignClaims(&claims, securetoken.TokenOptions{ImplicitAssertion: []byte("mTLS-cert-thumbprint")})
	if err != nil {
		panic(err)
	}

	policy := securetoken.StrictAccessPolicy("https://issuer.example", "internal-api", securetoken.NewMemoryTokenStore())
	policy.ImplicitAssertion = []byte("mTLS-cert-thumbprint")
	var out securetoken.Claims
	if err := codec.VerifyClaims(context.Background(), token, &out, policy); err != nil {
		panic(err)
	}
	fmt.Println(out.Subject)
}
