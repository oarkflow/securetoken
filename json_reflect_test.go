package securetoken

import (
	"context"
	"crypto/rand"
	"testing"
)

type customAuthPayload struct {
	Claims
	Project string `json:"project,omitempty"`
	Level   int    `json:"level,omitempty"`
}

func TestAuthSignJSONReflectCustomClaims(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	claims := customAuthPayload{Claims: Claims{Issuer: "issuer", Subject: "u1", Audience: []string{"api"}, ExpiresAt: 4102444800}, Project: "securetoken", Level: 7}
	tok, err := AuthSignJSON(key, claims, TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out customAuthPayload
	if err := AuthVerifyJSON(context.Background(), tok, key, &out, ValidationPolicy{Issuer: "issuer", Audience: "api", RequireExp: true}); err != nil {
		t.Fatal(err)
	}
	if out.Project != "securetoken" || out.Level != 7 || out.Subject != "u1" {
		t.Fatalf("unexpected claims: %+v", out)
	}
}
