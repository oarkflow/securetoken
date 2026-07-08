package securetoken

import (
	"context"
	"testing"
	"time"
)

func TestJWTCompatPublic(t *testing.T) {
	k, _ := GenerateEd25519Key("k1")
	tok, err := NewWithClaims(PurposePublic, NewAccessClaims("u1", time.Hour)).SignedString(k.Private)
	if err != nil {
		t.Fatal(err)
	}
	var out Claims
	parsed, err := ParseWithClaims(context.Background(), tok, &out, func(*ParsedToken) (any, error) { return k.Public, nil }, ValidationPolicy{RequireExp: true})
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Valid || out.Subject != "u1" {
		t.Fatalf("invalid parsed token")
	}
}

func TestJWTCompatAuth(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	tok, err := NewWithClaims(PurposeAuth, NewAccessClaims("u1", time.Hour)).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	var out Claims
	parsed, err := ParseWithClaims(context.Background(), tok, &out, func(*ParsedToken) (any, error) { return key, nil }, ValidationPolicy{RequireExp: true})
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Valid || out.Subject != "u1" {
		t.Fatalf("invalid parsed token")
	}
}
