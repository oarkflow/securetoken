package securetoken

import (
	"context"
	"crypto/rand"
	"testing"
	"time"
)

func TestPublicSignVerify(t *testing.T) {
	k, err := GenerateEd25519Key("k1")
	if err != nil {
		t.Fatal(err)
	}
	claims := NewAccessClaims("u1", time.Hour)
	claims.Issuer = "issuer"
	claims.Audience = []string{"api"}
	tok, err := SignJSON(k.Private, claims, TokenOptions{Footer: []byte("kid:k1")})
	if err != nil {
		t.Fatal(err)
	}
	var out Claims
	err = VerifyJSON(context.Background(), tok, k.Public, &out, ValidationPolicy{Issuer: "issuer", Audience: "api", RequireExp: true, RequireSub: true, ExpectedFooter: []byte("kid:k1")})
	if err != nil {
		t.Fatal(err)
	}
	if out.Subject != "u1" {
		t.Fatalf("subject mismatch: %s", out.Subject)
	}
}

func TestPublicRejectsTamper(t *testing.T) {
	k, _ := GenerateEd25519Key("k1")
	tok, err := SignJSON(k.Private, NewAccessClaims("u1", time.Hour), TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b := []byte(tok)
	b[len(b)-1] ^= 1
	var out Claims
	if err := VerifyJSON(context.Background(), string(b), k.Public, &out, ValidationPolicy{}); err == nil {
		t.Fatal("expected tamper rejection")
	}
}

func TestAuthSignVerify(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	tok, err := AuthSignJSON(key, NewAccessClaims("u1", time.Hour), TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out Claims
	if err := AuthVerifyJSON(context.Background(), tok, key, &out, ValidationPolicy{RequireExp: true}); err != nil {
		t.Fatal(err)
	}
}

func TestLocalEncryptDecrypt(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	tok, err := EncryptJSON(key, NewAccessClaims("u1", time.Hour), TokenOptions{Footer: []byte("local")})
	if err != nil {
		t.Fatal(err)
	}
	var out Claims
	if err := DecryptJSON(context.Background(), tok, key, &out, ValidationPolicy{ExpectedFooter: []byte("local")}); err != nil {
		t.Fatal(err)
	}
	if out.Subject != "u1" {
		t.Fatal(out.Subject)
	}
}

func TestExpired(t *testing.T) {
	k, _ := GenerateEd25519Key("k1")
	claims := Claims{Subject: "u1", ExpiresAt: time.Now().Add(-time.Minute).Unix()}
	tok, err := SignJSON(k.Private, claims, TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out Claims
	if err := VerifyJSON(context.Background(), tok, k.Public, &out, ValidationPolicy{RequireExp: true}); err != ErrTokenExpired {
		t.Fatalf("expected expired, got %v", err)
	}
}

func TestReplayCache(t *testing.T) {
	cache := NewMemoryReplayCache()
	claims := NewAccessClaims("u1", time.Hour)
	claims.ID = "jti-1"
	if err := ValidateClaims(context.Background(), claims, ValidationPolicy{Replay: cache}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateClaims(context.Background(), claims, ValidationPolicy{Replay: cache}); err != ErrReplayDetected {
		t.Fatalf("expected replay, got %v", err)
	}
}
