package securetoken

import (
	"context"
	"crypto/rand"
	"testing"
	"time"
)

func TestRejectDuplicateClaims(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	tok, err := AuthSignBytesAppend(nil, key, []byte(`{"sub":"u1","sub":"u2","exp":4102444800}`), TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out Claims
	if err := AuthVerifyClaims(context.Background(), string(tok), key, &out, ValidationPolicy{}); err != ErrDuplicateClaim {
		t.Fatalf("expected duplicate claim rejection, got %v", err)
	}
}

func TestRejectUnknownClaimsWhenPolicyRequires(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	tok, err := AuthSignBytesAppend(nil, key, []byte(`{"sub":"u1","exp":4102444800,"unknown":"x"}`), TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out Claims
	if err := AuthVerifyClaims(context.Background(), string(tok), key, &out, ValidationPolicy{RejectUnknownClaims: true}); err != ErrUnknownClaim {
		t.Fatalf("expected unknown claim rejection, got %v", err)
	}
}

func TestTypedKeyStorePublicRoundTrip(t *testing.T) {
	ring := NewKeyRing()
	k, err := GenerateEd25519Key("pub-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Add(k, true); err != nil {
		t.Fatal(err)
	}
	claims := NewAccessClaims("u1", time.Hour)
	claims.Issuer = "issuer"
	claims.Audience = []string{"api"}
	tok, err := SignClaimsWithKey(k, &claims, TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out Claims
	if err := VerifyClaimsWithKeyStore(context.Background(), tok, ring, &out, ValidationPolicy{Issuer: "issuer", Audience: "api", RequireExp: true, RequireSub: true}); err != nil {
		t.Fatal(err)
	}
	if out.KeyID != "pub-1" || out.Subject != "u1" {
		t.Fatalf("unexpected claims: %+v", out)
	}
}

func TestLocalCodecUsageLimit(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	codec, err := NewLocalCodecWithLimits(key, LocalCodecLimits{MaxEncryptions: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := codec.EncryptBytesAppend(nil, []byte("one"), TokenOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := codec.EncryptBytesAppend(nil, []byte("two"), TokenOptions{}); err != ErrKeyUsageLimit {
		t.Fatalf("expected usage limit, got %v", err)
	}
}
