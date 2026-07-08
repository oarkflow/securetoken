package securetoken

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func newTestAuthKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func newTestJTI(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestAccessTokenRevocationWithoutReplayConsumption(t *testing.T) {
	ctx := context.Background()
	key := newTestAuthKey(t)
	codec, err := NewAuthCodec(key)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryTokenStore()
	claims := NewAccessClaims("user-1", time.Minute)
	claims.Issuer = "https://issuer.example"
	claims.Audience = []string{"api"}
	claims.ID = newTestJTI(t)
	claims.SessionID = "session-1"

	token, err := codec.SignClaims(&claims, TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	policy := StrictAccessPolicy("https://issuer.example", "api", store)
	var out Claims
	if err := codec.VerifyClaims(ctx, token, &out, policy); err != nil {
		t.Fatal(err)
	}
	// Access token can be used again until expiry because this is a blacklist
	// check, not refresh-token replay consumption.
	if err := codec.VerifyClaims(ctx, token, &out, policy); err != nil {
		t.Fatalf("second access-token verification failed: %v", err)
	}
	if err := store.RevokeJTI(ctx, claims.ID, time.Unix(claims.ExpiresAt, 0)); err != nil {
		t.Fatal(err)
	}
	if err := codec.VerifyClaims(ctx, token, &out, policy); err != ErrTokenRevoked {
		t.Fatalf("expected revoked token, got %v", err)
	}
}

func TestRefreshTokenReplayRevokesFamily(t *testing.T) {
	ctx := context.Background()
	key := newTestAuthKey(t)
	codec, err := NewAuthCodec(key)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryTokenStore()
	claims := NewRefreshClaims("user-1", "session-1", "family-1", time.Hour)
	claims.Issuer = "https://issuer.example"
	claims.Audience = []string{"auth"}
	claims.ID = newTestJTI(t)

	token, err := codec.SignClaims(&claims, TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	policy := StrictRefreshPolicy("https://issuer.example", "auth", store, store)
	var out Claims
	if err := codec.VerifyClaims(ctx, token, &out, policy); err != nil {
		t.Fatal(err)
	}
	if err := codec.VerifyClaims(ctx, token, &out, policy); err != ErrReplayDetected {
		t.Fatalf("expected replay, got %v", err)
	}
	if revoked, err := store.IsRevoked(ctx, claims); err != nil || !revoked {
		t.Fatalf("expected refresh family revoked, revoked=%v err=%v", revoked, err)
	}
}

type orgClaims struct {
	Claims
	OrgID string `json:"org_id"`
}

func (c *orgClaims) RegisteredClaims() *Claims { return &c.Claims }

func (c *orgClaims) ValidateCustomClaims(_ context.Context, _ ValidationPolicy) error {
	if c.OrgID == "" {
		return ErrMalformedClaims
	}
	return nil
}

func TestCustomClaimsRegisteredValidation(t *testing.T) {
	ctx := context.Background()
	key := newTestAuthKey(t)
	claims := orgClaims{Claims: NewAccessClaims("user-1", time.Minute), OrgID: "org-1"}
	claims.Issuer = "https://issuer.example"
	claims.Audience = []string{"api"}
	claims.ID = newTestJTI(t)
	token, err := AuthSignJSON(key, claims, TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var out orgClaims
	policy := StrictAccessPolicy("https://issuer.example", "api", NewMemoryTokenStore())
	policy.RejectUnknownClaims = false
	if err := AuthVerifyJSON(ctx, token, key, &out, policy); err != nil {
		t.Fatal(err)
	}
	if out.OrgID != "org-1" || out.Subject != "user-1" {
		t.Fatalf("custom claims mismatch: %+v", out)
	}
}

func TestExtendableClaims(t *testing.T) {
	var c ExtendableClaims
	raw := []byte(`{"iss":"i","sub":"s","aud":["a"],"exp":9999999999,"iat":1,"jti":"j","typ":"access","org_id":"org-1"}`)
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if c.Subject != "s" || string(c.Extra["org_id"]) != `"org-1"` {
		t.Fatalf("extendable claims mismatch: %+v", c)
	}
}
