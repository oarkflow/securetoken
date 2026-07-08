package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	securetoken "github.com/oarkflow/securetoken"
)

func tokenID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func main() {
	ctx := context.Background()
	store := securetoken.NewMemoryTokenStore() // replace with Redis/SQL in production

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	codec, err := securetoken.NewAuthCodec(key)
	if err != nil {
		panic(err)
	}

	access := securetoken.NewAccessClaims("user-123", 15*time.Minute)
	access.Issuer = "https://auth.example.com"
	access.Audience = []string{"care-api"}
	access.ID = tokenID()
	access.SessionID = "session-123"
	access.Scope = []string{"encounter:read"}

	refresh := securetoken.NewRefreshClaims("user-123", "session-123", "family-123", 30*24*time.Hour)
	refresh.Issuer = "https://auth.example.com"
	refresh.Audience = []string{"auth-api"}
	refresh.ID = tokenID()

	accessToken, err := codec.SignClaims(&access, securetoken.TokenOptions{})
	if err != nil {
		panic(err)
	}
	refreshToken, err := codec.SignClaims(&refresh, securetoken.TokenOptions{})
	if err != nil {
		panic(err)
	}

	var accessOut securetoken.Claims
	accessPolicy := securetoken.StrictAccessPolicy("https://auth.example.com", "care-api", store)
	if err := codec.VerifyClaims(ctx, accessToken, &accessOut, accessPolicy); err != nil {
		panic(err)
	}
	// Access token can be verified multiple times until expiry/revocation.
	if err := codec.VerifyClaims(ctx, accessToken, &accessOut, accessPolicy); err != nil {
		panic(err)
	}

	if err := store.RevokeJTI(ctx, access.ID, time.Unix(access.ExpiresAt, 0)); err != nil {
		panic(err)
	}
	if err := codec.VerifyClaims(ctx, accessToken, &accessOut, accessPolicy); err != securetoken.ErrTokenRevoked {
		panic(fmt.Sprintf("expected revoked access token, got %v", err))
	}

	var refreshOut securetoken.Claims
	refreshPolicy := securetoken.StrictRefreshPolicy("https://auth.example.com", "auth-api", store, store)
	if err := codec.VerifyClaims(ctx, refreshToken, &refreshOut, refreshPolicy); err != nil {
		panic(err)
	}
	if err := codec.VerifyClaims(ctx, refreshToken, &refreshOut, refreshPolicy); err != securetoken.ErrReplayDetected {
		panic(fmt.Sprintf("expected refresh replay, got %v", err))
	}

	fmt.Println("access token revoked and refresh-token replay detected")
}
