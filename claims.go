package securetoken

import (
	"context"
	"encoding/json"
	"time"
)

const (
	TokenTypeAccess  = "access"
	TokenTypeRefresh = "refresh"
)

// Claims is the default JWT-compatible registered claims model. It includes a
// few security-operational claims used by this package:
//
//	typ/token type: access vs refresh
//	sid/session ID: blacklist all tokens for a session
//	fid/family ID: blacklist a refresh-token family after reuse
//
// Applications needing custom fields can embed Claims in their own struct and
// implement RegisteredClaims() *securetoken.Claims, or use ExtendableClaims.
type Claims struct {
	Issuer    string   `json:"iss,omitempty"`
	Subject   string   `json:"sub,omitempty"`
	Audience  []string `json:"aud,omitempty"`
	ExpiresAt int64    `json:"exp,omitempty"`
	NotBefore int64    `json:"nbf,omitempty"`
	IssuedAt  int64    `json:"iat,omitempty"`
	ID        string   `json:"jti,omitempty"`
	KeyID     string   `json:"kid,omitempty"`
	Type      string   `json:"typ,omitempty"`

	Scope     []string `json:"scope,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	TenantID  string   `json:"tenant_id,omitempty"`
	SessionID string   `json:"sid,omitempty"`
	FamilyID  string   `json:"fid,omitempty"`
	Critical  []string `json:"crit,omitempty"`

	arrayScratch [10]string `json:"-"`
}

func NewAccessClaims(subject string, ttl time.Duration) Claims {
	now := time.Now().Unix()
	return Claims{Subject: subject, Type: TokenTypeAccess, IssuedAt: now, ExpiresAt: now + int64(ttl.Seconds())}
}

func NewRefreshClaims(subject, sessionID, familyID string, ttl time.Duration) Claims {
	now := time.Now().Unix()
	return Claims{Subject: subject, Type: TokenTypeRefresh, SessionID: sessionID, FamilyID: familyID, IssuedAt: now, ExpiresAt: now + int64(ttl.Seconds())}
}

func (c Claims) Marshal() ([]byte, error)   { return json.Marshal(c) }
func (c *Claims) Unmarshal(b []byte) error  { return json.Unmarshal(b, c) }
func (c *Claims) RegisteredClaims() *Claims { return c }

// CompactClaims is a fixed-layout claims object useful for high-throughput
// services that need small tokens and minimal encoding overhead.
type CompactClaims struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat,omitempty"`
	Aud string `json:"aud,omitempty"`
	Iss string `json:"iss,omitempty"`
	JTI string `json:"jti,omitempty"`
	Typ string `json:"typ,omitempty"`
}

// RegisteredClaimsProvider lets custom claim structs participate in built-in
// validation/revocation. Embed Claims and return it from this method.
type RegisteredClaimsProvider interface {
	RegisteredClaims() *Claims
}

// CustomClaimsValidator lets custom claim structs add application-specific
// validation after registered claims pass.
type CustomClaimsValidator interface {
	ValidateCustomClaims(ctx context.Context, policy ValidationPolicy) error
}

// JSONAppender enables zero-allocation custom claim encoding. If a payload
// implements this interface, token sign/encrypt functions call it instead of
// json.Marshal.
type JSONAppender interface {
	AppendJSON(dst []byte) []byte
}
