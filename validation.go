package securetoken

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"time"
)

type Clock interface{ Now() time.Time }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// ReplayChecker is for one-time-use tokens such as refresh tokens, password-reset
// tokens, and magic links. Do not use ReplayChecker for normal bearer access
// tokens, because access tokens are normally used multiple times until expiry.
type ReplayChecker interface {
	Seen(ctx context.Context, jti string, expiresAt time.Time) (bool, error)
}

// RevocationChecker is for access-token and refresh-token blacklist checks. It
// must be a read-only check: validation calls it on every request and it must
// not mark the token as consumed.
type RevocationChecker interface {
	IsRevoked(ctx context.Context, claims Claims) (bool, error)
}

// RevocationStore is the production-facing blacklist/revocation contract. Use a
// distributed implementation such as Redis, SQL, or your IdP/session database in
// multi-node deployments. MemoryTokenStore implements this for tests/examples.
type RevocationStore interface {
	RevocationChecker
	RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error
	RevokeSession(ctx context.Context, sessionID string, expiresAt time.Time) error
	RevokeFamily(ctx context.Context, familyID string, expiresAt time.Time) error
	RevokeSubject(ctx context.Context, subject string, expiresAt time.Time) error
}

type ValidationPolicy struct {
	Issuer              string
	Audience            string
	Leeway              time.Duration
	MaxTTL              time.Duration
	RequireExp          bool
	RequireSub          bool
	RequireIAT          bool
	RequireJTI          bool
	RequireType         string
	AllowedCrit         map[string]struct{}
	ExpectedFooter      []byte
	ImplicitAssertion   []byte
	MaxTokenSize        int
	RejectUnknownClaims bool
	Clock               Clock

	// Revocation checks blacklist/revocation state without consuming the token.
	// This is the correct control for access tokens.
	Revocation RevocationChecker

	// Replay is a consume-on-validation control for one-time tokens. This is the
	// correct control for refresh-token rotation, not for access tokens.
	Replay ReplayChecker

	// RevokeFamilyOnReplay blacklists the whole refresh-token family when a used
	// refresh token is observed again. It requires Revocation to implement
	// RevocationStore and claims.FamilyID to be set.
	RevokeFamilyOnReplay bool
}

func (p ValidationPolicy) withDefaults() ValidationPolicy {
	if p.Clock == nil {
		p.Clock = realClock{}
	}
	if p.MaxTokenSize <= 0 {
		p.MaxTokenSize = DefaultMaxTokenSize
	}
	return p
}

func ValidateClaims(ctx context.Context, claims Claims, policy ValidationPolicy) error {
	policy = policy.withDefaults()
	if policy.RequireSub && claims.Subject == "" {
		return ErrSubjectRequired
	}
	if policy.RequireExp && claims.ExpiresAt == 0 {
		return ErrExpiryRequired
	}
	if policy.RequireType != "" && claims.Type != policy.RequireType {
		return ErrTokenTypeInvalid
	}
	if policy.Issuer != "" && claims.Issuer != policy.Issuer {
		return ErrIssuerInvalid
	}
	if policy.Audience != "" && !audContains(claims.Audience, policy.Audience) {
		return ErrAudienceInvalid
	}
	nowUnix := int64(0)
	if claims.ExpiresAt > 0 || claims.NotBefore > 0 || policy.Replay != nil || policy.Revocation != nil {
		nowUnix = policy.Clock.Now().Unix()
		leeway := int64(policy.Leeway / time.Second)
		if claims.ExpiresAt > 0 && nowUnix > claims.ExpiresAt+leeway {
			return ErrTokenExpired
		}
		if claims.NotBefore > 0 && nowUnix+leeway < claims.NotBefore {
			return ErrTokenNotYetValid
		}
	}
	if policy.RequireIAT && claims.IssuedAt == 0 {
		return ErrMalformedClaims
	}
	if policy.MaxTTL > 0 && claims.IssuedAt > 0 && claims.ExpiresAt > 0 && claims.ExpiresAt-claims.IssuedAt > int64(policy.MaxTTL/time.Second) {
		return ErrMalformedClaims
	}
	if policy.RequireJTI && claims.ID == "" {
		return ErrMalformedClaims
	}
	if len(claims.Critical) > 0 {
		for _, c := range claims.Critical {
			if _, ok := policy.AllowedCrit[c]; !ok {
				return ErrCriticalClaim
			}
		}
	}
	if policy.Revocation != nil {
		revoked, err := policy.Revocation.IsRevoked(ctx, claims)
		if err != nil {
			return err
		}
		if revoked {
			return ErrTokenRevoked
		}
	}
	if policy.Replay != nil && claims.ID != "" {
		expUnix := nowUnix + 60
		if claims.ExpiresAt > 0 {
			expUnix = claims.ExpiresAt
		}
		seen, err := policy.Replay.Seen(ctx, claims.ID, time.Unix(expUnix, 0))
		if err != nil {
			return err
		}
		if seen {
			if policy.RevokeFamilyOnReplay && claims.FamilyID != "" {
				if store, ok := policy.Revocation.(RevocationStore); ok {
					_ = store.RevokeFamily(ctx, claims.FamilyID, time.Unix(expUnix, 0))
				}
			}
			return ErrReplayDetected
		}
	}
	return nil
}

func audContains(aud []string, want string) bool {
	for _, a := range aud {
		if subtle.ConstantTimeCompare([]byte(a), []byte(want)) == 1 {
			return true
		}
	}
	return false
}

func decodeClaimsStrict(payload []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	return dec.Decode(out)
}
