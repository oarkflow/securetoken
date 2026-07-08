package securetoken

import "time"

// StrictAccessPolicy returns a fail-closed access-token policy suitable for APIs.
// Access tokens are reusable bearer tokens until expiry; this policy uses
// RevocationChecker/blacklist checks and intentionally does not consume JTI via
// ReplayChecker.
func StrictAccessPolicy(issuer, audience string, revocation RevocationChecker) ValidationPolicy {
	return ValidationPolicy{
		Issuer:              issuer,
		Audience:            audience,
		Leeway:              30 * time.Second,
		MaxTTL:              15 * time.Minute,
		RequireExp:          true,
		RequireSub:          true,
		RequireIAT:          true,
		RequireJTI:          true,
		RequireType:         TokenTypeAccess,
		AllowedCrit:         map[string]struct{}{},
		MaxTokenSize:        4096,
		RejectUnknownClaims: true,
		Revocation:          revocation,
	}
}

// StrictRefreshPolicy returns a longer-lived refresh-token policy. Refresh
// tokens are one-time tokens: validation consumes the JTI through ReplayChecker,
// and optional RevocationChecker blacklists JTI/session/family/subject.
func StrictRefreshPolicy(issuer, audience string, replay ReplayChecker, revocation RevocationChecker) ValidationPolicy {
	return ValidationPolicy{
		Issuer:               issuer,
		Audience:             audience,
		Leeway:               30 * time.Second,
		MaxTTL:               30 * 24 * time.Hour,
		RequireExp:           true,
		RequireSub:           true,
		RequireIAT:           true,
		RequireJTI:           true,
		RequireType:          TokenTypeRefresh,
		AllowedCrit:          map[string]struct{}{},
		MaxTokenSize:         4096,
		RejectUnknownClaims:  true,
		Replay:               replay,
		Revocation:           revocation,
		RevokeFamilyOnReplay: true,
	}
}
