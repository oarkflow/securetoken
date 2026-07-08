package securetoken

import "errors"

var (
	ErrInvalidToken     = errors.New("securetoken: invalid token")
	ErrInvalidSignature = errors.New("securetoken: invalid signature")
	ErrInvalidKey       = errors.New("securetoken: invalid key")
	ErrInvalidPurpose   = errors.New("securetoken: invalid key purpose")
	ErrTokenExpired     = errors.New("securetoken: token expired")
	ErrTokenNotYetValid = errors.New("securetoken: token not yet valid")
	ErrIssuerInvalid    = errors.New("securetoken: issuer invalid")
	ErrAudienceInvalid  = errors.New("securetoken: audience invalid")
	ErrSubjectRequired  = errors.New("securetoken: subject required")
	ErrExpiryRequired   = errors.New("securetoken: expiry required")
	ErrTokenTooLarge    = errors.New("securetoken: token too large")
	ErrFooterMismatch   = errors.New("securetoken: footer mismatch")
	ErrReplayDetected   = errors.New("securetoken: replay detected")
	ErrTokenRevoked     = errors.New("securetoken: token revoked")
	ErrTokenTypeInvalid = errors.New("securetoken: token type invalid")
	ErrCriticalClaim    = errors.New("securetoken: unsupported critical claim")
	ErrKeyNotFound      = errors.New("securetoken: key not found")
	ErrKeyInactive      = errors.New("securetoken: key inactive")
	ErrMalformedClaims  = errors.New("securetoken: malformed claims")
	ErrDuplicateClaim   = errors.New("securetoken: duplicate claim")
	ErrUnknownClaim     = errors.New("securetoken: unknown claim")
	ErrKeyUsageLimit    = errors.New("securetoken: key usage limit exceeded")
	ErrUnsupportedJSON  = errors.New("securetoken: unsupported json payload")
)
