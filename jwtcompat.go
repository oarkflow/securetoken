package securetoken

import (
	"context"
	"crypto/ed25519"
)

// Token is a small JWT-style compatibility wrapper. It intentionally does not
// allow a token-controlled algorithm. Purpose is selected by trusted caller code.
type Token struct {
	Purpose           Purpose
	Claims            any
	Footer            []byte
	ImplicitAssertion []byte
}

func NewWithClaims(purpose Purpose, claims any) *Token {
	return &Token{Purpose: purpose, Claims: claims}
}

func (t *Token) SignedString(key any) (string, error) {
	opts := TokenOptions{Footer: t.Footer, ImplicitAssertion: t.ImplicitAssertion}
	switch t.Purpose {
	case PurposePublic:
		priv, ok := key.(ed25519.PrivateKey)
		if !ok {
			return "", ErrInvalidKey
		}
		return SignJSON(priv, t.Claims, opts)
	case PurposeAuth:
		sym, ok := key.([]byte)
		if !ok {
			return "", ErrInvalidKey
		}
		return AuthSignJSON(sym, t.Claims, opts)
	case PurposeLocal:
		sym, ok := key.([]byte)
		if !ok {
			return "", ErrInvalidKey
		}
		return EncryptJSON(sym, t.Claims, opts)
	default:
		return "", ErrInvalidPurpose
	}
}

type ParsedToken struct {
	Purpose Purpose
	Footer  []byte
	Valid   bool
	Raw     string
}

type KeyFunc func(*ParsedToken) (any, error)

func ParseWithClaims(ctx context.Context, raw string, claims any, keyFunc KeyFunc, policy ValidationPolicy) (*ParsedToken, error) {
	parsed := &ParsedToken{Purpose: ParsePurpose(raw), Raw: raw}
	if parsed.Purpose == 0 {
		return parsed, ErrInvalidToken
	}
	key, err := keyFunc(parsed)
	if err != nil {
		return parsed, err
	}
	switch parsed.Purpose {
	case PurposePublic:
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return parsed, ErrInvalidKey
		}
		payload, footer, err := VerifyBytes([]byte(raw), pub, policy)
		if err != nil {
			return parsed, err
		}
		parsed.Footer = footer
		if err := unmarshalAndValidate(ctx, payload, claims, policy); err != nil {
			return parsed, err
		}
	case PurposeAuth:
		sym, ok := key.([]byte)
		if !ok {
			return parsed, ErrInvalidKey
		}
		payload, footer, err := AuthVerifyBytes([]byte(raw), sym, policy)
		if err != nil {
			return parsed, err
		}
		parsed.Footer = footer
		if err := unmarshalAndValidate(ctx, payload, claims, policy); err != nil {
			return parsed, err
		}
	case PurposeLocal:
		sym, ok := key.([]byte)
		if !ok {
			return parsed, ErrInvalidKey
		}
		payload, footer, err := DecryptBytes([]byte(raw), sym, policy)
		if err != nil {
			return parsed, err
		}
		parsed.Footer = footer
		if err := unmarshalAndValidate(ctx, payload, claims, policy); err != nil {
			return parsed, err
		}
	default:
		return parsed, ErrInvalidPurpose
	}
	parsed.Valid = true
	return parsed, nil
}
