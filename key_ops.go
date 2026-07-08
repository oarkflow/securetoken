package securetoken

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"time"
)

const keyFooterPrefix = "kid:"

func FooterKID(id string) []byte {
	if id == "" {
		return nil
	}
	out := make([]byte, 0, len(keyFooterPrefix)+len(id))
	out = append(out, keyFooterPrefix...)
	out = append(out, id...)
	return out
}

func KeyIDFromFooter(footer []byte) (string, bool) {
	if !bytes.HasPrefix(footer, []byte(keyFooterPrefix)) || len(footer) == len(keyFooterPrefix) {
		return "", false
	}
	return string(footer[len(keyFooterPrefix):]), true
}

func ExtractFooter(token []byte) ([]byte, error) {
	switch {
	case bytes.HasPrefix(token, publicHeaderBytes):
		_, _, footerB64, ok := splitPublicOrAuth(token, publicHeaderBytes)
		if !ok {
			return nil, ErrInvalidToken
		}
		if len(footerB64) == 0 {
			return nil, nil
		}
		return rawURLEncoding.DecodeString(string(footerB64))
	case bytes.HasPrefix(token, authHeaderBytes):
		_, _, footerB64, ok := splitPublicOrAuth(token, authHeaderBytes)
		if !ok {
			return nil, ErrInvalidToken
		}
		if len(footerB64) == 0 {
			return nil, nil
		}
		return rawURLEncoding.DecodeString(string(footerB64))
	case bytes.HasPrefix(token, localHeaderBytes):
		_, footerB64, ok := splitLocalOrSeal(token, localHeaderBytes)
		if !ok {
			return nil, ErrInvalidToken
		}
		if len(footerB64) == 0 {
			return nil, nil
		}
		return rawURLEncoding.DecodeString(string(footerB64))
	case bytes.HasPrefix(token, sealHeaderBytes):
		_, footerB64, ok := splitLocalOrSeal(token, sealHeaderBytes)
		if !ok {
			return nil, ErrInvalidToken
		}
		if len(footerB64) == 0 {
			return nil, nil
		}
		return rawURLEncoding.DecodeString(string(footerB64))
	default:
		return nil, ErrInvalidToken
	}
}

func ExtractFooterKID(token []byte) (string, error) {
	footer, err := ExtractFooter(token)
	if err != nil {
		return "", err
	}
	kid, ok := KeyIDFromFooter(footer)
	if !ok {
		return "", ErrKeyNotFound
	}
	return kid, nil
}

func optionsWithKIDFooter(opts TokenOptions, key Key) TokenOptions {
	if len(opts.Footer) == 0 && key.ID != "" {
		opts.Footer = FooterKID(key.ID)
	}
	return opts
}

func SignClaimsWithKey(key Key, claims *Claims, opts TokenOptions) (string, error) {
	if err := key.require(PurposePublic, true); err != nil {
		return "", err
	}
	if claims.KeyID == "" {
		claims.KeyID = key.ID
	}
	return SignClaims(key.Private, claims, optionsWithKIDFooter(opts, key))
}

func VerifyClaimsWithKey(ctx context.Context, token string, key Key, out *Claims, policy ValidationPolicy) error {
	if err := key.require(PurposePublic, false); err != nil {
		return err
	}
	if len(policy.ExpectedFooter) == 0 && key.ID != "" {
		policy.ExpectedFooter = FooterKID(key.ID)
	}
	return VerifyClaims(ctx, token, key.Public, out, policy)
}

func AuthSignClaimsWithKey(key Key, claims *Claims, opts TokenOptions) (string, error) {
	if err := key.require(PurposeAuth, true); err != nil {
		return "", err
	}
	if claims.KeyID == "" {
		claims.KeyID = key.ID
	}
	return AuthSignClaims(key.Symmetric, claims, optionsWithKIDFooter(opts, key))
}

func AuthVerifyClaimsWithKey(ctx context.Context, token string, key Key, out *Claims, policy ValidationPolicy) error {
	if err := key.require(PurposeAuth, false); err != nil {
		return err
	}
	if len(policy.ExpectedFooter) == 0 && key.ID != "" {
		policy.ExpectedFooter = FooterKID(key.ID)
	}
	return AuthVerifyClaims(ctx, token, key.Symmetric, out, policy)
}

func EncryptClaimsWithKey(key Key, claims *Claims, opts TokenOptions) (string, error) {
	if err := key.require(PurposeLocal, true); err != nil {
		return "", err
	}
	if claims.KeyID == "" {
		claims.KeyID = key.ID
	}
	return EncryptClaims(key.Symmetric, claims, optionsWithKIDFooter(opts, key))
}

func DecryptClaimsWithKey(ctx context.Context, token string, key Key, out *Claims, policy ValidationPolicy) error {
	if err := key.require(PurposeLocal, false); err != nil {
		return err
	}
	if len(policy.ExpectedFooter) == 0 && key.ID != "" {
		policy.ExpectedFooter = FooterKID(key.ID)
	}
	return DecryptClaims(ctx, token, key.Symmetric, out, policy)
}

func VerifyClaimsWithKeyStore(ctx context.Context, token string, store KeyStore, out *Claims, policy ValidationPolicy) error {
	kid, err := ExtractFooterKID(stringToBytes(token))
	if err != nil {
		return err
	}
	key, err := store.KeyByID(ctx, kid)
	if err != nil {
		return err
	}
	return VerifyClaimsWithKey(ctx, token, key, out, policy)
}

func AuthVerifyClaimsWithKeyStore(ctx context.Context, token string, store KeyStore, out *Claims, policy ValidationPolicy) error {
	kid, err := ExtractFooterKID(stringToBytes(token))
	if err != nil {
		return err
	}
	key, err := store.KeyByID(ctx, kid)
	if err != nil {
		return err
	}
	return AuthVerifyClaimsWithKey(ctx, token, key, out, policy)
}

func DecryptClaimsWithKeyStore(ctx context.Context, token string, store KeyStore, out *Claims, policy ValidationPolicy) error {
	kid, err := ExtractFooterKID(stringToBytes(token))
	if err != nil {
		return err
	}
	key, err := store.KeyByID(ctx, kid)
	if err != nil {
		return err
	}
	return DecryptClaimsWithKey(ctx, token, key, out, policy)
}

func ParseEd25519PrivateKeyBase64(id string, b64 string) (Key, error) {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return Key{}, ErrInvalidKey
	}
	priv := ed25519.PrivateKey(b)
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, priv.Public().(ed25519.PublicKey))
	return Key{ID: id, Purpose: PurposePublic, State: KeyActive, Public: pub, Private: priv, CreatedAt: time.Now()}, nil
}

func ParseSymmetricKeyBase64(id string, purpose Purpose, b64 string) (Key, error) {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(b) < 32 {
		return Key{}, ErrInvalidKey
	}
	return Key{ID: id, Purpose: purpose, State: KeyActive, Symmetric: b, CreatedAt: time.Now()}, nil
}
