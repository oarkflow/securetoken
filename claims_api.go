package securetoken

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
)

func AuthSignClaims(key []byte, claims *Claims, opts TokenOptions) (string, error) {
	codec, err := cachedAuthCodec(key)
	if err != nil {
		return "", err
	}
	return codec.SignClaims(claims, opts)
}

func AuthVerifyClaims(ctx context.Context, token string, key []byte, out *Claims, policy ValidationPolicy) error {
	codec, err := cachedAuthCodec(key)
	if err != nil {
		return err
	}
	return codec.VerifyClaims(ctx, token, out, policy)
}

func SignClaims(privateKey ed25519.PrivateKey, claims *Claims, opts TokenOptions) (string, error) {
	var payloadBuf [1024]byte
	payloadBytes := AppendClaimsJSON(payloadBuf[:0], claims)
	tokenLen := len(PublicHeader) + rawURLEncoding.EncodedLen(len(payloadBytes)) + 1 + rawURLEncoding.EncodedLen(ed25519.SignatureSize)
	if len(opts.Footer) > 0 {
		tokenLen += 1 + rawURLEncoding.EncodedLen(len(opts.Footer))
	}
	out := make([]byte, 0, tokenLen)
	var scratchBuf [4096]byte
	out, err := SignBytesAppendScratch(out, scratchBuf[:0], privateKey, payloadBytes, opts)
	if err != nil {
		return "", err
	}
	return bytesToString(out), nil
}

func VerifyClaims(ctx context.Context, token string, publicKey ed25519.PublicKey, out *Claims, policy ValidationPolicy) error {
	scratch := make([]byte, 0, len(token)+128+len(policy.ImplicitAssertion)+len(policy.ExpectedFooter))
	payload, footer, err := VerifyBytesScratch(stringToBytes(token), publicKey, scratch, policy)
	if err != nil {
		return err
	}
	if len(policy.ExpectedFooter) > 0 && subtle.ConstantTimeCompare(footer, policy.ExpectedFooter) != 1 {
		return ErrFooterMismatch
	}
	if err := unmarshalClaimsFastPolicy(payload, out, policy.RejectUnknownClaims); err != nil {
		return err
	}
	return ValidateClaims(ctx, *out, policy)
}

func EncryptClaims(key []byte, claims *Claims, opts TokenOptions) (string, error) {
	codec, err := cachedLocalCodec(key)
	if err != nil {
		return "", err
	}
	return codec.EncryptClaims(claims, opts)
}

func DecryptClaims(ctx context.Context, token string, key []byte, out *Claims, policy ValidationPolicy) error {
	codec, err := cachedLocalCodec(key)
	if err != nil {
		return err
	}
	return codec.DecryptClaims(ctx, token, out, policy)
}
