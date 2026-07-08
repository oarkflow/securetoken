package securetoken

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
)

func AuthSignClaims(key []byte, claims *Claims, opts TokenOptions) (string, error) {
	var payloadBuf [1024]byte
	payloadBytes := AppendClaimsJSON(payloadBuf[:0], claims)
	encodedPayloadLen := rawURLEncoding.EncodedLen(len(payloadBytes))
	tokenLen := len(AuthHeader) + encodedPayloadLen + 1 + rawURLEncoding.EncodedLen(sha256.Size)
	if len(opts.Footer) > 0 {
		tokenLen += 1 + rawURLEncoding.EncodedLen(len(opts.Footer))
	}
	out := make([]byte, 0, tokenLen)
	var scratchBuf [4096]byte
	out, err := AuthSignBytesAppendScratch(out, scratchBuf[:0], key, payloadBytes, opts)
	if err != nil {
		return "", err
	}
	return bytesToString(out), nil
}

func AuthVerifyClaims(ctx context.Context, token string, key []byte, out *Claims, policy ValidationPolicy) error {
	scratch := make([]byte, 0, len(token)+128+len(policy.ImplicitAssertion)+len(policy.ExpectedFooter))
	payload, footer, err := AuthVerifyBytesScratch(stringToBytes(token), key, scratch, policy)
	if err != nil {
		return err
	}
	if len(policy.ExpectedFooter) > 0 && !bytes.Equal(footer, policy.ExpectedFooter) {
		return ErrFooterMismatch
	}
	if err := unmarshalClaimsFastPolicy(payload, out, policy.RejectUnknownClaims); err != nil {
		return err
	}
	return ValidateClaims(ctx, *out, policy)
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
	if len(policy.ExpectedFooter) > 0 && !bytes.Equal(footer, policy.ExpectedFooter) {
		return ErrFooterMismatch
	}
	if err := unmarshalClaimsFastPolicy(payload, out, policy.RejectUnknownClaims); err != nil {
		return err
	}
	return ValidateClaims(ctx, *out, policy)
}

func EncryptClaims(key []byte, claims *Claims, opts TokenOptions) (string, error) {
	payloadPool := getPooledBuffer()
	payloadBytes := AppendClaimsJSON((*payloadPool)[:0], claims)
	bodyLen := localNonceSize + len(payloadBytes) + 16
	tokenLen := len(LocalHeader) + rawURLEncoding.EncodedLen(bodyLen)
	if len(opts.Footer) > 0 {
		tokenLen += 1 + rawURLEncoding.EncodedLen(len(opts.Footer))
	}
	out := make([]byte, 0, tokenLen)
	scratchPool := getPooledBuffer()
	out, err := EncryptBytesAppendScratch(out, (*scratchPool)[:0], key, payloadBytes, opts)
	putPooledBuffer(scratchPool)
	putPooledBuffer(payloadPool)
	if err != nil {
		return "", err
	}
	return bytesToString(out), nil
}

func DecryptClaims(ctx context.Context, token string, key []byte, out *Claims, policy ValidationPolicy) error {
	scratch := make([]byte, 0, len(token)+128+len(policy.ImplicitAssertion)+len(policy.ExpectedFooter))
	payload, footer, err := DecryptBytesScratch(stringToBytes(token), key, scratch, policy)
	if err != nil {
		return err
	}
	if len(policy.ExpectedFooter) > 0 && !bytes.Equal(footer, policy.ExpectedFooter) {
		return ErrFooterMismatch
	}
	if err := unmarshalClaimsFastPolicy(payload, out, policy.RejectUnknownClaims); err != nil {
		return err
	}
	return ValidateClaims(ctx, *out, policy)
}
