package securetoken

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"reflect"
)

type TokenOptions struct {
	Footer            []byte
	ImplicitAssertion []byte
}

func SignJSON(privateKey ed25519.PrivateKey, payload any, opts TokenOptions) (string, error) {
	switch v := payload.(type) {
	case Claims:
		var payloadBuf [1024]byte
		return signJSONPayload(privateKey, AppendClaimsJSON(payloadBuf[:0], &v), opts)
	case *Claims:
		if v == nil {
			return signJSONPayload(privateKey, []byte("null"), opts)
		}
		var payloadBuf [1024]byte
		return signJSONPayload(privateKey, AppendClaimsJSON(payloadBuf[:0], v), opts)
	case CompactClaims:
		var payloadBuf [512]byte
		return signJSONPayload(privateKey, AppendCompactClaimsJSON(payloadBuf[:0], &v), opts)
	case *CompactClaims:
		if v == nil {
			return signJSONPayload(privateKey, []byte("null"), opts)
		}
		var payloadBuf [512]byte
		return signJSONPayload(privateKey, AppendCompactClaimsJSON(payloadBuf[:0], v), opts)
	case []byte:
		return signJSONPayload(privateKey, v, opts)
	case json.RawMessage:
		return signJSONPayload(privateKey, v, opts)
	default:
		var payloadBuf [1024]byte
		payloadBytes, err := appendReflectJSON(payloadBuf[:0], reflect.ValueOf(payload))
		if err != nil {
			return "", err
		}
		return signJSONPayload(privateKey, payloadBytes, opts)
	}
}

func signJSONPayload(privateKey ed25519.PrivateKey, payloadBytes []byte, opts TokenOptions) (string, error) {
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

// SignJSONAppendScratch appends a public signed token to dst. It avoids the
// returned-string allocation and is the preferred high-throughput public API.
func SignJSONAppendScratch(dst, payloadScratch, signScratch []byte, privateKey ed25519.PrivateKey, payload any, opts TokenOptions) ([]byte, error) {
	payloadScratch = payloadScratch[:0]
	switch v := payload.(type) {
	case Claims:
		payloadScratch = AppendClaimsJSON(payloadScratch, &v)
	case *Claims:
		if v == nil {
			payloadScratch = append(payloadScratch, "null"...)
		} else {
			payloadScratch = AppendClaimsJSON(payloadScratch, v)
		}
	case CompactClaims:
		payloadScratch = AppendCompactClaimsJSON(payloadScratch, &v)
	case *CompactClaims:
		if v == nil {
			payloadScratch = append(payloadScratch, "null"...)
		} else {
			payloadScratch = AppendCompactClaimsJSON(payloadScratch, v)
		}
	case []byte:
		payloadScratch = append(payloadScratch, v...)
	case json.RawMessage:
		payloadScratch = append(payloadScratch, v...)
	default:
		var err error
		payloadScratch, err = appendReflectJSON(payloadScratch, reflect.ValueOf(payload))
		if err != nil {
			return dst, err
		}
	}
	return SignBytesAppendScratch(dst, signScratch, privateKey, payloadScratch, opts)
}

func SignBytesAppend(dst []byte, privateKey ed25519.PrivateKey, payload []byte, opts TokenOptions) ([]byte, error) {
	scratch := make([]byte, 0, rawURLEncoding.EncodedLen(len(payload))+len(opts.Footer)+len(opts.ImplicitAssertion)+256)
	return SignBytesAppendScratch(dst, scratch, privateKey, payload, opts)
}

func SignBytesAppendScratch(dst, scratch []byte, privateKey ed25519.PrivateKey, payload []byte, opts TokenOptions) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return dst, ErrInvalidKey
	}
	scratch = scratch[:0]
	dst = append(dst, PublicHeader...)
	payloadStart := len(dst)
	dst = b64Append(dst, payload)
	payloadB64 := dst[payloadStart:]
	mScratch := tailScratch(scratch, len(payloadB64)+len(opts.Footer)+len(opts.ImplicitAssertion)+128)
	mScratch = appendPAE4(mScratch, publicHeaderBytes, payloadB64, opts.Footer, opts.ImplicitAssertion)
	sig := ed25519.Sign(privateKey, mScratch)
	dst = append(dst, '.')
	dst = b64Append(dst, sig)
	if len(opts.Footer) > 0 {
		dst = append(dst, '.')
		dst = b64Append(dst, opts.Footer)
	}
	return dst, nil
}

func VerifyJSON(ctx context.Context, token string, publicKey ed25519.PublicKey, out any, policy ValidationPolicy) error {
	scratch := make([]byte, 0, len(token)+128+len(policy.ImplicitAssertion)+len(policy.ExpectedFooter))
	payload, footer, err := VerifyBytesScratch(stringToBytes(token), publicKey, scratch, policy)
	if err != nil {
		return err
	}
	if len(policy.ExpectedFooter) > 0 && subtle.ConstantTimeCompare(footer, policy.ExpectedFooter) != 1 {
		return ErrFooterMismatch
	}
	if err := unmarshalPayloadPolicy(payload, out, policy); err != nil {
		return err
	}
	return validateClaimsOutput(ctx, out, policy)
}

func VerifyBytes(token []byte, publicKey ed25519.PublicKey, policy ValidationPolicy) ([]byte, []byte, error) {
	scratch := make([]byte, 0, len(token)+256+len(policy.ImplicitAssertion))
	return VerifyBytesScratch(token, publicKey, scratch, policy)
}

func VerifyBytesScratch(token []byte, publicKey ed25519.PublicKey, scratch []byte, policy ValidationPolicy) ([]byte, []byte, error) {
	policy = policy.withDefaults()
	if len(token) > policy.MaxTokenSize {
		return nil, nil, ErrTokenTooLarge
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, nil, ErrInvalidKey
	}
	payloadB64, sigB64, footerB64, ok := splitPublicOrAuth(token, publicHeaderBytes)
	if !ok {
		return nil, nil, ErrInvalidToken
	}
	scratch = scratch[:0]
	sigStart := len(scratch)
	var err error
	scratch, err = b64DecodeAppend(scratch, sigB64)
	if err != nil || len(scratch[sigStart:]) != ed25519.SignatureSize {
		return nil, nil, ErrInvalidSignature
	}
	sig := scratch[sigStart:]
	var footer []byte
	if len(footerB64) > 0 {
		footerStart := len(scratch)
		scratch, err = b64DecodeAppend(scratch, footerB64)
		if err != nil {
			return nil, nil, ErrInvalidToken
		}
		footer = scratch[footerStart:]
	}
	mScratch := tailScratch(scratch, len(payloadB64)+len(footer)+len(policy.ImplicitAssertion)+128)
	mScratch = appendPAE4(mScratch, publicHeaderBytes, payloadB64, footer, policy.ImplicitAssertion)
	if !ed25519.Verify(publicKey, mScratch, sig) {
		return nil, nil, ErrInvalidSignature
	}
	payloadStart := len(scratch)
	scratch, err = b64DecodeAppend(scratch, payloadB64)
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	payload := scratch[payloadStart:]
	return payload, footer, nil
}

func splitPublicOrAuth(token, header []byte) (payload, sig, footer []byte, ok bool) {
	if !bytes.HasPrefix(token, header) {
		return nil, nil, nil, false
	}
	rest := token[len(header):]
	first := bytes.IndexByte(rest, '.')
	if first <= 0 {
		return nil, nil, nil, false
	}
	payload = rest[:first]
	rest = rest[first+1:]
	second := bytes.IndexByte(rest, '.')
	if second < 0 {
		if len(rest) == 0 {
			return nil, nil, nil, false
		}
		return payload, rest, nil, true
	}
	if second == 0 {
		return nil, nil, nil, false
	}
	sig = rest[:second]
	footer = rest[second+1:]
	if len(footer) == 0 || bytes.IndexByte(footer, '.') >= 0 {
		return nil, nil, nil, false
	}
	return payload, sig, footer, true
}

// SignClaimsAppendScratch encodes claims and signs them with caller-owned
// buffers. It is the zero-allocation public-token path when buffers are sized
// for the encoded claims, PAE message, and final token.
func SignClaimsAppendScratch(dst, payloadScratch, signScratch []byte, privateKey ed25519.PrivateKey, claims *Claims, opts TokenOptions) ([]byte, error) {
	payloadScratch = payloadScratch[:0]
	payloadScratch = AppendClaimsJSON(payloadScratch, claims)
	return SignBytesAppendScratch(dst, signScratch, privateKey, payloadScratch, opts)
}

// VerifyClaimsScratch verifies and parses claims using caller-owned scratch.
// String fields in out point into scratch and are valid until scratch is reused.
func VerifyClaimsScratch(ctx context.Context, token []byte, publicKey ed25519.PublicKey, scratch []byte, out *Claims, policy ValidationPolicy) error {
	payload, footer, err := VerifyBytesScratch(token, publicKey, scratch, policy)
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
