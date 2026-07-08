package securetoken

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"
)

func AuthSignJSON(key []byte, payload any, opts TokenOptions) (string, error) {
	switch v := payload.(type) {
	case Claims:
		var payloadBuf [1024]byte
		return authSignJSONPayload(key, AppendClaimsJSON(payloadBuf[:0], &v), opts)
	case *Claims:
		if v == nil {
			return authSignJSONPayload(key, []byte("null"), opts)
		}
		var payloadBuf [1024]byte
		return authSignJSONPayload(key, AppendClaimsJSON(payloadBuf[:0], v), opts)
	case CompactClaims:
		var payloadBuf [512]byte
		return authSignJSONPayload(key, AppendCompactClaimsJSON(payloadBuf[:0], &v), opts)
	case *CompactClaims:
		if v == nil {
			return authSignJSONPayload(key, []byte("null"), opts)
		}
		var payloadBuf [512]byte
		return authSignJSONPayload(key, AppendCompactClaimsJSON(payloadBuf[:0], v), opts)
	case []byte:
		return authSignJSONPayload(key, v, opts)
	case json.RawMessage:
		return authSignJSONPayload(key, v, opts)
	default:
		var payloadBuf [1024]byte
		payloadBytes, err := appendReflectJSON(payloadBuf[:0], reflect.ValueOf(payload))
		if err != nil {
			return "", err
		}
		return authSignJSONPayload(key, payloadBytes, opts)
	}
}

func authSignJSONSlow(key []byte, payload any, opts TokenOptions) (string, error) {
	var payloadBuf [1024]byte
	payloadBytes, err := marshalPayloadAppend(payloadBuf[:0], payload)
	if err != nil {
		return "", err
	}
	return authSignJSONPayload(key, payloadBytes, opts)
}

func authSignJSONPayload(key, payloadBytes []byte, opts TokenOptions) (string, error) {
	encodedPayloadLen := rawURLEncoding.EncodedLen(len(payloadBytes))
	tokenLen := len(AuthHeader) + encodedPayloadLen + 1 + rawURLEncoding.EncodedLen(sha256.Size)
	if len(opts.Footer) > 0 {
		tokenLen += 1 + rawURLEncoding.EncodedLen(len(opts.Footer))
	}
	out := make([]byte, 0, tokenLen)
	codec, err := cachedAuthCodec(key)
	if err != nil {
		return "", err
	}
	var scratchBuf [512]byte
	out, err = codec.SignBytesAppendScratch(out, scratchBuf[:0], payloadBytes, opts)
	if err != nil {
		return "", err
	}
	return bytesToString(out), nil
}

// AuthSignAppenderJSON signs a custom zero-allocation JSONAppender payload. It is
// separate from AuthSignJSON so the common Claims path does not inherit escape
// analysis from interface-method calls.
func AuthSignAppenderJSON(key []byte, payload JSONAppender, opts TokenOptions) (string, error) {
	if payload == nil {
		return authSignJSONPayload(key, []byte("null"), opts)
	}
	var payloadBuf [1024]byte
	return authSignJSONPayload(key, payload.AppendJSON(payloadBuf[:0]), opts)
}

// AuthSignJSONAppendScratch appends an s1.auth token for any JSON payload to dst.
// It avoids the returned-string allocation. Provide payloadScratch and macScratch
// with enough capacity for the encoded payload and MAC PAE workspace.
func AuthSignJSONAppendScratch(dst, payloadScratch, macScratch []byte, key []byte, payload any, opts TokenOptions) ([]byte, error) {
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
	codec, err := cachedAuthCodec(key)
	if err != nil {
		return dst, err
	}
	return codec.SignBytesAppendScratch(dst, macScratch, payloadScratch, opts)
}

func AuthSignBytesAppend(dst []byte, key, payload []byte, opts TokenOptions) ([]byte, error) {
	scratch := make([]byte, 0, rawURLEncoding.EncodedLen(len(payload))+256+len(opts.Footer)+len(opts.ImplicitAssertion))
	return AuthSignBytesAppendScratch(dst, scratch, key, payload, opts)
}

func AuthVerifyJSON(ctx context.Context, token string, key []byte, out any, policy ValidationPolicy) error {
	codec, err := cachedAuthCodec(key)
	if err != nil {
		return err
	}
	scratch := make([]byte, 0, len(token)+128+len(policy.ImplicitAssertion)+len(policy.ExpectedFooter))
	payload, footer, err := codec.VerifyBytesScratch(stringToBytes(token), scratch, policy)
	if err != nil {
		return err
	}
	if len(policy.ExpectedFooter) > 0 && !bytes.Equal(footer, policy.ExpectedFooter) {
		return ErrFooterMismatch
	}
	if err := unmarshalPayloadPolicy(payload, out, policy); err != nil {
		return err
	}
	return validateClaimsOutput(ctx, out, policy)
}

func AuthVerifyBytes(token, key []byte, policy ValidationPolicy) ([]byte, []byte, error) {
	scratch := make([]byte, 0, len(token)+256+len(policy.ImplicitAssertion))
	return AuthVerifyBytesScratch(token, key, scratch, policy)
}
