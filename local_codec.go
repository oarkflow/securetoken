package securetoken

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"reflect"
	"runtime"
	"sync/atomic"
)

// LocalCodec precomputes AES-GCM state for high-throughput local/seal tokens.
// It avoids rebuilding the cipher for every operation. Keep one codec per key
// version and rotate it with your key ring.
type LocalCodecLimits struct {
	// MaxEncryptions limits random-nonce AES-GCM use per key version. A zero value uses DefaultMaxLocalEncryptions.
	MaxEncryptions uint64
}

const DefaultMaxLocalEncryptions uint64 = 1 << 32

type LocalCodec struct {
	aead           cipher.AEAD
	maxEncryptions uint64
	used           atomic.Uint64
	closed         atomic.Bool
}

func NewLocalCodec(key []byte) (*LocalCodec, error) {
	return NewLocalCodecWithLimits(key, LocalCodecLimits{})
}

func NewLocalCodecWithLimits(key []byte, limits LocalCodecLimits) (*LocalCodec, error) {
	if len(key) != localKeySize {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	max := limits.MaxEncryptions
	if max == 0 {
		max = DefaultMaxLocalEncryptions
	}
	c := &LocalCodec{aead: aead, maxEncryptions: max}
	runtime.SetFinalizer(c, (*LocalCodec).Close)
	return c, nil
}

// Close wipes the AEAD internal state and releases the codec. After Close
// returns, the codec must not be used for further operations.
func (c *LocalCodec) Close() {
	if c == nil || c.closed.Swap(true) {
		return
	}
	c.aead = nil
	runtime.SetFinalizer(c, nil)
}

func (c *LocalCodec) encryptClaimsValue(claims *Claims, opts TokenOptions) (string, error) {
	if claims == nil {
		return c.encryptJSONPayload([]byte("null"), opts)
	}
	payloadPool := getPooledBuffer()
	payloadBytes := AppendClaimsJSON((*payloadPool)[:0], claims)
	out, err := c.encryptJSONPayload(payloadBytes, opts)
	putPooledBuffer(payloadPool)
	return out, err
}

func (c *LocalCodec) encryptJSONPayload(payloadBytes []byte, opts TokenOptions) (string, error) {
	if c == nil || c.aead == nil {
		return "", ErrInvalidKey
	}
	bodyLen := c.aead.NonceSize() + len(payloadBytes) + c.aead.Overhead()
	tokenLen := len(LocalHeader) + rawURLEncoding.EncodedLen(bodyLen)
	if len(opts.Footer) > 0 {
		tokenLen += 1 + rawURLEncoding.EncodedLen(len(opts.Footer))
	}
	out := make([]byte, 0, tokenLen)
	scratchPool := getPooledBuffer()
	out, err := c.EncryptBytesAppendScratch(out, (*scratchPool)[:0], payloadBytes, opts)
	putPooledBuffer(scratchPool)
	if err != nil {
		return "", err
	}
	return bytesToString(out), nil
}

func (c *LocalCodec) EncryptBytesAppendScratch(dst, scratch, payload []byte, opts TokenOptions) ([]byte, error) {
	if c == nil || c.aead == nil {
		return dst, ErrInvalidKey
	}
	if c.maxEncryptions > 0 && c.used.Add(1) > c.maxEncryptions {
		return dst, ErrKeyUsageLimit
	}
	return encryptAEADAppendScratch(c.aead, localHeaderBytes, localAADNoFooter, dst, scratch, payload, opts)
}

func (c *LocalCodec) EncryptBytesAppend(dst []byte, payload []byte, opts TokenOptions) ([]byte, error) {
	scratch := make([]byte, 0, localNonceSize+len(payload)+32+len(opts.Footer)+len(opts.ImplicitAssertion)+128)
	return c.EncryptBytesAppendScratch(dst, scratch, payload, opts)
}

func (c *LocalCodec) EncryptClaims(claims *Claims, opts TokenOptions) (string, error) {
	return c.encryptClaimsValue(claims, opts)
}

func (c *LocalCodec) DecryptBytesScratch(token []byte, scratch []byte, policy ValidationPolicy) ([]byte, []byte, error) {
	if c == nil || c.aead == nil {
		return nil, nil, ErrInvalidKey
	}
	return decryptAEADBytesScratch(c.aead, localHeaderBytes, localAADNoFooter, token, scratch, policy)
}

func (c *LocalCodec) DecryptClaims(ctx context.Context, token string, out *Claims, policy ValidationPolicy) error {
	scratch := make([]byte, 0, len(token)+128+len(policy.ImplicitAssertion)+len(policy.ExpectedFooter))
	return c.DecryptClaimsScratch(ctx, stringToBytes(token), scratch, out, policy)
}

func (c *LocalCodec) DecryptClaimsScratch(ctx context.Context, token []byte, scratch []byte, out *Claims, policy ValidationPolicy) error {
	payload, footer, err := c.DecryptBytesScratch(token, scratch, policy)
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

func encryptAEADAppendScratch(aead cipher.AEAD, header []byte, aadEmpty []byte, dst, scratch, payload []byte, opts TokenOptions) ([]byte, error) {
	scratch = scratch[:0]
	bodyStart := len(scratch)
	scratch = grow(scratch, aead.NonceSize())
	nonce := scratch[bodyStart : bodyStart+aead.NonceSize()]
	if _, err := rand.Read(nonce); err != nil {
		return dst, err
	}
	aad := aadEmpty
	if len(opts.Footer) > 0 || len(opts.ImplicitAssertion) > 0 {
		off := len(dst)
		dst = appendPAE(dst, header, opts.Footer, opts.ImplicitAssertion)
		aad = dst[off:]
	}
	scratch = aead.Seal(scratch, nonce, payload, aad)
	if len(opts.Footer) > 0 || len(opts.ImplicitAssertion) > 0 {
		dst = dst[:len(dst)-len(aad)]
	}
	body := scratch[bodyStart:]
	dst = append(dst, header...)
	dst = b64Append(dst, body)
	if len(opts.Footer) > 0 {
		dst = append(dst, '.')
		dst = b64Append(dst, opts.Footer)
	}
	return dst, nil
}

func decryptAEADBytesScratch(aead cipher.AEAD, header []byte, aadEmpty []byte, token []byte, scratch []byte, policy ValidationPolicy) ([]byte, []byte, error) {
	policy = policy.withDefaults()
	if len(token) > policy.MaxTokenSize {
		return nil, nil, ErrTokenTooLarge
	}
	bodyB64, footerB64, ok := splitLocalOrSeal(token, header)
	if !ok {
		return nil, nil, ErrInvalidToken
	}
	scratch = scratch[:0]
	var err error
	bodyStart := len(scratch)
	scratch, err = b64DecodeAppend(scratch, bodyB64)
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	body := scratch[bodyStart:]
	if len(body) < aead.NonceSize()+aead.Overhead() {
		return nil, nil, ErrInvalidToken
	}
	var footer []byte
	if len(footerB64) > 0 {
		footerStart := len(scratch)
		scratch, err = b64DecodeAppend(scratch, footerB64)
		if err != nil {
			return nil, nil, ErrInvalidToken
		}
		footer = scratch[footerStart:]
	}
	ns := aead.NonceSize()
	aad := aadEmpty
	if len(footer) > 0 || len(policy.ImplicitAssertion) > 0 {
		aadScratch := tailScratch(scratch, len(footer)+len(policy.ImplicitAssertion)+128)
		aad = appendPAE(aadScratch, header, footer, policy.ImplicitAssertion)
	}
	payload, err := aead.Open(body[ns:ns], body[:ns], body[ns:], aad)
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	return payload, footer, nil
}

// EncryptClaimsAppendScratch encodes claims and encrypts them with caller-owned
// buffers. It is the zero-allocation local-token path when buffers are sized
// for the encoded claims, AEAD body, and final token.
func (c *LocalCodec) EncryptClaimsAppendScratch(dst, payloadScratch, cryptoScratch []byte, claims *Claims, opts TokenOptions) ([]byte, error) {
	payloadScratch = payloadScratch[:0]
	payloadScratch = AppendClaimsJSON(payloadScratch, claims)
	return c.EncryptBytesAppendScratch(dst, cryptoScratch, payloadScratch, opts)
}

// EncryptJSONAppendScratch encodes any supported JSON payload and appends an
// encrypted local token with precomputed AEAD state. This is the zero-allocation
// local JSON path when dst/payloadScratch/cryptoScratch are sized sufficiently.
func (c *LocalCodec) EncryptJSONAppendScratch(dst, payloadScratch, cryptoScratch []byte, payload any, opts TokenOptions) ([]byte, error) {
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
	return c.EncryptBytesAppendScratch(dst, cryptoScratch, payloadScratch, opts)
}
