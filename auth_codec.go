package securetoken

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"runtime"

	"github.com/oarkflow/securetoken/securemem"
)

// AuthCodec precomputes HMAC-SHA256 pad state for high-throughput s1.auth
// tokens. Reuse one codec per active symmetric key instead of rebuilding HMAC
// pads for every operation.
type AuthCodec struct {
	ipad   [64]byte
	opad   [64]byte
	closed bool
}

func NewAuthCodec(key []byte) (*AuthCodec, error) {
	var c AuthCodec
	if err := c.init(key); err != nil {
		return nil, err
	}
	runtime.SetFinalizer(&c, (*AuthCodec).Close)
	return &c, nil
}

// Close wipes the HMAC ipad/opad state and releases the codec. After Close
// returns, the codec must not be used for further operations.
func (c *AuthCodec) Close() {
	if c == nil || c.closed {
		return
	}
	c.closed = true
	securemem.Wipe(c)
	runtime.SetFinalizer(c, nil)
}

func (c *AuthCodec) init(key []byte) error {
	k0, err := normalizeHMACKey(key)
	if err != nil {
		return err
	}
	c.initFromNormalized(k0)
	return nil
}

func (c *AuthCodec) initFromNormalized(k0 [64]byte) {
	for i := 0; i < 64; i++ {
		c.ipad[i] = k0[i] ^ 0x36
		c.opad[i] = k0[i] ^ 0x5c
	}
}

func (c *AuthCodec) SignBytesAppendScratch(dst, scratch, payload []byte, opts TokenOptions) ([]byte, error) {
	if c == nil {
		return dst, ErrInvalidKey
	}
	scratch = scratch[:0]
	dst = append(dst, AuthHeader...)
	payloadStart := len(dst)
	dst = b64Append(dst, payload)
	payloadB64 := dst[payloadStart:]
	macScratch := tailScratch(scratch, len(payloadB64)+len(opts.Footer)+len(opts.ImplicitAssertion)+128)
	sig := c.sumPAE4(macScratch, authHeaderBytes, payloadB64, opts.Footer, opts.ImplicitAssertion)
	dst = append(dst, '.')
	dst = b64Append(dst, sig[:])
	if len(opts.Footer) > 0 {
		dst = append(dst, '.')
		dst = b64Append(dst, opts.Footer)
	}
	return dst, nil
}

func (c *AuthCodec) VerifyBytesScratch(token, scratch []byte, policy ValidationPolicy) ([]byte, []byte, error) {
	if c == nil {
		return nil, nil, ErrInvalidKey
	}
	policy = policy.withDefaults()
	if len(token) > policy.MaxTokenSize {
		return nil, nil, ErrTokenTooLarge
	}
	payloadB64, sigB64, footerB64, ok := splitPublicOrAuth(token, authHeaderBytes)
	if !ok {
		return nil, nil, ErrInvalidToken
	}
	scratch = scratch[:0]
	sigStart := len(scratch)
	var err error
	scratch, err = b64DecodeAppend(scratch, sigB64)
	if err != nil || len(scratch[sigStart:]) != sha256.Size {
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
	macScratch := tailScratch(scratch, len(payloadB64)+len(footer)+len(policy.ImplicitAssertion)+128)
	want := c.sumPAE4(macScratch, authHeaderBytes, payloadB64, footer, policy.ImplicitAssertion)
	if !hmac.Equal(sig, want[:]) {
		return nil, nil, ErrInvalidSignature
	}
	payloadStart := len(scratch)
	scratch, err = b64DecodeAppend(scratch, payloadB64)
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	return scratch[payloadStart:], footer, nil
}

func (c *AuthCodec) SignClaims(claims *Claims, opts TokenOptions) (string, error) {
	var payloadBuf [1024]byte
	payloadBytes := AppendClaimsJSON(payloadBuf[:0], claims)
	encodedPayloadLen := rawURLEncoding.EncodedLen(len(payloadBytes))
	tokenLen := len(AuthHeader) + encodedPayloadLen + 1 + rawURLEncoding.EncodedLen(sha256.Size)
	if len(opts.Footer) > 0 {
		tokenLen += 1 + rawURLEncoding.EncodedLen(len(opts.Footer))
	}
	out := make([]byte, 0, tokenLen)
	var scratchBuf [512]byte
	out, err := c.SignBytesAppendScratch(out, scratchBuf[:0], payloadBytes, opts)
	if err != nil {
		return "", err
	}
	return bytesToString(out), nil
}

func (c *AuthCodec) VerifyClaims(ctx context.Context, token string, out *Claims, policy ValidationPolicy) error {
	scratch := make([]byte, 0, len(token)+128+len(policy.ImplicitAssertion)+len(policy.ExpectedFooter))
	payload, footer, err := c.VerifyBytesScratch(stringToBytes(token), scratch, policy)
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

func (c *AuthCodec) sumPAE4(scratch []byte, a, b, c1, d []byte) [32]byte {
	scratch = scratch[:0]
	scratch = append(scratch, c.ipad[:]...)
	scratch = appendPAE4(scratch, a, b, c1, d)
	inner := sha256.Sum256(scratch)
	var outer [96]byte
	copy(outer[:64], c.opad[:])
	copy(outer[64:], inner[:])
	result := sha256.Sum256(outer[:])
	securemem.Wipe(&outer)
	return result
}

// SignClaimsAppendScratch encodes claims and signs them without heap allocation
// when dst, payloadScratch, and macScratch have enough capacity. The returned
// token is appended to dst.
func (c *AuthCodec) SignClaimsAppendScratch(dst, payloadScratch, macScratch []byte, claims *Claims, opts TokenOptions) ([]byte, error) {
	payloadScratch = payloadScratch[:0]
	payloadScratch = AppendClaimsJSON(payloadScratch, claims)
	return c.SignBytesAppendScratch(dst, macScratch, payloadScratch, opts)
}

// VerifyClaimsScratch verifies a token and parses Claims using caller-owned
// scratch. String fields in out point into scratch and are valid until scratch
// is reused.
func (c *AuthCodec) VerifyClaimsScratch(ctx context.Context, token, scratch []byte, out *Claims, policy ValidationPolicy) error {
	payload, footer, err := c.VerifyBytesScratch(token, scratch, policy)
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

func AuthSignClaimsAppendScratch(dst, payloadScratch, macScratch []byte, key []byte, claims *Claims, opts TokenOptions) ([]byte, error) {
	var codec AuthCodec
	if err := codec.init(key); err != nil {
		return dst, err
	}
	return codec.SignClaimsAppendScratch(dst, payloadScratch, macScratch, claims, opts)
}

func AuthVerifyClaimsScratch(ctx context.Context, token, key, scratch []byte, out *Claims, policy ValidationPolicy) error {
	var codec AuthCodec
	if err := codec.init(key); err != nil {
		return err
	}
	return codec.VerifyClaimsScratch(ctx, token, scratch, out, policy)
}
