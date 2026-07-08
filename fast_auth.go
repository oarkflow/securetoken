package securetoken

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

// AuthSignBytesAppendScratch is the allocation-conscious expert API. Provide dst
// and scratch with enough capacity to avoid heap allocations. The returned token
// is appended to dst. scratch is temporary and may be reused after the call.
func AuthSignBytesAppendScratch(dst, scratch []byte, key, payload []byte, opts TokenOptions) ([]byte, error) {
	if len(key) < 32 {
		return dst, ErrInvalidKey
	}
	scratch = scratch[:0]
	dst = append(dst, AuthHeader...)
	payloadStart := len(dst)
	dst = b64Append(dst, payload)
	payloadB64 := dst[payloadStart:]
	macScratch := tailScratch(scratch, len(payloadB64)+len(opts.Footer)+len(opts.ImplicitAssertion)+128)
	sig := hmacSHA256PAE4(macScratch, key, authHeaderBytes, payloadB64, opts.Footer, opts.ImplicitAssertion)
	dst = append(dst, '.')
	dst = b64Append(dst, sig[:])
	if len(opts.Footer) > 0 {
		dst = append(dst, '.')
		dst = b64Append(dst, opts.Footer)
	}
	return dst, nil
}

// AuthVerifyBytesScratch verifies and decodes an s1.auth token using caller-owned
// scratch storage. The returned payload/footer point into scratch and must be
// consumed before scratch is reused.
func AuthVerifyBytesScratch(token, key, scratch []byte, policy ValidationPolicy) ([]byte, []byte, error) {
	policy = policy.withDefaults()
	if len(token) > policy.MaxTokenSize {
		return nil, nil, ErrTokenTooLarge
	}
	if len(key) < 32 {
		return nil, nil, ErrInvalidKey
	}
	payloadB64, sigB64, footerB64, ok := splitPublicOrAuth(token, authHeaderBytes)
	if !ok {
		return nil, nil, ErrInvalidToken
	}
	scratch = scratch[:0]
	sigStart := len(scratch)
	scratch, err := b64DecodeAppend(scratch, sigB64)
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
	want := hmacSHA256PAE4(macScratch, key, authHeaderBytes, payloadB64, footer, policy.ImplicitAssertion)
	if !hmac.Equal(sig, want[:]) {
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

func hmacSHA256PAE4(scratch []byte, key []byte, a, b, c, d []byte) [32]byte {
	var k0 [64]byte
	if len(key) > 64 {
		s := sha256.Sum256(key)
		copy(k0[:], s[:])
	} else {
		copy(k0[:], key)
	}
	var ipad [64]byte
	var opad [64]byte
	for i := 0; i < 64; i++ {
		ipad[i] = k0[i] ^ 0x36
		opad[i] = k0[i] ^ 0x5c
	}
	scratch = scratch[:0]
	scratch = append(scratch, ipad[:]...)
	scratch = appendPAE4(scratch, a, b, c, d)
	inner := sha256.Sum256(scratch)
	var outer [96]byte
	copy(outer[:64], opad[:])
	copy(outer[64:], inner[:])
	return sha256.Sum256(outer[:])
}

func hmacSHA256PAE(scratch []byte, key []byte, pieces ...[]byte) [32]byte {
	var k0 [64]byte
	if len(key) > 64 {
		s := sha256.Sum256(key)
		copy(k0[:], s[:])
	} else {
		copy(k0[:], key)
	}
	var ipad [64]byte
	var opad [64]byte
	for i := 0; i < 64; i++ {
		ipad[i] = k0[i] ^ 0x36
		opad[i] = k0[i] ^ 0x5c
	}
	scratch = scratch[:0]
	scratch = append(scratch, ipad[:]...)
	scratch = appendPAE(scratch, pieces...)
	inner := sha256.Sum256(scratch)
	var outer [96]byte
	copy(outer[:64], opad[:])
	copy(outer[64:], inner[:])
	return sha256.Sum256(outer[:])
}

func appendPAE(dst []byte, pieces ...[]byte) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(len(pieces)))
	dst = append(dst, b[:]...)
	for _, p := range pieces {
		binary.LittleEndian.PutUint64(b[:], uint64(len(p)))
		dst = append(dst, b[:]...)
		dst = append(dst, p...)
	}
	return dst
}

func tailScratch(s []byte, need int) []byte {
	if cap(s)-len(s) >= need {
		return s[len(s):len(s):cap(s)]
	}
	return make([]byte, 0, need)
}
