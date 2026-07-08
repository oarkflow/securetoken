package securetoken

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
)

const localNonceSize = 12
const localKeySize = 32

var localAADNoFooter = appendPAE(nil, []byte(LocalHeader), nil, nil)
var sealAADNoFooter = appendPAE(nil, []byte(SealHeader), nil, nil)

func EncryptJSON(key []byte, payload any, opts TokenOptions) (string, error) {
	payloadPool := getPooledBuffer()
	payloadBytes, err := marshalPayloadAppend((*payloadPool)[:0], payload)
	if err != nil {
		putPooledBuffer(payloadPool)
		return "", err
	}
	bodyLen := localNonceSize + len(payloadBytes) + 16
	tokenLen := len(LocalHeader) + rawURLEncoding.EncodedLen(bodyLen)
	if len(opts.Footer) > 0 {
		tokenLen += 1 + rawURLEncoding.EncodedLen(len(opts.Footer))
	}
	out := make([]byte, 0, tokenLen)
	scratchPool := getPooledBuffer()
	out, err = EncryptBytesAppendScratch(out, (*scratchPool)[:0], key, payloadBytes, opts)
	putPooledBuffer(scratchPool)
	putPooledBuffer(payloadPool)
	if err != nil {
		return "", err
	}
	return bytesToString(out), nil
}

func EncryptBytesAppend(dst []byte, key, payload []byte, opts TokenOptions) ([]byte, error) {
	scratch := make([]byte, 0, localNonceSize+len(payload)+32+len(opts.Footer)+len(opts.ImplicitAssertion)+128)
	return EncryptBytesAppendScratch(dst, scratch, key, payload, opts)
}

func EncryptBytesAppendScratch(dst, scratch []byte, key, payload []byte, opts TokenOptions) ([]byte, error) {
	if len(key) != localKeySize {
		return dst, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return dst, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return dst, err
	}
	return encryptAEADAppendScratch(aead, localHeaderBytes, localAADNoFooter, dst, scratch, payload, opts)
}

func DecryptJSON(ctx context.Context, token string, key []byte, out any, policy ValidationPolicy) error {
	scratch := make([]byte, 0, len(token)+128+len(policy.ImplicitAssertion)+len(policy.ExpectedFooter))
	payload, footer, err := DecryptBytesScratch(stringToBytes(token), key, scratch, policy)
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

func DecryptBytes(token, key []byte, policy ValidationPolicy) ([]byte, []byte, error) {
	scratch := make([]byte, 0, len(token)+256+len(policy.ImplicitAssertion))
	return DecryptBytesScratch(token, key, scratch, policy)
}

func DecryptBytesScratch(token, key []byte, scratch []byte, policy ValidationPolicy) ([]byte, []byte, error) {
	if len(key) != localKeySize {
		return nil, nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	return decryptAEADBytesScratch(aead, localHeaderBytes, localAADNoFooter, token, scratch, policy)
}

func splitLocalOrSeal(token, header []byte) (body, footer []byte, ok bool) {
	if !bytes.HasPrefix(token, header) {
		return nil, nil, false
	}
	rest := token[len(header):]
	if len(rest) == 0 {
		return nil, nil, false
	}
	idx := bytes.IndexByte(rest, '.')
	if idx < 0 {
		return rest, nil, true
	}
	if idx == 0 || idx == len(rest)-1 {
		return nil, nil, false
	}
	footer = rest[idx+1:]
	if bytes.IndexByte(footer, '.') >= 0 {
		return nil, nil, false
	}
	return rest[:idx], footer, true
}

func SealJSON(key []byte, payload any, opts TokenOptions) (string, error) {
	payloadPool := getPooledBuffer()
	payloadBytes, err := marshalPayloadAppend((*payloadPool)[:0], payload)
	if err != nil {
		putPooledBuffer(payloadPool)
		return "", err
	}
	bodyLen := localNonceSize + len(payloadBytes) + 16
	tokenLen := len(SealHeader) + rawURLEncoding.EncodedLen(bodyLen)
	if len(opts.Footer) > 0 {
		tokenLen += 1 + rawURLEncoding.EncodedLen(len(opts.Footer))
	}
	out := make([]byte, 0, tokenLen)
	scratchPool := getPooledBuffer()
	out, err = SealBytesAppendScratch(out, (*scratchPool)[:0], key, payloadBytes, opts)
	putPooledBuffer(scratchPool)
	putPooledBuffer(payloadPool)
	if err != nil {
		return "", err
	}
	return bytesToString(out), nil
}

func SealBytesAppend(dst []byte, key, payload []byte, opts TokenOptions) ([]byte, error) {
	scratch := make([]byte, 0, localNonceSize+len(payload)+32+len(opts.Footer)+len(opts.ImplicitAssertion)+128)
	return SealBytesAppendScratch(dst, scratch, key, payload, opts)
}

func SealBytesAppendScratch(dst, scratch []byte, key, payload []byte, opts TokenOptions) ([]byte, error) {
	if len(key) != localKeySize {
		return dst, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return dst, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return dst, err
	}
	return encryptAEADAppendScratch(aead, sealHeaderBytes, sealAADNoFooter, dst, scratch, payload, opts)
}

func OpenSealBytes(token, key []byte, policy ValidationPolicy) ([]byte, []byte, error) {
	scratch := make([]byte, 0, len(token)+256+len(policy.ImplicitAssertion))
	return OpenSealBytesScratch(token, key, scratch, policy)
}

func OpenSealBytesScratch(token, key []byte, scratch []byte, policy ValidationPolicy) ([]byte, []byte, error) {
	if len(key) != localKeySize {
		return nil, nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	return decryptAEADBytesScratch(aead, sealHeaderBytes, sealAADNoFooter, token, scratch, policy)
}
