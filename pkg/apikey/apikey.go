package apikey

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"strings"
	"time"
	"unsafe"
)

var (
	ErrInvalidKey = errors.New("apikey: invalid key")
	ErrMismatch   = errors.New("apikey: mismatch")
)

// WipeBytes zeroes a byte slice with a compiler barrier to prevent dead-store
// elimination. This is a package-local copy to avoid importing the securemem
// package from the root module.
func wipeBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	for i := range b {
		b[i] = 0
	}
	// Compiler barrier: force the compiler to treat this as a read.
	_ = b[0]
}

var b32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

type Environment string

const (
	Live Environment = "live"
	Test Environment = "test"
	Dev  Environment = "dev"
)

type Policy struct {
	Prefix       string
	Environment  Environment
	EntropyBytes int
	PublicBytes  int
}

type Generated struct {
	Key          string
	LookupPrefix string
	PublicID     string
	Secret       string
	Hash         string
	CreatedAt    time.Time
}

func (p Policy) normalized() Policy {
	if p.Prefix == "" {
		p.Prefix = "ok"
	}
	if p.Environment == "" {
		p.Environment = Live
	}
	if p.EntropyBytes < 32 {
		p.EntropyBytes = 32
	}
	if p.PublicBytes < 8 {
		p.PublicBytes = 8
	}
	return p
}

func Generate(policy Policy, pepper []byte) (Generated, error) {
	policy = policy.normalized()
	if policy.PublicBytes <= 64 && policy.EntropyBytes <= 128 {
		var pubBuf [64]byte
		var secBuf [128]byte
		return generateFromEntropy(policy, pepper, pubBuf[:policy.PublicBytes], secBuf[:policy.EntropyBytes])
	}
	pub := make([]byte, policy.PublicBytes)
	sec := make([]byte, policy.EntropyBytes)
	return generateFromEntropy(policy, pepper, pub, sec)
}

func generateFromEntropy(policy Policy, pepper []byte, pub, sec []byte) (Generated, error) {
	if _, err := rand.Read(pub); err != nil {
		return Generated{}, err
	}
	if _, err := rand.Read(sec); err != nil {
		return Generated{}, err
	}
	publicID := encodeBase32LowerString(pub)
	secret := encodeBase32LowerString(sec)
	lookupBytes := make([]byte, 0, len(policy.Prefix)+1+len(policy.Environment)+1+len(publicID))
	lookupBytes = append(lookupBytes, policy.Prefix...)
	lookupBytes = append(lookupBytes, '_')
	lookupBytes = append(lookupBytes, policy.Environment...)
	lookupBytes = append(lookupBytes, '_')
	lookupBytes = append(lookupBytes, publicID...)
	lookup := bytesToString(lookupBytes)
	check := checksumPieces(pepper, lookup, "_", secret)
	keyBytes := make([]byte, 0, len(lookup)+1+len(secret)+1+len(check))
	keyBytes = append(keyBytes, lookup...)
	keyBytes = append(keyBytes, '_')
	keyBytes = append(keyBytes, secret...)
	keyBytes = append(keyBytes, '_')
	keyBytes = append(keyBytes, check...)
	key := bytesToString(keyBytes)
	hash := HashSecret(secret, pepper)
	return Generated{Key: key, LookupPrefix: lookup, PublicID: publicID, Secret: secret, Hash: hash, CreatedAt: time.Now()}, nil
}

func Parse(key string) (lookupPrefix, secret, check string, err error) {
	p1 := strings.IndexByte(key, '_')
	if p1 <= 0 {
		return "", "", "", ErrInvalidKey
	}
	p2rel := strings.IndexByte(key[p1+1:], '_')
	if p2rel <= 0 {
		return "", "", "", ErrInvalidKey
	}
	p2 := p1 + 1 + p2rel
	p3rel := strings.IndexByte(key[p2+1:], '_')
	if p3rel <= 0 {
		return "", "", "", ErrInvalidKey
	}
	p3 := p2 + 1 + p3rel
	p4rel := strings.IndexByte(key[p3+1:], '_')
	if p4rel <= 0 {
		return "", "", "", ErrInvalidKey
	}
	p4 := p3 + 1 + p4rel
	if strings.IndexByte(key[p4+1:], '_') >= 0 || p4 == len(key)-1 {
		return "", "", "", ErrInvalidKey
	}
	lookupPrefix = key[:p3]
	secret = key[p3+1 : p4]
	check = key[p4+1:]
	return lookupPrefix, secret, check, nil
}

func VerifyFormat(key string, pepper []byte) error {
	lookup, secret, check, err := Parse(key)
	if err != nil {
		return err
	}
	var checkBuf [16]byte
	want := checksumAppend(checkBuf[:0], pepper, lookup, "_", secret)
	if !hmac.Equal(stringToBytes(check), want) {
		return ErrInvalidKey
	}
	return nil
}

func HashSecret(secret string, pepper []byte) string {
	sum := hmacSHA256(pepper, []byte("securetoken.apikey.v1"), stringToBytes(secret))
	return encodeBase32LowerString(sum[:])
}

func VerifyHash(secret, storedHash string, pepper []byte) error {
	sum := hmacSHA256(pepper, []byte("securetoken.apikey.v1"), stringToBytes(secret))
	var enc [64]byte
	n := b32NoPad.EncodedLen(len(sum))
	b32NoPad.Encode(enc[:n], sum[:])
	lowerASCII(enc[:n])
	if !hmac.Equal(enc[:n], stringToBytes(storedHash)) {
		return ErrMismatch
	}
	return nil
}

func VerifyKey(key, storedHash string, pepper []byte) (lookupPrefix string, err error) {
	lookup, secret, check, err := Parse(key)
	if err != nil {
		return "", err
	}
	var checkBuf [16]byte
	wantCheck := checksumAppend(checkBuf[:0], pepper, lookup, "_", secret)
	if !hmac.Equal(stringToBytes(check), wantCheck) {
		return "", ErrInvalidKey
	}
	if err := VerifyHash(secret, storedHash, pepper); err != nil {
		return "", err
	}
	return lookup, nil
}

func checksum(body string, pepper []byte) string {
	return checksumPieces(pepper, body)
}

func checksumPieces(pepper []byte, pieces ...string) string {
	sum := checksumRaw(pepper, pieces...)
	return encodeBase32LowerString(sum[:5])
}

func checksumAppend(dst []byte, pepper []byte, pieces ...string) []byte {
	sum := checksumRaw(pepper, pieces...)
	old := len(dst)
	dst = append(dst, make([]byte, b32NoPad.EncodedLen(5))...)
	b32NoPad.Encode(dst[old:], sum[:5])
	lowerASCII(dst[old:])
	return dst
}

func checksumRaw(pepper []byte, pieces ...string) [32]byte {
	var bpieces [5][]byte
	bpieces[0] = []byte("securetoken.apikey.checksum.v1")
	n := 1
	for _, p := range pieces {
		if n >= len(bpieces) {
			break
		}
		bpieces[n] = stringToBytes(p)
		n++
	}
	return hmacSHA256(pepper, bpieces[:n]...)
}

func hmacSHA256(key []byte, pieces ...[]byte) [32]byte {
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
	var scratch [1024]byte
	msg := scratch[:0]
	msg = append(msg, ipad[:]...)
	for _, p := range pieces {
		msg = append(msg, p...)
	}
	inner := sha256.Sum256(msg)
	var outer [96]byte
	copy(outer[:64], opad[:])
	copy(outer[64:], inner[:])
	result := sha256.Sum256(outer[:])
	wipeBytes(k0[:])
	wipeBytes(ipad[:])
	wipeBytes(opad[:])
	wipeBytes(outer[:])
	return result
}

func encodeBase32LowerString(src []byte) string {
	out := make([]byte, b32NoPad.EncodedLen(len(src)))
	b32NoPad.Encode(out, src)
	lowerASCII(out)
	return bytesToString(out)
}

func lowerASCII(b []byte) {
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
}

func bytesToString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(unsafe.SliceData(b), len(b))
}

func stringToBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

type Record struct {
	ID            string
	LookupPrefix  string
	Hash          string
	PepperVersion string
	Scopes        []string
	TenantID      string
	CreatedAt     time.Time
	LastUsedAt    time.Time
	ExpiresAt     time.Time
	RevokedAt     time.Time
}

func (r Record) Active(now time.Time) bool {
	if !r.RevokedAt.IsZero() {
		return false
	}
	if !r.ExpiresAt.IsZero() && now.After(r.ExpiresAt) {
		return false
	}
	return true
}
