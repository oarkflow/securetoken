package apikey

import (
	"bytes"
	"context"
	"crypto/hmac"
	"time"
)

// Parsed holds slices that point into the original API key. Treat them as
// read-only and do not retain them after the original key buffer is reused.
type Parsed struct {
	LookupPrefix []byte
	Secret       []byte
	Check        []byte
}

func (p Parsed) LookupPrefixString() string { return bytesToString(p.LookupPrefix) }
func (p Parsed) SecretString() string       { return bytesToString(p.Secret) }
func (p Parsed) CheckString() string        { return bytesToString(p.Check) }

// KeyBytes returns a read-only []byte view of the generated key string. It does
// not allocate. Do not mutate the returned slice.
func (g Generated) KeyBytes() []byte { return stringToBytes(g.Key) }

// AppendKeyBytes appends the generated key to dst and returns the result. Use
// this when you need a mutable byte slice.
func (g Generated) AppendKeyBytes(dst []byte) []byte { return append(dst, g.Key...) }

// HashBytes returns a read-only []byte view of the stored hash string. It does
// not allocate. Do not mutate the returned slice.
func (g Generated) HashBytes() []byte { return stringToBytes(g.Hash) }

// LookupPrefixBytes returns a read-only []byte view of the lookup prefix. It
// does not allocate. Do not mutate the returned slice.
func (g Generated) LookupPrefixBytes() []byte { return stringToBytes(g.LookupPrefix) }

// ParseBytes parses an API key without allocation. Returned fields are views
// into key and remain valid only while key is valid and unchanged.
func ParseBytes(key []byte) (Parsed, error) {
	p1 := bytes.IndexByte(key, '_')
	if p1 <= 0 {
		return Parsed{}, ErrInvalidKey
	}
	p2rel := bytes.IndexByte(key[p1+1:], '_')
	if p2rel <= 0 {
		return Parsed{}, ErrInvalidKey
	}
	p2 := p1 + 1 + p2rel
	p3rel := bytes.IndexByte(key[p2+1:], '_')
	if p3rel <= 0 {
		return Parsed{}, ErrInvalidKey
	}
	p3 := p2 + 1 + p3rel
	p4rel := bytes.IndexByte(key[p3+1:], '_')
	if p4rel <= 0 {
		return Parsed{}, ErrInvalidKey
	}
	p4 := p3 + 1 + p4rel
	if bytes.IndexByte(key[p4+1:], '_') >= 0 || p4 == len(key)-1 {
		return Parsed{}, ErrInvalidKey
	}
	return Parsed{LookupPrefix: key[:p3], Secret: key[p3+1 : p4], Check: key[p4+1:]}, nil
}

func ParseStringView(key string) (Parsed, error) { return ParseBytes(stringToBytes(key)) }

// VerifyFormatBytes validates API-key checksum without allocation.
func VerifyFormatBytes(key []byte, pepper []byte) error {
	p, err := ParseBytes(key)
	if err != nil {
		return err
	}
	var want [8]byte
	checksumBytesInto(want[:0], pepper, p.LookupPrefix, []byte("_"), p.Secret)
	if !hmac.Equal(p.Check, want[:]) {
		return ErrInvalidKey
	}
	return nil
}

// VerifyHashBytes verifies the parsed API-key secret against a stored hash
// without allocation.
func VerifyHashBytes(secret, storedHash, pepper []byte) error {
	sum := hmacSHA256(pepper, []byte("securetoken.apikey.v1"), secret)
	var enc [64]byte
	n := b32NoPad.EncodedLen(len(sum))
	b32NoPad.Encode(enc[:n], sum[:])
	lowerASCII(enc[:n])
	if !hmac.Equal(enc[:n], storedHash) {
		return ErrMismatch
	}
	return nil
}

// VerifyKeyBytes parses, checksum-validates, and hash-validates an API key
// without allocation. The returned Parsed fields point into key.
func VerifyKeyBytes(key, storedHash, pepper []byte) (Parsed, error) {
	p, err := ParseBytes(key)
	if err != nil {
		return Parsed{}, err
	}
	var want [8]byte
	checksumBytesInto(want[:0], pepper, p.LookupPrefix, []byte("_"), p.Secret)
	if !hmac.Equal(p.Check, want[:]) {
		return Parsed{}, ErrInvalidKey
	}
	if err := VerifyHashBytes(p.Secret, storedHash, pepper); err != nil {
		return Parsed{}, err
	}
	return p, nil
}

func checksumBytesInto(dst []byte, pepper []byte, pieces ...[]byte) []byte {
	var bpieces [8][]byte
	bpieces[0] = []byte("securetoken.apikey.checksum.v1")
	np := 1
	for _, piece := range pieces {
		if np >= len(bpieces) {
			break
		}
		bpieces[np] = piece
		np++
	}
	sum := hmacSHA256(pepper, bpieces[:np]...)
	n := b32NoPad.EncodedLen(5)
	old := len(dst)
	dst = dst[:old+n]
	b32NoPad.Encode(dst[old:], sum[:5])
	lowerASCII(dst[old:])
	return dst
}

// AuthenticateBytes authenticates an API key from a byte slice. Parsing,
// checksum verification, and hash verification are allocation-free; the memory
// store lookup uses an unsafe read-only string view of the lookup prefix.
func AuthenticateBytes(ctx context.Context, store Store, key []byte, pepper []byte, now time.Time) (Record, error) {
	parsed, err := ParseBytes(key)
	if err != nil {
		return Record{}, err
	}
	var check [8]byte
	checksumBytesInto(check[:0], pepper, parsed.LookupPrefix, []byte("_"), parsed.Secret)
	if !hmac.Equal(parsed.Check, check[:]) {
		return Record{}, ErrInvalidKey
	}
	record, err := store.LookupByPrefix(ctx, bytesToString(parsed.LookupPrefix))
	if err != nil {
		return Record{}, err
	}
	if !record.Active(now) {
		return Record{}, ErrInvalidKey
	}
	if err := VerifyHashBytes(parsed.Secret, stringToBytes(record.Hash), pepper); err != nil {
		return Record{}, err
	}
	_ = store.MarkUsed(ctx, record.ID, now)
	return record, nil
}
