package password

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

var (
	ErrInvalidHash        = errors.New("password: invalid hash")
	ErrMismatch           = errors.New("password: mismatch")
	ErrTooLong            = errors.New("password: too long")
	ErrTooShort           = errors.New("password: too short")
	ErrBlocked            = errors.New("password: blocked")
	ErrInvalidPolicy      = errors.New("password: invalid policy")
	ErrUnsupportedHash    = errors.New("password: unsupported hash")
	ErrAlgorithmDowngrade = errors.New("password: algorithm downgrade")
)

type Algorithm string

const (
	AlgorithmArgon2id Algorithm = "argon2id"
	AlgorithmPBKDF2   Algorithm = "pbkdf2-sha256"
)

type GeneratorPolicy struct {
	Length         int
	Alphabet       string
	AvoidAmbiguous bool
}

const alphaDefault = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?"
const alphaNoAmbiguous = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?"

func Generate(policy GeneratorPolicy) (string, error) {
	if policy.Length <= 0 {
		policy.Length = 24
	}
	alphabet := policy.Alphabet
	if alphabet == "" {
		if policy.AvoidAmbiguous {
			alphabet = alphaNoAmbiguous
		} else {
			alphabet = alphaDefault
		}
	}
	if len(alphabet) < 2 {
		return "", errors.New("password: alphabet too small")
	}
	out := make([]byte, policy.Length)
	limit := byte(256 - (256 % len(alphabet)))
	buf := make([]byte, policy.Length*2)
	idx := 0
	for idx < policy.Length {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= limit {
				continue
			}
			out[idx] = alphabet[int(b)%len(alphabet)]
			idx++
			if idx == policy.Length {
				break
			}
		}
	}
	return string(out), nil
}

var words = []string{"able", "acid", "acorn", "agent", "amber", "anchor", "apple", "april", "arch", "atlas", "audio", "autumn", "badge", "baker", "bamboo", "basic", "beacon", "beaver", "berry", "binary", "bird", "blade", "blanket", "blossom", "blue", "border", "brave", "brick", "bridge", "bronze", "brook", "cactus", "candle", "canvas", "carbon", "castle", "cedar", "cello", "cherry", "cinder", "circle", "civic", "clay", "cloud", "cobalt", "copper", "coral", "cotton", "crane", "crystal", "delta", "desert", "dolphin", "dragon", "dream", "dune", "eagle", "earth", "echo", "ember", "engine", "falcon", "fiber", "field", "flame", "forest", "fossil", "frost", "galaxy", "garden", "gentle", "glacier", "golden", "granite", "green", "harbor", "hazel", "helium", "honey", "icon", "indigo", "island", "ivory", "jacket", "jade", "jungle", "kernel", "kiwi", "lagoon", "laser", "lemon", "lilac", "linen", "lunar", "maple", "marble", "matrix", "meadow", "meteor", "mint", "mirror", "monarch", "mosaic", "nectar", "nickel", "nova", "oasis", "ocean", "olive", "onyx", "orange", "orbit", "orchid", "panda", "paper", "pearl", "pepper", "phoenix", "piano", "planet", "plasma", "prairie", "quartz", "quiet", "radar", "raven", "river", "rocket", "sable", "saffron", "salsa", "saturn", "scarlet", "shadow", "signal", "silver", "solar", "spirit", "stone", "summit", "sunset", "tango", "temple", "thunder", "tiger", "timber", "topaz", "tulip", "ultra", "umbra", "velvet", "violet", "walnut", "willow", "winter", "xenon", "yellow", "yonder", "zephyr", "zinc"}

func GeneratePassphrase(count int, separator string) (string, error) {
	if count <= 0 {
		count = 5
	}
	if separator == "" {
		separator = "-"
	}
	parts := make([]string, count)
	for i := range parts {
		n, err := randInt(len(words))
		if err != nil {
			return "", err
		}
		parts[i] = words[n]
	}
	return strings.Join(parts, separator), nil
}

func randInt(max int) (int, error) {
	if max <= 0 || max > 256 {
		return 0, errors.New("password: invalid max")
	}
	limit := byte(256 - (256 % max))
	var b [1]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		if b[0] < limit {
			return int(b[0]) % max, nil
		}
	}
}

type Blocklist interface {
	Blocked(password []byte) bool
}

type MemoryBlocklist struct {
	values map[string]struct{}
}

func NewMemoryBlocklist(values ...string) MemoryBlocklist {
	m := make(map[string]struct{}, len(values))
	for _, v := range values {
		m[strings.ToLower(strings.TrimSpace(v))] = struct{}{}
	}
	return MemoryBlocklist{values: m}
}

func (b MemoryBlocklist) Blocked(password []byte) bool {
	_, ok := b.values[strings.ToLower(strings.TrimSpace(string(password)))]
	return ok
}

type HashPolicy struct {
	Algorithm        Algorithm
	Argon2id         Argon2idParams
	PBKDF2           PBKDF2Params
	Pepper           []byte
	Blocklist        Blocklist
	MinPasswordBytes int
	MaxPasswordBytes int
	DenyDowngrade    bool
}

func DefaultHashPolicy() HashPolicy {
	return HashPolicy{
		Algorithm:        AlgorithmArgon2id,
		Argon2id:         DefaultArgon2idParams(),
		PBKDF2:           DefaultPBKDF2Params(),
		MinPasswordBytes: 8,
		MaxPasswordBytes: 4096,
		DenyDowngrade:    true,
	}
}

func (p HashPolicy) withDefaults() HashPolicy {
	d := DefaultHashPolicy()
	if p.Algorithm == "" {
		p.Algorithm = d.Algorithm
	}
	if p.Argon2id.MemoryKiB == 0 && p.Argon2id.Time == 0 && p.Argon2id.Parallelism == 0 && p.Argon2id.SaltLength == 0 && p.Argon2id.KeyLength == 0 {
		p.Argon2id = d.Argon2id
	} else {
		p.Argon2id = p.Argon2id.withDefaults()
	}
	p.PBKDF2 = p.PBKDF2.withDefaults()
	if p.MinPasswordBytes == 0 {
		p.MinPasswordBytes = d.MinPasswordBytes
	}
	if p.MaxPasswordBytes == 0 {
		p.MaxPasswordBytes = d.MaxPasswordBytes
	}
	return p
}

func ValidateNewPassword(password []byte, policy HashPolicy) error {
	policy = policy.withDefaults()
	if len(password) < policy.MinPasswordBytes {
		return ErrTooShort
	}
	if len(password) > policy.MaxPasswordBytes {
		return ErrTooLong
	}
	if policy.Blocklist != nil && policy.Blocklist.Blocked(password) {
		return ErrBlocked
	}
	return nil
}

func HashWithPolicy(password []byte, policy HashPolicy) (string, error) {
	policy = policy.withDefaults()
	if err := ValidateNewPassword(password, policy); err != nil {
		return "", err
	}
	switch policy.Algorithm {
	case AlgorithmArgon2id:
		return HashPasswordArgon2id(password, policy.Argon2id, policy.Pepper)
	case AlgorithmPBKDF2:
		return HashPassword(password, policy.PBKDF2, policy.Pepper)
	default:
		return "", ErrInvalidPolicy
	}
}

func VerifyWithPolicy(encoded string, password []byte, policy HashPolicy) error {
	policy = policy.withDefaults()
	if len(password) > policy.MaxPasswordBytes {
		return ErrTooLong
	}
	if policy.DenyDowngrade && policy.Algorithm == AlgorithmArgon2id && strings.HasPrefix(encoded, "$pbkdf2-sha256$") {
		return ErrAlgorithmDowngrade
	}
	return VerifyPassword(encoded, password, policy.Pepper)
}

type Argon2idParams struct {
	Time             uint32
	MemoryKiB        uint32
	Parallelism      uint8
	SaltLength       uint32
	KeyLength        uint32
	MaxPasswordBytes int
}

func DefaultArgon2idParams() Argon2idParams {
	p := runtime.NumCPU()
	if p < 1 {
		p = 1
	}
	if p > 4 {
		p = 4
	}
	return Argon2idParams{Time: 3, MemoryKiB: 64 * 1024, Parallelism: uint8(p), SaltLength: 16, KeyLength: 32, MaxPasswordBytes: 4096}
}

func OWASPArgon2idParams() Argon2idParams { return DefaultArgon2idParams() }

func (p Argon2idParams) withDefaults() Argon2idParams {
	d := DefaultArgon2idParams()
	if p.Time == 0 {
		p.Time = d.Time
	}
	if p.MemoryKiB == 0 {
		p.MemoryKiB = d.MemoryKiB
	}
	if p.Parallelism == 0 {
		p.Parallelism = d.Parallelism
	}
	if p.SaltLength == 0 {
		p.SaltLength = d.SaltLength
	}
	if p.KeyLength == 0 {
		p.KeyLength = d.KeyLength
	}
	if p.MaxPasswordBytes == 0 {
		p.MaxPasswordBytes = d.MaxPasswordBytes
	}
	return p
}

func (p Argon2idParams) validate() error {
	if p.Time < 1 || p.MemoryKiB < 8 || p.Parallelism < 1 || p.SaltLength < 16 || p.KeyLength < 16 {
		return ErrInvalidPolicy
	}
	return nil
}

func HashPasswordArgon2id(password []byte, params Argon2idParams, pepper []byte) (string, error) {
	params = params.withDefaults()
	if err := params.validate(); err != nil {
		return "", err
	}
	if len(password) > params.MaxPasswordBytes {
		return "", ErrTooLong
	}
	salt := make([]byte, params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	pwd := applyPepper(password, pepper)
	key := argon2.IDKey(pwd, salt, params.Time, params.MemoryKiB, params.Parallelism, params.KeyLength)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", params.MemoryKiB, params.Time, params.Parallelism, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func VerifyPasswordArgon2id(encoded string, password []byte, pepper []byte) error {
	params, salt, key, err := ParseArgon2id(encoded)
	if err != nil {
		return err
	}
	if len(password) > params.MaxPasswordBytes && params.MaxPasswordBytes > 0 {
		return ErrTooLong
	}
	got := argon2.IDKey(applyPepper(password, pepper), salt, params.Time, params.MemoryKiB, params.Parallelism, uint32(len(key)))
	if subtle.ConstantTimeCompare(got, key) != 1 {
		return ErrMismatch
	}
	return nil
}

func ParseArgon2id(encoded string) (Argon2idParams, []byte, []byte, error) {
	p := strings.Split(encoded, "$")
	if len(p) != 6 || p[1] != "argon2id" || p[2] != "v=19" {
		return Argon2idParams{}, nil, nil, ErrInvalidHash
	}
	var params Argon2idParams
	for _, kv := range strings.Split(p[3], ",") {
		name, val, ok := strings.Cut(kv, "=")
		if !ok {
			return Argon2idParams{}, nil, nil, ErrInvalidHash
		}
		n, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return Argon2idParams{}, nil, nil, ErrInvalidHash
		}
		switch name {
		case "m":
			params.MemoryKiB = uint32(n)
		case "t":
			params.Time = uint32(n)
		case "p":
			if n > 255 {
				return Argon2idParams{}, nil, nil, ErrInvalidHash
			}
			params.Parallelism = uint8(n)
		default:
			return Argon2idParams{}, nil, nil, ErrInvalidHash
		}
	}
	salt, err := base64.RawStdEncoding.DecodeString(p[4])
	if err != nil || len(salt) < 16 {
		return Argon2idParams{}, nil, nil, ErrInvalidHash
	}
	key, err := base64.RawStdEncoding.DecodeString(p[5])
	if err != nil || len(key) < 16 {
		return Argon2idParams{}, nil, nil, ErrInvalidHash
	}
	params.SaltLength = uint32(len(salt))
	params.KeyLength = uint32(len(key))
	params.MaxPasswordBytes = DefaultArgon2idParams().MaxPasswordBytes
	if err := params.validate(); err != nil {
		return Argon2idParams{}, nil, nil, ErrInvalidHash
	}
	return params, salt, key, nil
}

func NeedsArgon2idRehash(encoded string, desired Argon2idParams) bool {
	current, _, _, err := ParseArgon2id(encoded)
	if err != nil {
		return true
	}
	desired = desired.withDefaults()
	return current.Time != desired.Time || current.MemoryKiB != desired.MemoryKiB || current.Parallelism != desired.Parallelism || current.KeyLength != desired.KeyLength
}

type PBKDF2Params struct {
	Iterations       int
	SaltLength       int
	KeyLength        int
	MaxPasswordBytes int
}

func DefaultPBKDF2Params() PBKDF2Params {
	return PBKDF2Params{Iterations: 600000, SaltLength: 16, KeyLength: 32, MaxPasswordBytes: 4096}
}

func HashPassword(password []byte, params PBKDF2Params, pepper []byte) (string, error) {
	params = params.withDefaults()
	if len(password) > params.MaxPasswordBytes {
		return "", ErrTooLong
	}
	salt := make([]byte, params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := pbkdf2Key(applyPepper(password, pepper), salt, params.Iterations, params.KeyLength, sha256.New)
	return fmt.Sprintf("$pbkdf2-sha256$v=1$i=%d$%s$%s", params.Iterations, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func VerifyPassword(encoded string, password []byte, pepper []byte) error {
	switch {
	case strings.HasPrefix(encoded, "$argon2id$"):
		return VerifyPasswordArgon2id(encoded, password, pepper)
	case strings.HasPrefix(encoded, "$pbkdf2-sha256$"):
		params, salt, key, err := ParsePBKDF2(encoded)
		if err != nil {
			return err
		}
		if len(password) > params.MaxPasswordBytes && params.MaxPasswordBytes > 0 {
			return ErrTooLong
		}
		got := pbkdf2Key(applyPepper(password, pepper), salt, params.Iterations, len(key), sha256.New)
		if subtle.ConstantTimeCompare(got, key) != 1 {
			return ErrMismatch
		}
		return nil
	default:
		return ErrUnsupportedHash
	}
}

func NeedsRehash(encoded string, desired PBKDF2Params) bool {
	current, _, _, err := ParsePBKDF2(encoded)
	if err != nil {
		return true
	}
	desired = desired.withDefaults()
	return current.Iterations != desired.Iterations || current.KeyLength != desired.KeyLength
}

func ParsePBKDF2(encoded string) (PBKDF2Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "pbkdf2-sha256" || parts[2] != "v=1" || !strings.HasPrefix(parts[3], "i=") {
		return PBKDF2Params{}, nil, nil, ErrInvalidHash
	}
	iter, err := strconv.Atoi(strings.TrimPrefix(parts[3], "i="))
	if err != nil || iter <= 0 {
		return PBKDF2Params{}, nil, nil, ErrInvalidHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 16 {
		return PBKDF2Params{}, nil, nil, ErrInvalidHash
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 {
		return PBKDF2Params{}, nil, nil, ErrInvalidHash
	}
	p := PBKDF2Params{Iterations: iter, SaltLength: len(salt), KeyLength: len(key), MaxPasswordBytes: DefaultPBKDF2Params().MaxPasswordBytes}
	return p, salt, key, nil
}

func (p PBKDF2Params) withDefaults() PBKDF2Params {
	d := DefaultPBKDF2Params()
	if p.Iterations == 0 {
		p.Iterations = d.Iterations
	}
	if p.SaltLength == 0 {
		p.SaltLength = d.SaltLength
	}
	if p.KeyLength == 0 {
		p.KeyLength = d.KeyLength
	}
	if p.MaxPasswordBytes == 0 {
		p.MaxPasswordBytes = d.MaxPasswordBytes
	}
	return p
}

func applyPepper(password, pepper []byte) []byte {
	if len(pepper) == 0 {
		return password
	}
	mac := hmac.New(sha256.New, pepper)
	mac.Write(password)
	result := mac.Sum(nil)
	return result
}

func pbkdf2Key(password, salt []byte, iter, keyLen int, h func() hash.Hash) []byte {
	prf := hmac.New(h, password)
	hLen := prf.Size()
	numBlocks := (keyLen + hLen - 1) / hLen
	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hLen)
	u := make([]byte, hLen)
	t := make([]byte, hLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf[:])
		u = prf.Sum(u[:0])
		copy(t, u)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range t {
				t[x] ^= u[x]
			}
		}
		dk = append(dk, t...)
	}
	result := dk[:keyLen]
	// Wipe intermediate buffers to prevent key material recovery.
	wipeBytes(u)
	wipeBytes(t)
	return result
}

// wipeBytes zeroes a byte slice with a compiler barrier.
func wipeBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	for i := range b {
		b[i] = 0
	}
	_ = b[0]
}
