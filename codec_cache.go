package securetoken

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"sync/atomic"

	"github.com/oarkflow/securetoken/securemem"
)

const codecCacheSize = 64

type authCodecCacheSlot struct {
	mu    sync.RWMutex
	ready bool
	key   [64]byte
	codec AuthCodec
}

var authCodecCache [codecCacheSize]authCodecCacheSlot

var convenienceCodecCacheEnabled atomic.Bool

func init() {
	convenienceCodecCacheEnabled.Store(true)
}

// SetConvenienceCodecCacheEnabled controls the small in-process codec cache used
// by raw-key convenience APIs. The cache improves convenience API performance by
// reusing HMAC pads and AES-GCM state for repeated keys. Disable it in workloads
// that prohibit retaining symmetric key material in process-level caches.
func SetConvenienceCodecCacheEnabled(enabled bool) {
	convenienceCodecCacheEnabled.Store(enabled)
	if !enabled {
		ClearCryptoCaches()
	}
}

func ConvenienceCodecCacheEnabled() bool {
	return convenienceCodecCacheEnabled.Load()
}

type localCodecCacheSlot struct {
	mu    sync.RWMutex
	ready bool
	key   [32]byte
	codec *LocalCodec
}

var localCodecCache [codecCacheSize]localCodecCacheSlot

func normalizeHMACKey(key []byte) ([64]byte, error) {
	var k0 [64]byte
	if len(key) < 32 {
		return k0, ErrInvalidKey
	}
	if len(key) > 64 {
		s := sha256.Sum256(key)
		copy(k0[:], s[:])
	} else {
		copy(k0[:], key)
	}
	return k0, nil
}

func authCacheIndex(k [64]byte) uint64 {
	return binary.LittleEndian.Uint64(k[:8]) & (codecCacheSize - 1)
}

func cachedAuthCodec(key []byte) (AuthCodec, error) {
	k0, err := normalizeHMACKey(key)
	if err != nil {
		return AuthCodec{}, err
	}
	if !convenienceCodecCacheEnabled.Load() {
		var codec AuthCodec
		codec.initFromNormalized(k0)
		securemem.Wipe(&k0)
		return codec, nil
	}
	slot := &authCodecCache[authCacheIndex(k0)]
	slot.mu.RLock()
	if slot.ready && slot.key == k0 {
		codec := slot.codec
		slot.mu.RUnlock()
		securemem.Wipe(&k0)
		return codec, nil
	}
	slot.mu.RUnlock()

	var codec AuthCodec
	codec.initFromNormalized(k0)

	slot.mu.Lock()
	slot.key = k0
	slot.codec = codec
	slot.ready = true
	slot.mu.Unlock()
	securemem.Wipe(&k0)
	return codec, nil
}

func localCacheIndex(k [32]byte) uint64 {
	return binary.LittleEndian.Uint64(k[:8]) & (codecCacheSize - 1)
}

func cachedLocalCodec(key []byte) (*LocalCodec, error) {
	if len(key) != localKeySize {
		return nil, ErrInvalidKey
	}
	if !convenienceCodecCacheEnabled.Load() {
		return NewLocalCodec(key)
	}
	var k [32]byte
	copy(k[:], key)
	slot := &localCodecCache[localCacheIndex(k)]
	slot.mu.RLock()
	if slot.ready && slot.key == k && slot.codec != nil {
		codec := slot.codec
		slot.mu.RUnlock()
		securemem.Wipe(&k)
		return codec, nil
	}
	slot.mu.RUnlock()

	block, err := aes.NewCipher(key)
	if err != nil {
		securemem.Wipe(&k)
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		securemem.Wipe(&k)
		return nil, err
	}
	codec := &LocalCodec{aead: aead, maxEncryptions: DefaultMaxLocalEncryptions}

	slot.mu.Lock()
	slot.key = k
	slot.codec = codec
	slot.ready = true
	slot.mu.Unlock()
	securemem.Wipe(&k)
	return codec, nil
}

// ClearCryptoCaches removes cached symmetric codecs used by raw-key convenience
// APIs. Call this after key rotation/revocation if you do not want retired key
// material retained in process memory by the convenience cache.
func ClearCryptoCaches() {
	for i := range authCodecCache {
		slot := &authCodecCache[i]
		slot.mu.Lock()
		slot.ready = false
		securemem.Wipe(&slot.key)
		slot.codec = AuthCodec{}
		slot.mu.Unlock()
	}
	for i := range localCodecCache {
		slot := &localCodecCache[i]
		slot.mu.Lock()
		slot.ready = false
		securemem.Wipe(&slot.key)
		if slot.codec != nil {
			slot.codec.Close()
		}
		slot.codec = nil
		slot.mu.Unlock()
	}
}
