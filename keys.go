package securetoken

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"runtime"
	"sync"
	"time"

	"github.com/oarkflow/securetoken/securemem"
)

type KeyState uint8

const (
	KeyActive KeyState = iota + 1
	KeyRetired
	KeyCompromised
)

type Key struct {
	ID        string
	Purpose   Purpose
	State     KeyState
	Public    ed25519.PublicKey
	Private   ed25519.PrivateKey
	Symmetric []byte
	CreatedAt time.Time
	NotBefore time.Time
	RetiredAt time.Time
}

func GenerateEd25519Key(id string) (Key, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, err
	}
	k := Key{ID: id, Purpose: PurposePublic, State: KeyActive, Public: pub, Private: priv, CreatedAt: time.Now()}
	runtime.SetFinalizer(&k, func(key *Key) {
		key.Zero()
	})
	return k, nil
}

func GenerateSymmetricKey(id string, purpose Purpose, size int) (Key, error) {
	if size <= 0 {
		size = 32
	}
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return Key{}, err
	}
	k := Key{ID: id, Purpose: purpose, State: KeyActive, Symmetric: b, CreatedAt: time.Now()}
	runtime.SetFinalizer(&k, func(key *Key) {
		key.Zero()
	})
	return k, nil
}

func (k Key) PublicBase64() string    { return base64.RawStdEncoding.EncodeToString(k.Public) }
func (k Key) PrivateBase64() string   { return base64.RawStdEncoding.EncodeToString(k.Private) }
func (k Key) SymmetricBase64() string { return base64.RawStdEncoding.EncodeToString(k.Symmetric) }

type KeyStore interface {
	ActiveKey(ctx context.Context, purpose Purpose) (Key, error)
	KeyByID(ctx context.Context, kid string) (Key, error)
}

type KeyRing struct {
	mu     sync.RWMutex
	keys   map[string]Key
	active map[Purpose]string
}

func NewKeyRing() *KeyRing {
	return &KeyRing{keys: make(map[string]Key), active: make(map[Purpose]string)}
}

func (r *KeyRing) Add(key Key, active bool) error {
	if key.ID == "" || key.Purpose == 0 {
		return ErrInvalidKey
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[key.ID] = key
	if active {
		r.active[key.Purpose] = key.ID
	}
	return nil
}

func (r *KeyRing) ActiveKey(_ context.Context, purpose Purpose) (Key, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id := r.active[purpose]
	if id == "" {
		return Key{}, ErrKeyNotFound
	}
	k, ok := r.keys[id]
	if !ok {
		return Key{}, ErrKeyNotFound
	}
	if k.State != KeyActive {
		return Key{}, ErrKeyInactive
	}
	return k, nil
}

func (r *KeyRing) KeyByID(_ context.Context, kid string) (Key, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	k, ok := r.keys[kid]
	if !ok {
		return Key{}, ErrKeyNotFound
	}
	if k.State == KeyCompromised {
		return Key{}, ErrKeyInactive
	}
	return k, nil
}

func (r *KeyRing) Retire(id string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	k, ok := r.keys[id]
	if !ok {
		return ErrKeyNotFound
	}
	k.State = KeyRetired
	k.RetiredAt = at
	r.keys[id] = k
	return nil
}

func (k Key) ValidFor(purpose Purpose, private bool) error {
	return k.require(purpose, private)
}

func (k Key) require(purpose Purpose, private bool) error {
	if k.Purpose != purpose {
		return ErrInvalidPurpose
	}
	if k.State == KeyCompromised || k.State == 0 {
		return ErrKeyInactive
	}
	now := time.Now()
	if !k.NotBefore.IsZero() && now.Before(k.NotBefore) {
		return ErrKeyInactive
	}
	if !k.RetiredAt.IsZero() && now.After(k.RetiredAt) && private {
		return ErrKeyInactive
	}
	switch purpose {
	case PurposePublic:
		if len(k.Public) != ed25519.PublicKeySize || (private && len(k.Private) != ed25519.PrivateKeySize) {
			return ErrInvalidKey
		}
	case PurposeLocal, PurposeAuth, PurposeSeal:
		if len(k.Symmetric) < 32 {
			return ErrInvalidKey
		}
	default:
		return ErrInvalidPurpose
	}
	return nil
}

func (k *Key) Zero() {
	if len(k.Private) > 0 {
		securemem.WipeBytes(k.Private)
	}
	if len(k.Symmetric) > 0 {
		securemem.WipeBytes(k.Symmetric)
	}
	k.Private = nil
	k.Symmetric = nil
}

func (r *KeyRing) Rotate(newKey Key) error {
	return r.Add(newKey, true)
}

func (r *KeyRing) Compromise(id string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	k, ok := r.keys[id]
	if !ok {
		return ErrKeyNotFound
	}
	k.Zero()
	k.State = KeyCompromised
	k.RetiredAt = at
	r.keys[id] = k
	if r.active[k.Purpose] == id {
		delete(r.active, k.Purpose)
	}
	return nil
}

func (r *KeyRing) Snapshot() []Key {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Key, 0, len(r.keys))
	for _, k := range r.keys {
		out = append(out, k)
	}
	return out
}
