package apikey

import (
	"context"
	"errors"
	"sync"
	"time"
)

var ErrNotFound = errors.New("apikey: record not found")

type Store interface {
	Create(ctx context.Context, record Record) error
	LookupByPrefix(ctx context.Context, lookupPrefix string) (Record, error)
	MarkUsed(ctx context.Context, id string, at time.Time) error
	Revoke(ctx context.Context, id string, at time.Time) error
}

type MemoryStore struct {
	mu       sync.RWMutex
	byID     map[string]Record
	byPrefix map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{byID: make(map[string]Record), byPrefix: make(map[string]string)}
}

func (s *MemoryStore) Create(_ context.Context, record Record) error {
	if record.ID == "" || record.LookupPrefix == "" || record.Hash == "" {
		return ErrInvalidKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[record.ID] = record
	s.byPrefix[record.LookupPrefix] = record.ID
	return nil
}

func (s *MemoryStore) LookupByPrefix(_ context.Context, lookupPrefix string) (Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.byPrefix[lookupPrefix]
	if !ok {
		return Record{}, ErrNotFound
	}
	r, ok := s.byID[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	return r, nil
}

func (s *MemoryStore) MarkUsed(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok {
		return ErrNotFound
	}
	r.LastUsedAt = at
	s.byID[id] = r
	return nil
}

func (s *MemoryStore) Revoke(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok {
		return ErrNotFound
	}
	r.RevokedAt = at
	s.byID[id] = r
	return nil
}

func Authenticate(ctx context.Context, store Store, key string, pepper []byte, now time.Time) (Record, error) {
	lookup, secret, _, err := Parse(key)
	if err != nil {
		return Record{}, err
	}
	if err := VerifyFormat(key, pepper); err != nil {
		return Record{}, err
	}
	record, err := store.LookupByPrefix(ctx, lookup)
	if err != nil {
		return Record{}, err
	}
	if !record.Active(now) {
		return Record{}, ErrInvalidKey
	}
	if err := VerifyHash(secret, record.Hash, pepper); err != nil {
		return Record{}, err
	}
	_ = store.MarkUsed(ctx, record.ID, now)
	return record, nil
}
