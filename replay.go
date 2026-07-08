package securetoken

import (
	"context"
	"sync"
	"time"
)

// MemoryReplayCache is a single-process ReplayChecker for one-time token use.
// Use a distributed implementation for production clusters.
type MemoryReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewMemoryReplayCache() *MemoryReplayCache {
	return &MemoryReplayCache{seen: make(map[string]time.Time)}
}

func (m *MemoryReplayCache) Seen(_ context.Context, jti string, exp time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	pruneExpiring(m.seen, now)
	if until, ok := m.seen[jti]; ok && now.Before(until) {
		return true, nil
	}
	m.seen[jti] = exp
	return false, nil
}

// IsRevoked always returns false so MemoryReplayCache can be passed to older
// access-policy examples without accidentally consuming access tokens. Prefer
// MemoryTokenStore or a distributed RevocationStore for real access-token
// blacklists.
func (m *MemoryReplayCache) IsRevoked(context.Context, Claims) (bool, error) { return false, nil }

// MemoryTokenStore is a single-process revocation/blacklist store and refresh
// replay cache. It supports revoking individual JTI values, sessions, refresh
// token families, and subjects. Use Redis/SQL/KMS-backed implementations in
// production multi-node systems.
type MemoryTokenStore struct {
	mu       sync.Mutex
	seen     map[string]time.Time
	jti      map[string]time.Time
	sessions map[string]time.Time
	families map[string]time.Time
	subjects map[string]time.Time
}

func NewMemoryTokenStore() *MemoryTokenStore {
	return &MemoryTokenStore{
		seen:     make(map[string]time.Time),
		jti:      make(map[string]time.Time),
		sessions: make(map[string]time.Time),
		families: make(map[string]time.Time),
		subjects: make(map[string]time.Time),
	}
}

func (m *MemoryTokenStore) Seen(_ context.Context, jti string, exp time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.prune(now)
	if until, ok := m.seen[jti]; ok && now.Before(until) {
		return true, nil
	}
	m.seen[jti] = exp
	return false, nil
}

func (m *MemoryTokenStore) IsRevoked(_ context.Context, claims Claims) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.prune(now)
	if claims.ID != "" && activeUntil(m.jti, claims.ID, now) {
		return true, nil
	}
	if claims.SessionID != "" && activeUntil(m.sessions, claims.SessionID, now) {
		return true, nil
	}
	if claims.FamilyID != "" && activeUntil(m.families, claims.FamilyID, now) {
		return true, nil
	}
	if claims.Subject != "" && activeUntil(m.subjects, claims.Subject, now) {
		return true, nil
	}
	return false, nil
}

func (m *MemoryTokenStore) RevokeJTI(_ context.Context, jti string, exp time.Time) error {
	if jti == "" {
		return ErrMalformedClaims
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jti[jti] = exp
	return nil
}

func (m *MemoryTokenStore) RevokeSession(_ context.Context, sessionID string, exp time.Time) error {
	if sessionID == "" {
		return ErrMalformedClaims
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[sessionID] = exp
	return nil
}

func (m *MemoryTokenStore) RevokeFamily(_ context.Context, familyID string, exp time.Time) error {
	if familyID == "" {
		return ErrMalformedClaims
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.families[familyID] = exp
	return nil
}

func (m *MemoryTokenStore) RevokeSubject(_ context.Context, subject string, exp time.Time) error {
	if subject == "" {
		return ErrMalformedClaims
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subjects[subject] = exp
	return nil
}

func (m *MemoryTokenStore) prune(now time.Time) {
	pruneExpiring(m.seen, now)
	pruneExpiring(m.jti, now)
	pruneExpiring(m.sessions, now)
	pruneExpiring(m.families, now)
	pruneExpiring(m.subjects, now)
}

func pruneExpiring(m map[string]time.Time, now time.Time) {
	for k, v := range m {
		if !v.IsZero() && now.After(v) {
			delete(m, k)
		}
	}
}

func activeUntil(m map[string]time.Time, key string, now time.Time) bool {
	until, ok := m[key]
	return ok && (until.IsZero() || now.Before(until))
}
