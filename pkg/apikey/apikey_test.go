package apikey

import (
	"context"
	"testing"
)

func TestGenerateVerifyAPIKey(t *testing.T) {
	pepper := []byte("super-secret-pepper-with-32bytes-minimum")
	g, err := Generate(Policy{Environment: Test}, pepper)
	if err != nil {
		t.Fatal(err)
	}
	lookup, secret, _, err := Parse(g.Key)
	if err != nil {
		t.Fatal(err)
	}
	if lookup != g.LookupPrefix {
		t.Fatalf("lookup mismatch")
	}
	if secret != g.Secret {
		t.Fatalf("secret mismatch")
	}
	if err := VerifyFormat(g.Key, pepper); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyKey(g.Key, g.Hash, pepper); err != nil {
		t.Fatal(err)
	}
}

func TestAPIKeyTamper(t *testing.T) {
	pepper := []byte("pepper")
	g, _ := Generate(Policy{}, pepper)
	b := []byte(g.Key)
	if b[len(b)-1] == 'x' {
		b[len(b)-1] = 'y'
	} else {
		b[len(b)-1] = 'x'
	}
	if err := VerifyFormat(string(b), pepper); err == nil {
		t.Fatal("expected invalid")
	}
}

func TestMemoryStoreAuthenticate(t *testing.T) {
	pepper := []byte("pepper")
	g, err := Generate(Policy{Environment: Test}, pepper)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	rec := Record{ID: "id1", LookupPrefix: g.LookupPrefix, Hash: g.Hash, CreatedAt: g.CreatedAt}
	if err := store.Create(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	out, err := Authenticate(context.Background(), store, g.Key, pepper, g.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if out.ID != "id1" {
		t.Fatalf("id mismatch")
	}
}

func TestAPIKeyBytesParseVerifyAndAuthenticate(t *testing.T) {
	pepper := []byte("super-secret-pepper")
	g, err := Generate(Policy{Environment: Live}, pepper)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseBytes(g.KeyBytes())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.LookupPrefixString() != g.LookupPrefix || parsed.SecretString() != g.Secret {
		t.Fatalf("parsed fields mismatch")
	}
	if err := VerifyFormatBytes(g.KeyBytes(), pepper); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyKeyBytes(g.KeyBytes(), g.HashBytes(), pepper); err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	if err := store.Create(context.Background(), Record{ID: "id-bytes", LookupPrefix: g.LookupPrefix, Hash: g.Hash}); err != nil {
		t.Fatal(err)
	}
	record, err := AuthenticateBytes(context.Background(), store, g.KeyBytes(), pepper, g.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if record.ID != "id-bytes" {
		t.Fatalf("id mismatch: %s", record.ID)
	}
}

func TestAPIKeyBytesVerifyIsZeroAlloc(t *testing.T) {
	pepper := []byte("benchmark-pepper")
	g, err := Generate(Policy{Environment: Live}, pepper)
	if err != nil {
		t.Fatal(err)
	}
	key := g.KeyBytes()
	hash := g.HashBytes()
	allocs := testing.AllocsPerRun(1000, func() {
		if _, err := VerifyKeyBytes(key, hash, pepper); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("VerifyKeyBytes allocated: %.2f", allocs)
	}
}
