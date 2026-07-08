package password

import "testing"

func TestArgon2idHashVerifyAndRehash(t *testing.T) {
	params := Argon2idParams{Time: 1, MemoryKiB: 8 * 1024, Parallelism: 1, SaltLength: 16, KeyLength: 32, MaxPasswordBytes: 1024}
	hash, err := HashPasswordArgon2id([]byte("correct horse battery staple"), params, []byte("pepper"))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPassword(hash, []byte("correct horse battery staple"), []byte("pepper")); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPassword(hash, []byte("wrong password"), []byte("pepper")); err != ErrMismatch {
		t.Fatalf("expected mismatch, got %v", err)
	}
	if NeedsArgon2idRehash(hash, Argon2idParams{Time: 2, MemoryKiB: 8 * 1024, Parallelism: 1, SaltLength: 16, KeyLength: 32}) != true {
		t.Fatal("expected rehash")
	}
}

func TestHashPolicyBlocklist(t *testing.T) {
	policy := DefaultHashPolicy()
	policy.Argon2id = Argon2idParams{Time: 1, MemoryKiB: 8 * 1024, Parallelism: 1, SaltLength: 16, KeyLength: 32, MaxPasswordBytes: 1024}
	policy.Blocklist = NewMemoryBlocklist("password", "company2026")
	if _, err := HashWithPolicy([]byte("password"), policy); err != ErrBlocked {
		t.Fatalf("expected blocked, got %v", err)
	}
	if _, err := HashWithPolicy([]byte("unique-passphrase-2026"), policy); err != nil {
		t.Fatal(err)
	}
}
