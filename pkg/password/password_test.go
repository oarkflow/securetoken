package password

import "testing"

func TestGeneratePassword(t *testing.T) {
	p, err := Generate(GeneratorPolicy{Length: 32})
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 32 {
		t.Fatalf("length %d", len(p))
	}
}

func TestPasswordHashVerify(t *testing.T) {
	params := PBKDF2Params{Iterations: 1000, SaltLength: 16, KeyLength: 32}
	h, err := HashPassword([]byte("correct horse battery staple"), params, []byte("pepper"))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPassword(h, []byte("correct horse battery staple"), []byte("pepper")); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPassword(h, []byte("wrong"), []byte("pepper")); err != ErrMismatch {
		t.Fatalf("expected mismatch got %v", err)
	}
}
