package securetoken

import (
	"crypto/rand"
	"testing"
)

func FuzzAuthVerifyBytes(f *testing.F) {
	key := make([]byte, 32)
	rand.Read(key)
	good, _ := AuthSignBytesAppend(nil, key, []byte(`{"sub":"u1"}`), TokenOptions{})
	f.Add(string(good))
	f.Add("s1.auth.bad.bad")
	f.Add("")
	f.Fuzz(func(t *testing.T, tok string) { _, _, _ = AuthVerifyBytes([]byte(tok), key, ValidationPolicy{}) })
}

func FuzzDecryptBytes(f *testing.F) {
	key := make([]byte, 32)
	rand.Read(key)
	good, _ := EncryptBytesAppend(nil, key, []byte(`{"sub":"u1"}`), TokenOptions{})
	f.Add(string(good))
	f.Add("s1.local.bad")
	f.Add("")
	f.Fuzz(func(t *testing.T, tok string) { _, _, _ = DecryptBytes([]byte(tok), key, ValidationPolicy{}) })
}
