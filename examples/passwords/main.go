package main

import (
	"fmt"

	"github.com/oarkflow/securetoken/pkg/password"
)

func main() {
	blocklist := password.NewMemoryBlocklist("password", "company2026", "admin123")

	owaspPolicy := password.OWASPPolicy([]byte("load-pepper-from-kms"), blocklist)
	fipsPolicy := password.FIPSPolicy([]byte("load-pepper-from-kms"), blocklist)

	// --- Generate a random password ---
	genPwd, err := password.Generate(password.GeneratorPolicy{
		Length:         24,
		AvoidAmbiguous: true,
	})
	if err != nil {
		panic(err)
	}
	fmt.Println("Generated password:", genPwd)

	// --- Generate a passphrase ---
	passphrase, err := password.GeneratePassphrase(6, "-")
	if err != nil {
		panic(err)
	}
	fmt.Println("Generated passphrase:", passphrase)

	// --- Validate password strength ---
	if err := password.ValidateNewPassword([]byte("short"), owaspPolicy); err != nil {
		fmt.Println("Too short:", err)
	}
	if err := password.ValidateNewPassword([]byte("password"), owaspPolicy); err != nil {
		fmt.Println("Blocked:", err)
	}
	if err := password.ValidateNewPassword([]byte(genPwd), owaspPolicy); err != nil {
		panic(err)
	}
	fmt.Println("Password passes policy")

	// --- Hash and verify (Argon2id / OWASP) ---
	hash, err := password.HashWithPolicy([]byte(genPwd), owaspPolicy)
	if err != nil {
		panic(err)
	}
	fmt.Println("Argon2id hash:", hash)

	if err := password.VerifyWithPolicy(hash, []byte(genPwd), owaspPolicy); err != nil {
		panic(err)
	}
	fmt.Println("Argon2id verify: OK")

	if err := password.VerifyWithPolicy(hash, []byte("wrong"), owaspPolicy); err != nil {
		fmt.Println("Wrong password:", err)
	}

	// --- Hash and verify (PBKDF2 / FIPS) ---
	fipsHash, err := password.HashWithPolicy([]byte(passphrase), fipsPolicy)
	if err != nil {
		panic(err)
	}
	fmt.Println("PBKDF2 hash:", fipsHash)

	if err := password.VerifyWithPolicy(fipsHash, []byte(passphrase), fipsPolicy); err != nil {
		panic(err)
	}
	fmt.Println("PBKDF2 verify: OK")

	// --- Upgrade detection ---
	upgraded := password.NeedsArgon2idRehash(hash, password.Argon2idParams{
		Time:       3,
		MemoryKiB:  128 * 1024,
		KeyLength:  32,
	})
	fmt.Println("Needs re-argon2id rehash:", upgraded)

	// --- Deny downgrade ---
	if err := password.VerifyWithPolicy(fipsHash, []byte(passphrase), owaspPolicy); err != nil {
		fmt.Println("Downgrade denied:", err)
	}
}
