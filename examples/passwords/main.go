package main

import (
	"fmt"

	"github.com/oarkflow/securetoken/pkg/password"
)

func main() {
	blocklist := password.NewMemoryBlocklist("password", "company2026", "admin123")
	policy := password.OWASPPolicy([]byte("load-pepper-from-kms"), blocklist)
	policy.Argon2id.MemoryKiB = 8 * 1024 // demo only; use the default 64 MiB or higher in production.
	policy.Argon2id.Time = 1             // demo only; use the default in production.
	policy.Argon2id.Parallelism = 1

	hash, err := password.HashWithPolicy([]byte("correct horse battery staple"), policy)
	if err != nil {
		panic(err)
	}
	fmt.Println(hash)
	if err := password.VerifyWithPolicy(hash, []byte("correct horse battery staple"), policy); err != nil {
		panic(err)
	}
	fmt.Println(hash[:10])
}
