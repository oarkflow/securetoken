package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/oarkflow/securetoken/pkg/password"
)

func copyToClipboard(text string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("pbcopy")
	case "linux":
		cmd = exec.Command("xclip", "-selection", "clipboard")
	case "windows":
		cmd = exec.Command("clip")
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
	cmd.Stdin = strings.NewReader(text)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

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
	if err := copyToClipboard(genPwd); err != nil {
		fmt.Println("Clipboard copy failed:", err)
	}

	// --- Generate a passphrase ---
	passphrase, err := password.GeneratePassphrase(6, "-")
	if err != nil {
		panic(err)
	}
	fmt.Println("Generated passphrase:", passphrase)
	if err := copyToClipboard(passphrase); err != nil {
		fmt.Println("Clipboard copy failed:", err)
	}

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
