package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	securetoken "github.com/oarkflow/securetoken"
	"github.com/oarkflow/securetoken/apikey"
	"github.com/oarkflow/securetoken/password"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "gen-ed25519":
		err = genEd25519(os.Args[2:])
	case "gen-symmetric":
		err = genSymmetric(os.Args[2:])
	case "sign":
		err = sign(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	case "auth-sign":
		err = authSign(os.Args[2:])
	case "auth-verify":
		err = authVerify(os.Args[2:])
	case "encrypt":
		err = encrypt(os.Args[2:])
	case "decrypt":
		err = decrypt(os.Args[2:])
	case "gen-api-key":
		err = genAPIKey(os.Args[2:])
	case "gen-password":
		err = genPassword(os.Args[2:])
	case "hash-password":
		err = hashPassword(os.Args[2:])
	case "verify-password":
		err = verifyPassword(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `securetoken commands:
  gen-ed25519 -id k1
  gen-symmetric -id local -purpose local
  sign -private <b64> [-payload file.json]
  verify -public <b64> -token <token>
  auth-sign -key <b64> [-payload file.json]
  auth-verify -key <b64> -token <token>
  encrypt -key <b64> [-payload file.json]
  decrypt -key <b64> -token <token>
  gen-api-key [-env live|test|dev] [-pepper secret]
  gen-password [-length 32]
  hash-password [-password secret] [-pepper secret] [-algorithm argon2id|pbkdf2]
  verify-password -hash <hash> [-password secret] [-pepper secret]`)
}

func genEd25519(args []string) error {
	fs := flag.NewFlagSet("gen-ed25519", flag.ExitOnError)
	id := fs.String("id", "k1", "key id")
	fs.Parse(args)
	k, err := securetoken.GenerateEd25519Key(*id)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"id": k.ID, "public": k.PublicBase64(), "private": k.PrivateBase64()})
}

func genSymmetric(args []string) error {
	fs := flag.NewFlagSet("gen-symmetric", flag.ExitOnError)
	id := fs.String("id", "k1", "key id")
	purpose := fs.String("purpose", "local", "local|auth|seal")
	fs.Parse(args)
	p := securetoken.PurposeLocal
	if *purpose == "auth" {
		p = securetoken.PurposeAuth
	} else if *purpose == "seal" {
		p = securetoken.PurposeSeal
	}
	k, err := securetoken.GenerateSymmetricKey(*id, p, 32)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"id": k.ID, "purpose": p.String(), "key": k.SymmetricBase64()})
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	priv := fs.String("private", "", "base64 private key")
	payloadPath := fs.String("payload", "", "payload json path")
	fs.Parse(args)
	key, err := base64.RawStdEncoding.DecodeString(*priv)
	if err != nil {
		return err
	}
	payload, err := readPayload(*payloadPath)
	if err != nil {
		return err
	}
	out, err := securetoken.SignBytesAppend(nil, ed25519.PrivateKey(key), payload, securetoken.TokenOptions{})
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pub := fs.String("public", "", "base64 public key")
	token := fs.String("token", "", "token")
	fs.Parse(args)
	key, err := base64.RawStdEncoding.DecodeString(*pub)
	if err != nil {
		return err
	}
	payload, _, err := securetoken.VerifyBytes([]byte(*token), ed25519.PublicKey(key), securetoken.ValidationPolicy{})
	if err != nil {
		return err
	}
	fmt.Println(string(payload))
	return nil
}

func authSign(args []string) error {
	fs := flag.NewFlagSet("auth-sign", flag.ExitOnError)
	k := fs.String("key", "", "base64 symmetric key")
	payloadPath := fs.String("payload", "", "payload json path")
	fs.Parse(args)
	key, err := base64.RawStdEncoding.DecodeString(*k)
	if err != nil {
		return err
	}
	payload, err := readPayload(*payloadPath)
	if err != nil {
		return err
	}
	out, err := securetoken.AuthSignBytesAppend(nil, key, payload, securetoken.TokenOptions{})
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func authVerify(args []string) error {
	fs := flag.NewFlagSet("auth-verify", flag.ExitOnError)
	k := fs.String("key", "", "base64 symmetric key")
	token := fs.String("token", "", "token")
	fs.Parse(args)
	key, err := base64.RawStdEncoding.DecodeString(*k)
	if err != nil {
		return err
	}
	payload, _, err := securetoken.AuthVerifyBytes([]byte(*token), key, securetoken.ValidationPolicy{})
	if err != nil {
		return err
	}
	fmt.Println(string(payload))
	return nil
}

func encrypt(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	k := fs.String("key", "", "base64 key")
	payloadPath := fs.String("payload", "", "payload json path")
	fs.Parse(args)
	key, err := base64.RawStdEncoding.DecodeString(*k)
	if err != nil {
		return err
	}
	payload, err := readPayload(*payloadPath)
	if err != nil {
		return err
	}
	out, err := securetoken.EncryptBytesAppend(nil, key, payload, securetoken.TokenOptions{})
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func decrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	k := fs.String("key", "", "base64 key")
	token := fs.String("token", "", "token")
	fs.Parse(args)
	key, err := base64.RawStdEncoding.DecodeString(*k)
	if err != nil {
		return err
	}
	payload, _, err := securetoken.DecryptBytes([]byte(*token), key, securetoken.ValidationPolicy{})
	if err != nil {
		return err
	}
	fmt.Println(string(payload))
	return nil
}

func genAPIKey(args []string) error {
	fs := flag.NewFlagSet("gen-api-key", flag.ExitOnError)
	env := fs.String("env", "live", "live|test|dev")
	pepper := fs.String("pepper", "", "pepper")
	fs.Parse(args)
	g, err := apikey.Generate(apikey.Policy{Environment: apikey.Environment(*env)}, []byte(*pepper))
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(g)
}

func genPassword(args []string) error {
	fs := flag.NewFlagSet("gen-password", flag.ExitOnError)
	l := fs.Int("length", 32, "length")
	passphrase := fs.Bool("passphrase", false, "passphrase mode")
	fs.Parse(args)
	if *passphrase {
		p, err := password.GeneratePassphrase(5, "-")
		if err != nil {
			return err
		}
		fmt.Println(p)
		return nil
	}
	p, err := password.Generate(password.GeneratorPolicy{Length: *l, AvoidAmbiguous: true})
	if err != nil {
		return err
	}
	fmt.Println(p)
	return nil
}

func hashPassword(args []string) error {
	fs := flag.NewFlagSet("hash-password", flag.ExitOnError)
	p := fs.String("password", "", "password")
	pepper := fs.String("pepper", "", "pepper")
	algorithm := fs.String("algorithm", "argon2id", "argon2id|pbkdf2")
	memory := fs.Uint("argon2-memory-kib", 64*1024, "Argon2id memory in KiB")
	timeCost := fs.Uint("argon2-time", 3, "Argon2id passes")
	parallelism := fs.Uint("argon2-parallelism", 4, "Argon2id parallelism")
	fs.Parse(args)
	policy := password.DefaultHashPolicy()
	policy.Pepper = []byte(*pepper)
	policy.Algorithm = password.Algorithm(*algorithm)
	policy.Argon2id.MemoryKiB = uint32(*memory)
	policy.Argon2id.Time = uint32(*timeCost)
	policy.Argon2id.Parallelism = uint8(*parallelism)
	h, err := password.HashWithPolicy([]byte(*p), policy)
	if err != nil {
		return err
	}
	fmt.Println(h)
	return nil
}

func verifyPassword(args []string) error {
	fs := flag.NewFlagSet("verify-password", flag.ExitOnError)
	h := fs.String("hash", "", "hash")
	p := fs.String("password", "", "password")
	pepper := fs.String("pepper", "", "pepper")
	fs.Parse(args)
	return password.VerifyPassword(*h, []byte(*p), []byte(*pepper))
}

func readPayload(path string) ([]byte, error) {
	if path == "" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

var _ = context.Background
var _ = time.Now
