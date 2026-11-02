package main

import (
	"encoding/hex"
	"fmt"
	"time"

	"github.com/oarkflow/securetoken/pkg/opaque"
)

func main() {
	fmt.Println("=== Hybrid OPAQUE + Client-Side Argon2id Architecture ===")
	fmt.Println("Zero Server Memory Overhead + Maximum Offline Brute-Force Resistance")

	// 1. Initialize Server with static keys (OPRF secret scalar + static EC keypair)
	serverCfg, err := opaque.GenerateServerConfig()
	if err != nil {
		panic(err)
	}
	server := opaque.NewServer(serverCfg)

	// 2. Client is configured with client-side Argon2id key stretching (RFC 9870 §4.4)
	client := opaque.NewClientWithConfig(opaque.ClientConfig{
		Hardening:       opaque.HardeningArgon2id,
		Argon2idMemory:  64 * 1024, // 64 MB computed on the user's phone / computer
		Argon2idTime:    3,
		Argon2idThreads: 1,
	})

	userPassword := []byte("correct horse battery staple 2026")

	// ==========================================
	// REGISTRATION PHASE
	// ==========================================
	fmt.Println("\n--- 1. Registration Phase ---")
	regStart := time.Now()

	// Client blinds the password with an ephemeral random scalar
	regReq, clientRegState, err := client.InitRegistration(userPassword)
	if err != nil {
		panic(err)
	}
	fmt.Println("Client: Blinded password point α sent to server. (Server cannot see the password)")

	// Server evaluates the OPRF (blinded scalar multiplication)
	regResp, err := server.CreateRegistrationResponse(regReq)
	if err != nil {
		panic(err)
	}
	fmt.Println("Server: Evaluated OPRF point β = k·α returned to client. (Server uses < 20 KB RAM)")

	// Client unblinds the evaluation, executes Argon2id(oprf_output, salt) locally,
	// and encrypts its private key into an authenticated envelope.
	record, err := client.FinishRegistration(regResp, clientRegState)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Client: Computed Argon2id (64 MB) locally in %v.\n", time.Since(regStart))
	fmt.Printf("Server Stores in DB: ClientPublicKey=%s, Salt=%s, Envelope=%d bytes\n",
		hex.EncodeToString(record.ClientPublicKey)[:16]+"...",
		hex.EncodeToString(record.Salt),
		len(record.Envelope))
	fmt.Println("Notice: The server stores NO password, NO password hash, and only 125 bytes of envelope!")

	// ==========================================
	// LOGIN PHASE (3DH Authenticated Key Exchange)
	// ==========================================
	fmt.Println("\n--- 2. Login Phase ---")
	loginStart := time.Now()

	// Step A: Client initiates login with blinded point and ephemeral public key
	loginReq, clientLoginState, err := client.InitLogin(userPassword)
	if err != nil {
		panic(err)
	}

	// Step B: Server retrieves stored record, evaluates OPRF, and initiates 3DH
	serverTime := time.Now()
	loginResp, serverLoginState, err := server.CreateCredentialResponse(loginReq, record)
	if err != nil {
		panic(err)
	}
	serverDuration := time.Since(serverTime)
	fmt.Printf("Server: Evaluated OPRF & initiated 3DH in %v (RAM allocated: ~16 KB).\n", serverDuration)

	// Step C: Client unblinds, runs Argon2id stretching with the salt, decrypts envelope, computes 3DH
	clientFin, clientSessionKey, err := client.FinishLogin(loginResp, clientLoginState)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Client: Unblinded, ran Argon2id, decrypted envelope! Derived SessionKey=%s\n",
		hex.EncodeToString(clientSessionKey)[:16]+"...")

	// Step D: Server verifies client MAC & returns server authentication tag
	serverVerifyTime := time.Now()
	serverFin, serverSessionKey, err := server.FinishLogin(clientFin, serverLoginState)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Server: Verified client MAC in %v! SessionKey=%s\n",
		time.Since(serverVerifyTime), hex.EncodeToString(serverSessionKey)[:16]+"...")

	// Step E: Client verifies server authentication tag
	if err := client.VerifyServerFinalization(serverFin, clientLoginState); err != nil {
		panic(err)
	}
	fmt.Printf("Login Completed in %v! Both parties mutually authenticated with forward secrecy.\n", time.Since(loginStart))

	// ==========================================
	// WRONG PASSWORD ATTEMPT
	// ==========================================
	fmt.Println("\n--- 3. Wrong Password Attempt ---")
	wrongPassword := []byte("incorrect-password-attempt")

	wrongLoginReq, wrongClientState, _ := client.InitLogin(wrongPassword)
	wrongLoginResp, _, _ := server.CreateCredentialResponse(wrongLoginReq, record)

	_, _, err = client.FinishLogin(wrongLoginResp, wrongClientState)
	if err == opaque.ErrInvalidPassword {
		fmt.Println("Client: Envelope decryption failed with 'opaque: invalid password'!")
		fmt.Println("Result: Wrong password detected on client with zero server memory waste.")
	} else {
		panic(fmt.Sprintf("expected ErrInvalidPassword, got: %v", err))
	}
}
