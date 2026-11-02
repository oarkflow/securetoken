package opaque

import (
	"bytes"
	"testing"
)

func setupServer(t *testing.T) *Server {
	t.Helper()
	cfg, err := GenerateServerConfig()
	if err != nil {
		t.Fatalf("failed to generate server config: %v", err)
	}
	return NewServer(cfg)
}

func registerUser(t *testing.T, server *Server, client *Client, password []byte) RegistrationRecord {
	t.Helper()

	// 1. Client initiates registration
	regReq, clientRegState, err := client.InitRegistration(password)
	if err != nil {
		t.Fatalf("client.InitRegistration failed: %v", err)
	}

	// 2. Server evaluates OPRF
	regResp, err := server.CreateRegistrationResponse(regReq)
	if err != nil {
		t.Fatalf("server.CreateRegistrationResponse failed: %v", err)
	}

	// 3. Client finishes registration and generates record
	record, err := client.FinishRegistration(regResp, clientRegState)
	if err != nil {
		t.Fatalf("client.FinishRegistration failed: %v", err)
	}

	return record
}

func TestOPAQUE_Argon2idHardened_Success(t *testing.T) {
	server := setupServer(t)
	// Client configured with Argon2id hardening (RFC 9870 §4.4)
	client := NewClientWithConfig(ClientConfig{
		Hardening:       HardeningArgon2id,
		Argon2idMemory:  16 * 1024, // 16 MB client-side test
		Argon2idTime:    2,
		Argon2idThreads: 1,
	})
	password := []byte("correct-horse-battery-staple-2026")

	// --- 1. Registration Phase ---
	record := registerUser(t, server, client, password)
	if len(record.Envelope) == 0 || len(record.ClientPublicKey) == 0 {
		t.Fatal("empty registration record")
	}
	if len(record.Salt) != 16 {
		t.Fatalf("expected 16-byte salt in record, got %d bytes", len(record.Salt))
	}

	// --- 2. Login Phase ---
	loginReq, clientLoginState, err := client.InitLogin(password)
	if err != nil {
		t.Fatalf("client.InitLogin failed: %v", err)
	}

	loginResp, serverLoginState, err := server.CreateCredentialResponse(loginReq, record)
	if err != nil {
		t.Fatalf("server.CreateCredentialResponse failed: %v", err)
	}
	if !bytes.Equal(loginResp.Salt, record.Salt) {
		t.Fatal("server did not return the stretching salt in CredentialResponse")
	}

	clientFin, clientSessionKey, err := client.FinishLogin(loginResp, clientLoginState)
	if err != nil {
		t.Fatalf("client.FinishLogin failed: %v", err)
	}

	serverFin, serverSessionKey, err := server.FinishLogin(clientFin, serverLoginState)
	if err != nil {
		t.Fatalf("server.FinishLogin failed: %v", err)
	}

	if err := client.VerifyServerFinalization(serverFin, clientLoginState); err != nil {
		t.Fatalf("client.VerifyServerFinalization failed: %v", err)
	}

	if len(clientSessionKey) != 32 {
		t.Fatalf("invalid session key length: %d", len(clientSessionKey))
	}
	if !bytes.Equal(clientSessionKey, serverSessionKey) {
		t.Fatal("client and server session keys do not match!")
	}
}

func TestOPAQUE_Raw_Success(t *testing.T) {
	server := setupServer(t)
	// Client without Argon2id hardening (raw OPAQUE)
	client := NewClientWithConfig(ClientConfig{Hardening: HardeningNone})
	password := []byte("plain-opaque-password")

	record := registerUser(t, server, client, password)
	if len(record.Salt) != 0 {
		t.Fatalf("expected empty salt for raw OPAQUE, got %d bytes", len(record.Salt))
	}

	loginReq, clientLoginState, err := client.InitLogin(password)
	if err != nil {
		t.Fatal(err)
	}

	loginResp, serverLoginState, err := server.CreateCredentialResponse(loginReq, record)
	if err != nil {
		t.Fatal(err)
	}

	clientFin, clientSessionKey, err := client.FinishLogin(loginResp, clientLoginState)
	if err != nil {
		t.Fatal(err)
	}

	serverFin, serverSessionKey, err := server.FinishLogin(clientFin, serverLoginState)
	if err != nil {
		t.Fatal(err)
	}

	if err := client.VerifyServerFinalization(serverFin, clientLoginState); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(clientSessionKey, serverSessionKey) {
		t.Fatal("session keys do not match")
	}
}

func TestOPAQUE_WrongPassword(t *testing.T) {
	server := setupServer(t)
	client := NewClientWithConfig(ClientConfig{
		Hardening:       HardeningArgon2id,
		Argon2idMemory:  8 * 1024,
		Argon2idTime:    1,
		Argon2idThreads: 1,
	})
	correctPassword := []byte("correct-password")
	wrongPassword := []byte("incorrect-password-attempt")

	record := registerUser(t, server, client, correctPassword)

	loginReq, clientLoginState, err := client.InitLogin(wrongPassword)
	if err != nil {
		t.Fatalf("client.InitLogin failed: %v", err)
	}

	loginResp, _, err := server.CreateCredentialResponse(loginReq, record)
	if err != nil {
		t.Fatalf("server.CreateCredentialResponse failed: %v", err)
	}

	// Envelope decryption must fail with ErrInvalidPassword
	_, _, err = client.FinishLogin(loginResp, clientLoginState)
	if err != ErrInvalidPassword {
		t.Fatalf("expected ErrInvalidPassword, got: %v", err)
	}
}

func TestOPAQUE_TamperedClientMAC(t *testing.T) {
	server := setupServer(t)
	client := NewClientWithConfig(ClientConfig{Hardening: HardeningNone})
	password := []byte("secure-password")

	record := registerUser(t, server, client, password)

	loginReq, clientLoginState, err := client.InitLogin(password)
	if err != nil {
		t.Fatal(err)
	}

	loginResp, serverLoginState, err := server.CreateCredentialResponse(loginReq, record)
	if err != nil {
		t.Fatal(err)
	}

	clientFin, _, err := client.FinishLogin(loginResp, clientLoginState)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with client MAC
	clientFin.ClientMAC[0] ^= 0xFF

	_, _, err = server.FinishLogin(clientFin, serverLoginState)
	if err != ErrAuthenticationFailed {
		t.Fatalf("expected ErrAuthenticationFailed, got: %v", err)
	}
}

func TestOPAQUE_TamperedServerMAC(t *testing.T) {
	server := setupServer(t)
	client := NewClientWithConfig(ClientConfig{Hardening: HardeningNone})
	password := []byte("secure-password")

	record := registerUser(t, server, client, password)

	loginReq, clientLoginState, err := client.InitLogin(password)
	if err != nil {
		t.Fatal(err)
	}

	loginResp, serverLoginState, err := server.CreateCredentialResponse(loginReq, record)
	if err != nil {
		t.Fatal(err)
	}

	clientFin, _, err := client.FinishLogin(loginResp, clientLoginState)
	if err != nil {
		t.Fatal(err)
	}

	serverFin, _, err := server.FinishLogin(clientFin, serverLoginState)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with server MAC
	serverFin.ServerMAC[0] ^= 0xFF

	err = client.VerifyServerFinalization(serverFin, clientLoginState)
	if err != ErrServerAuthenticationFailed {
		t.Fatalf("expected ErrServerAuthenticationFailed, got: %v", err)
	}
}

func TestOPAQUE_TamperedEnvelope(t *testing.T) {
	server := setupServer(t)
	client := NewClientWithConfig(ClientConfig{Hardening: HardeningNone})
	password := []byte("secure-password")

	record := registerUser(t, server, client, password)

	loginReq, clientLoginState, err := client.InitLogin(password)
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt stored envelope
	record.Envelope[len(record.Envelope)-1] ^= 0xAA

	loginResp, _, err := server.CreateCredentialResponse(loginReq, record)
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = client.FinishLogin(loginResp, clientLoginState)
	if err != ErrInvalidPassword {
		t.Fatalf("expected ErrInvalidPassword, got: %v", err)
	}
}
