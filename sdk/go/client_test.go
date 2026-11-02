package opaquec_test

import (
	"bytes"
	"testing"

	"github.com/oarkflow/securetoken/pkg/opaque"
	opaquec "github.com/oarkflow/securetoken/sdk/go"
)

func TestGoClientSDK_Argon2idHardened(t *testing.T) {
	serverCfg, err := opaque.GenerateServerConfig()
	if err != nil {
		t.Fatal(err)
	}
	server := opaque.NewServer(serverCfg)

	client := opaquec.NewClientWithConfig(opaquec.ClientConfig{
		Hardening:       opaquec.HardeningArgon2id,
		Argon2idMemory:  16 * 1024,
		Argon2idTime:    2,
		Argon2idThreads: 1,
	})

	password := []byte("go-client-secret-passphrase-2026")

	// 1. Registration
	regReq, regState, err := client.InitRegistration(password)
	if err != nil {
		t.Fatal(err)
	}

	regResp, err := server.CreateRegistrationResponse(regReq)
	if err != nil {
		t.Fatal(err)
	}

	record, err := client.FinishRegistration(regResp, regState)
	if err != nil {
		t.Fatal(err)
	}

	if len(record.Salt) != 16 {
		t.Fatalf("expected 16-byte salt, got %d", len(record.Salt))
	}

	// 2. Login
	loginReq, loginState, err := client.InitLogin(password)
	if err != nil {
		t.Fatal(err)
	}

	loginResp, serverState, err := server.CreateCredentialResponse(loginReq, record)
	if err != nil {
		t.Fatal(err)
	}

	clientFin, clientSessionKey, err := client.FinishLogin(loginResp, loginState)
	if err != nil {
		t.Fatal(err)
	}

	serverFin, serverSessionKey, err := server.FinishLogin(clientFin, serverState)
	if err != nil {
		t.Fatal(err)
	}

	if err := client.VerifyServerFinalization(serverFin, loginState); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(clientSessionKey, serverSessionKey) {
		t.Fatal("session keys do not match")
	}
}

func TestGoClientSDK_WrongPassword(t *testing.T) {
	serverCfg, err := opaque.GenerateServerConfig()
	if err != nil {
		t.Fatal(err)
	}
	server := opaque.NewServer(serverCfg)
	client := opaquec.NewClient()

	password := []byte("correct-password")
	wrongPassword := []byte("wrong-password-attempt")

	regReq, regState, _ := client.InitRegistration(password)
	regResp, _ := server.CreateRegistrationResponse(regReq)
	record, _ := client.FinishRegistration(regResp, regState)

	loginReq, loginState, _ := client.InitLogin(wrongPassword)
	loginResp, _, _ := server.CreateCredentialResponse(loginReq, record)

	_, _, err = client.FinishLogin(loginResp, loginState)
	if err != opaque.ErrInvalidPassword {
		t.Fatalf("expected ErrInvalidPassword, got: %v", err)
	}
}

func TestGoClientSDK_Serialization(t *testing.T) {
	client := opaquec.NewClient()
	req, _, _ := client.InitRegistration([]byte("test"))

	data, err := opaquec.MarshalJSON(req)
	if err != nil {
		t.Fatal(err)
	}

	var decoded opaquec.RegistrationRequest
	if err := opaquec.UnmarshalJSON(data, &decoded); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(req.BlindedMessage, decoded.BlindedMessage) {
		t.Fatal("serialized data does not match")
	}
}
