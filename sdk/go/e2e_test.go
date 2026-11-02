package opaquec_test

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	opaquec "github.com/oarkflow/securetoken/sdk/go"
)

type cliCommand struct {
	Action      string                          `json:"action"`
	RegRequest  *opaquec.RegistrationRequest    `json:"reg_request,omitempty"`
	RegRecord   *opaquec.RegistrationRecord     `json:"reg_record,omitempty"`
	LoginReq    *opaquec.CredentialRequest      `json:"login_req,omitempty"`
	LoginFin    *opaquec.CredentialFinalization   `json:"login_fin,omitempty"`
	ServerState string                          `json:"server_state,omitempty"`
}

type cliResponse struct {
	Success     bool                           `json:"success"`
	Error       string                         `json:"error,omitempty"`
	RegResponse *opaquec.RegistrationResponse   `json:"reg_response,omitempty"`
	LoginResp   *opaquec.CredentialResponse     `json:"login_resp,omitempty"`
	ServerState string                         `json:"server_state,omitempty"`
	ServerMAC   string                         `json:"server_mac,omitempty"`
	SessionKey  string                         `json:"session_key,omitempty"`
}

func getCrossLangServerPath() string {
	_, b, _, _ := runtime.Caller(0)
	basepath := filepath.Dir(b)
	return filepath.Join(basepath, "..", "..", "examples", "opaque_cross_lang", "main.go")
}

func TestE2E_GoClient_Against_CrossLangServer(t *testing.T) {
	serverPath := getCrossLangServerPath()
	cmd := exec.Command("go", "run", serverPath)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
	}()

	scanner := bufio.NewScanner(stdout)

	sendQuery := func(c cliCommand) (*cliResponse, error) {
		b, err := json.Marshal(c)
		if err != nil {
			return nil, err
		}
		if _, err := io.WriteString(stdin, string(b)+"\n"); err != nil {
			return nil, err
		}
		if !scanner.Scan() {
			return nil, fmt.Errorf("unexpected EOF from server: %v", scanner.Err())
		}
		line := scanner.Bytes()
		var resp cliResponse
		if err := json.Unmarshal(line, &resp); err != nil {
			return nil, fmt.Errorf("invalid json: %s: %w", string(line), err)
		}
		if !resp.Success {
			return nil, fmt.Errorf("server error: %s", resp.Error)
		}
		return &resp, nil
	}

	fmt.Println("--- Testing Go Client against OPAQUE Cross-Language Server ---")

	client := opaquec.NewClientWithConfig(opaquec.ClientConfig{
		Hardening:       opaquec.HardeningArgon2id,
		Argon2idMemory:  16 * 1024,
		Argon2idTime:    2,
		Argon2idThreads: 1,
	})

	password := []byte("correct-passphrase-go-sdk-2026")

	// 1. Registration Init
	regReq, regState, err := client.InitRegistration(password)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := sendQuery(cliCommand{Action: "register_init", RegRequest: &regReq})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("1. Server Registration Response received")

	// 2. Finish Registration
	record, err := client.FinishRegistration(*resp.RegResponse, regState)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("2. Client Envelope created (Envelope bytes: %d, Salt bytes: %d)\n", len(record.Envelope), len(record.Salt))

	// 3. Login Init
	loginReq, loginState, err := client.InitLogin(password)
	if err != nil {
		t.Fatal(err)
	}

	resp, err = sendQuery(cliCommand{Action: "login_init", LoginReq: &loginReq, RegRecord: &record})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("3. Server Credential Response received")
	serverStateStr := resp.ServerState

	// 4. Finish Login
	clientFin, clientSessionKey, err := client.FinishLogin(*resp.LoginResp, loginState)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("4. Client Envelope decrypted & 3DH session key computed")

	// 5. Send login_finish to Server
	resp, err = sendQuery(cliCommand{Action: "login_finish", LoginFin: &clientFin, ServerState: serverStateStr})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("5. Server verified client authentication tag")

	// 6. Verify Server Tag
	serverMacBytes, err := base64.StdEncoding.DecodeString(resp.ServerMAC)
	if err != nil {
		t.Fatal(err)
	}
	serverFin := opaquec.CredentialFinalizationResponse{ServerMAC: serverMacBytes}
	if err := client.VerifyServerFinalization(serverFin, loginState); err != nil {
		t.Fatal(err)
	}
	fmt.Println("6. Client verified server authentication tag (Mutual Auth OK!)")

	serverSessionKey, err := base64.StdEncoding.DecodeString(resp.SessionKey)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(clientSessionKey, serverSessionKey) {
		t.Fatalf("Session keys mismatch! Client: %x, Server: %x", clientSessionKey, serverSessionKey)
	}
	fmt.Printf("7. Shared Session Keys MATCH EXACTLY: %s\n", hex.EncodeToString(clientSessionKey))

	// 8. Test Wrong Password
	fmt.Println("8. Testing Wrong Password Handling...")
	wrongLoginReq, wrongLoginState, err := client.InitLogin([]byte("this-is-a-wrong-password"))
	if err != nil {
		t.Fatal(err)
	}

	wrongResp, err := sendQuery(cliCommand{Action: "login_init", LoginReq: &wrongLoginReq, RegRecord: &record})
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = client.FinishLogin(*wrongResp.LoginResp, wrongLoginState)
	if err == nil {
		t.Fatal("expected failure on wrong password, but got success")
	}
	fmt.Println("9. Client correctly rejected wrong password locally:", err)
	fmt.Println("--- Go Client E2E: ALL TESTS PASSED ---")
}
