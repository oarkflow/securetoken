package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	opaquec "github.com/oarkflow/securetoken/sdk/go"
)

type RequestEnvelope struct {
	Action     string                          `json:"action"`
	Username   string                          `json:"username,omitempty"`
	SessionID  string                          `json:"session_id,omitempty"`
	RegRequest *opaquec.RegistrationRequest    `json:"reg_request,omitempty"`
	RegRecord  *opaquec.RegistrationRecord     `json:"reg_record,omitempty"`
	LoginReq   *opaquec.CredentialRequest      `json:"login_req,omitempty"`
	LoginFin   *opaquec.CredentialFinalization `json:"login_fin,omitempty"`
}

type ResponseEnvelope struct {
	Success     bool                                    `json:"success"`
	Error       string                                  `json:"error,omitempty"`
	Message     string                                  `json:"message,omitempty"`
	SessionID   string                                  `json:"session_id,omitempty"`
	RegResponse *opaquec.RegistrationResponse           `json:"reg_response,omitempty"`
	LoginResp   *opaquec.CredentialResponse             `json:"login_resp,omitempty"`
	ServerFin   *opaquec.CredentialFinalizationResponse `json:"server_fin,omitempty"`
	SessionKey  string                                  `json:"session_key,omitempty"`
}

type Transport interface {
	Send(req RequestEnvelope) (*ResponseEnvelope, error)
	Close() error
}

type httpTransport struct {
	baseURL string
	client  *http.Client
}

func (h *httpTransport) Send(req RequestEnvelope) (*ResponseEnvelope, error) {
	url := fmt.Sprintf("%s/api/%s", strings.TrimRight(h.baseURL, "/"), strings.ReplaceAll(req.Action, "_", "/"))
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	resp, err := h.client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var res ResponseEnvelope
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (h *httpTransport) Close() error { return nil }

type ipcTransport struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Scanner
}

func newIPCTransport() (*ipcTransport, error) {
	_, b, _, _ := runtime.Caller(0)
	serverPath := filepath.Join(filepath.Dir(b), "..", "server", "main.go")
	cmd := exec.Command("go", "run", serverPath)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &ipcTransport{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewScanner(stdoutPipe),
	}, nil
}

func (ipc *ipcTransport) Send(req RequestEnvelope) (*ResponseEnvelope, error) {
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(ipc.stdin, string(data)+"\n"); err != nil {
		return nil, err
	}
	if !ipc.stdout.Scan() {
		return nil, fmt.Errorf("server closed pipe: %v", ipc.stdout.Err())
	}
	var res ResponseEnvelope
	if err := json.Unmarshal(ipc.stdout.Bytes(), &res); err != nil {
		return nil, fmt.Errorf("invalid json: %s: %w", ipc.stdout.Text(), err)
	}
	return &res, nil
}

func (ipc *ipcTransport) Close() error {
	_ = ipc.stdin.Close()
	return ipc.cmd.Process.Kill()
}

func main() {
	fmt.Println("==================================================")
	fmt.Println("       OPAQUE Go Client Demo (RFC 9870)           ")
	fmt.Println("==================================================")

	var transport Transport
	var err error
	if serverURL := os.Getenv("OPAQUE_SERVER_URL"); serverURL != "" {
		fmt.Printf("Using HTTP Transport: %s\n", serverURL)
		transport = &httpTransport{baseURL: serverURL, client: &http.Client{}}
	} else {
		fmt.Println("Using IPC Transport (Go Subprocess Pipe)")
		transport, err = newIPCTransport()
		if err != nil {
			panic(err)
		}
	}
	defer transport.Close()

	// Configure client with Argon2id hardening (RFC 9870 §4.4)
	client := opaquec.NewClientWithConfig(opaquec.ClientConfig{
		Hardening:       opaquec.HardeningArgon2id,
		Argon2idMemory:  16 * 1024, // 16 MB client-side
		Argon2idTime:    2,
		Argon2idThreads: 1,
	})

	username := "alice_go"
	password := []byte("correct-passphrase-go-client-2026")

	// 1. Registration
	fmt.Println("\n--- [Step 1: User Registration] ---")
	regReq, regState, err := client.InitRegistration(password)
	if err != nil {
		panic(err)
	}
	fmt.Println("-> Client generated blinded password point α")

	res, err := transport.Send(RequestEnvelope{
		Action:     "register_init",
		Username:   username,
		RegRequest: &regReq,
	})
	if err != nil || !res.Success {
		panic(fmt.Sprintf("register_init failed: err=%v, res=%+v", err, res))
	}
	fmt.Println("<- Server returned evaluated point β and server public key")

	record, err := client.FinishRegistration(*res.RegResponse, regState)
	if err != nil {
		panic(err)
	}
	fmt.Printf("-> Client derived envelope (%d bytes) & Argon2id salt (%d bytes)\n", len(record.Envelope), len(record.Salt))

	res, err = transport.Send(RequestEnvelope{
		Action:    "register_finish",
		Username:  username,
		RegRecord: &record,
	})
	if err != nil || !res.Success {
		panic(fmt.Sprintf("register_finish failed: err=%v, res=%+v", err, res))
	}
	fmt.Printf("<- Server: %s\n", res.Message)

	// 2. Login
	fmt.Println("\n--- [Step 2: User Login & Mutual Authentication] ---")
	loginReq, loginState, err := client.InitLogin(password)
	if err != nil {
		panic(err)
	}
	fmt.Println("-> Client sent blinded login request and ephemeral public key")

	res, err = transport.Send(RequestEnvelope{
		Action:   "login_init",
		Username: username,
		LoginReq: &loginReq,
	})
	if err != nil || !res.Success {
		panic(fmt.Sprintf("login_init failed: err=%v, res=%+v", err, res))
	}
	sessionID := res.SessionID
	fmt.Printf("<- Server returned user envelope & initiated 3DH (SessionID: %s)\n", sessionID[:8]+"...")

	clientFin, clientSessionKey, err := client.FinishLogin(*res.LoginResp, loginState)
	if err != nil {
		panic(err)
	}
	fmt.Println("-> Client unlocked envelope, derived 3DH session key, and generated client MAC")

	res, err = transport.Send(RequestEnvelope{
		Action:    "login_finish",
		SessionID: sessionID,
		LoginFin:  &clientFin,
	})
	if err != nil || !res.Success {
		panic(fmt.Sprintf("login_finish failed: err=%v, res=%+v", err, res))
	}
	fmt.Println("<- Server verified client MAC and returned server MAC")

	if err := client.VerifyServerFinalization(*res.ServerFin, loginState); err != nil {
		panic(fmt.Sprintf("server authentication failed: %v", err))
	}
	fmt.Println("✔ Client successfully verified server authentication tag (Mutual Auth OK!)")

	serverKeyBytes, _ := base64.StdEncoding.DecodeString(res.SessionKey)
	if !bytes.Equal(clientSessionKey, serverKeyBytes) {
		panic("Session keys do not match!")
	}
	fmt.Printf("✔ Shared Session Key matches: %s\n", hex.EncodeToString(clientSessionKey))

	// 3. Negative Security Test: Wrong Password Rejection
	fmt.Println("\n--- [Step 3: Security Test: Wrong Password Rejection] ---")
	wrongPassword := []byte("incorrect-passphrase-attempt")
	wrongReq, wrongState, _ := client.InitLogin(wrongPassword)

	res, err = transport.Send(RequestEnvelope{
		Action:   "login_init",
		Username: username,
		LoginReq: &wrongReq,
	})
	if err != nil || !res.Success {
		panic("login_init for wrong password failed")
	}

	_, _, err = client.FinishLogin(*res.LoginResp, wrongState)
	if err == nil {
		panic("Security vulnerability: login succeeded with wrong password!")
	}
	fmt.Printf("✔ Client locally rejected wrong password without leaking to server: %v\n", err)

	fmt.Println("\n==================================================")
	fmt.Println("      ALL GO CLIENT CHECKS PASSED SUCCESSFULLY    ")
	fmt.Println("==================================================")
}
