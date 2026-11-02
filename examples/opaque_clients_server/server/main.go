package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/oarkflow/securetoken/pkg/opaque"
)

// RequestEnvelope represents a unified client request (for both HTTP and IPC).
type RequestEnvelope struct {
	Action     string                         `json:"action"`
	Username   string                         `json:"username,omitempty"`
	SessionID  string                         `json:"session_id,omitempty"`
	RegRequest *opaque.RegistrationRequest    `json:"reg_request,omitempty"`
	RegRecord  *opaque.RegistrationRecord     `json:"reg_record,omitempty"`
	LoginReq   *opaque.CredentialRequest      `json:"login_req,omitempty"`
	LoginFin   *opaque.CredentialFinalization `json:"login_fin,omitempty"`
}

// ResponseEnvelope represents a unified server response.
type ResponseEnvelope struct {
	Success     bool                                   `json:"success"`
	Error       string                                 `json:"error,omitempty"`
	Message     string                                 `json:"message,omitempty"`
	SessionID   string                                 `json:"session_id,omitempty"`
	RegResponse *opaque.RegistrationResponse           `json:"reg_response,omitempty"`
	LoginResp   *opaque.CredentialResponse             `json:"login_resp,omitempty"`
	ServerFin   *opaque.CredentialFinalizationResponse `json:"server_fin,omitempty"`
	SessionKey  string                                 `json:"session_key,omitempty"` // Base64 encoded for verification in demo
}

// ServerState represents the OPAQUE server instance with in-memory stores.
type ServerState struct {
	mu       sync.RWMutex
	server   *opaque.Server
	users    map[string]opaque.RegistrationRecord
	sessions map[string]*opaque.ServerLoginState
}

func newServerState() (*ServerState, error) {
	cfg, err := opaque.GenerateServerConfig()
	if err != nil {
		return nil, err
	}
	return &ServerState{
		server:   opaque.NewServer(cfg),
		users:    make(map[string]opaque.RegistrationRecord),
		sessions: make(map[string]*opaque.ServerLoginState),
	}, nil
}

func (s *ServerState) Handle(req RequestEnvelope) ResponseEnvelope {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch req.Action {
	case "register_init":
		if req.RegRequest == nil {
			return ResponseEnvelope{Success: false, Error: "missing reg_request"}
		}
		resp, err := s.server.CreateRegistrationResponse(*req.RegRequest)
		if err != nil {
			return ResponseEnvelope{Success: false, Error: err.Error()}
		}
		return ResponseEnvelope{
			Success:     true,
			RegResponse: &resp,
			Message:     "registration response created",
		}

	case "register_finish":
		if req.Username == "" || req.RegRecord == nil {
			return ResponseEnvelope{Success: false, Error: "missing username or reg_record"}
		}
		s.users[req.Username] = *req.RegRecord
		return ResponseEnvelope{
			Success: true,
			Message: fmt.Sprintf("user %q registered successfully (envelope stored)", req.Username),
		}

	case "login_init":
		if req.Username == "" || req.LoginReq == nil {
			return ResponseEnvelope{Success: false, Error: "missing username or login_req"}
		}
		record, exists := s.users[req.Username]
		if !exists {
			return ResponseEnvelope{Success: false, Error: fmt.Sprintf("user %q not found", req.Username)}
		}

		resp, loginState, err := s.server.CreateCredentialResponse(*req.LoginReq, record)
		if err != nil {
			return ResponseEnvelope{Success: false, Error: err.Error()}
		}

		sessionIDBytes := make([]byte, 16)
		if _, err := io.ReadFull(rand.Reader, sessionIDBytes); err != nil {
			return ResponseEnvelope{Success: false, Error: err.Error()}
		}
		sessionID := hex.EncodeToString(sessionIDBytes)
		s.sessions[sessionID] = loginState

		return ResponseEnvelope{
			Success:   true,
			SessionID: sessionID,
			LoginResp: &resp,
			Message:   "credential response created",
		}

	case "login_finish":
		if req.SessionID == "" || req.LoginFin == nil {
			return ResponseEnvelope{Success: false, Error: "missing session_id or login_fin"}
		}
		loginState, exists := s.sessions[req.SessionID]
		if !exists {
			return ResponseEnvelope{Success: false, Error: "session not found or expired"}
		}
		delete(s.sessions, req.SessionID) // One-time use

		serverFin, sessionKey, err := s.server.FinishLogin(*req.LoginFin, loginState)
		if err != nil {
			return ResponseEnvelope{Success: false, Error: fmt.Sprintf("authentication failed: %v", err)}
		}

		return ResponseEnvelope{
			Success:    true,
			ServerFin:  &serverFin,
			SessionKey: base64.StdEncoding.EncodeToString(sessionKey),
			Message:    "login successful and mutually authenticated",
		}

	default:
		return ResponseEnvelope{Success: false, Error: fmt.Sprintf("unknown action: %s", req.Action)}
	}
}

func main() {
	httpAddr := flag.String("http", "", "HTTP listen address (e.g. :8080). If empty, runs in stdio IPC mode.")
	flag.Parse()

	state, err := newServerState()
	if err != nil {
		log.Fatalf("failed to initialize OPAQUE server: %v", err)
	}

	if *httpAddr != "" {
		// Run HTTP REST server
		mux := http.NewServeMux()

		makeHTTPHandler := func(action string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
					return
				}
				var req RequestEnvelope
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(ResponseEnvelope{Success: false, Error: err.Error()})
					return
				}
				req.Action = action
				resp := state.Handle(req)
				w.Header().Set("Content-Type", "application/json")
				if !resp.Success {
					w.WriteHeader(http.StatusUnauthorized)
				}
				_ = json.NewEncoder(w).Encode(resp)
			}
		}

		mux.HandleFunc("/api/register/init", makeHTTPHandler("register_init"))
		mux.HandleFunc("/api/register/finish", makeHTTPHandler("register_finish"))
		mux.HandleFunc("/api/login/init", makeHTTPHandler("login_init"))
		mux.HandleFunc("/api/login/finish", makeHTTPHandler("login_finish"))
		mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
			state.mu.RLock()
			count := len(state.users)
			state.mu.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "users": count})
		})

		log.Printf("OPAQUE Auth HTTP Server listening on %s", *httpAddr)
		if err := http.ListenAndServe(*httpAddr, mux); err != nil {
			log.Fatalf("server error: %v", err)
		}
	} else {
		// Run stdio line-delimited JSON IPC mode
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}

			var req RequestEnvelope
			if err := json.Unmarshal(line, &req); err != nil {
				out, _ := json.Marshal(ResponseEnvelope{Success: false, Error: "invalid json: " + err.Error()})
				fmt.Println(string(out))
				continue
			}

			resp := state.Handle(req)
			out, _ := json.Marshal(resp)
			fmt.Println(string(out))
		}
	}
}
