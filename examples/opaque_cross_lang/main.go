package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/oarkflow/securetoken/pkg/opaque"
)

type CLICommand struct {
	Action string `json:"action"`

	RegRequest  *opaque.RegistrationRequest   `json:"reg_request,omitempty"`
	RegRecord   *opaque.RegistrationRecord    `json:"reg_record,omitempty"`
	LoginReq    *opaque.CredentialRequest     `json:"login_req,omitempty"`
	LoginFin    *opaque.CredentialFinalization `json:"login_fin,omitempty"`
	ServerState string                        `json:"server_state,omitempty"`
}

type SerializedState struct {
	SessionKey     string `json:"session_key"`
	ClientMacKey   string `json:"client_mac_key"`
	ServerMacKey   string `json:"server_mac_key"`
	ClientEphemPub string `json:"client_ephem_pub"`
	ServerEphemPub string `json:"server_ephem_pub"`
}

type CLIResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`

	RegResponse *opaque.RegistrationResponse `json:"reg_response,omitempty"`
	LoginResp   *opaque.CredentialResponse   `json:"login_resp,omitempty"`
	ServerState string                       `json:"server_state,omitempty"`

	ServerMAC  string `json:"server_mac,omitempty"`
	SessionKey string `json:"session_key,omitempty"`
}

func main() {
	cfg, err := opaque.GenerateServerConfig()
	if err != nil {
		panic(err)
	}
	server := opaque.NewServer(cfg)

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var cmd CLICommand
		if err := json.Unmarshal(line, &cmd); err != nil {
			outputError(err.Error())
			continue
		}

		switch cmd.Action {
		case "register_init":
			if cmd.RegRequest == nil {
				outputError("missing reg_request")
				continue
			}
			resp, err := server.CreateRegistrationResponse(*cmd.RegRequest)
			if err != nil {
				outputError(err.Error())
				continue
			}
			outputSuccess(CLIResponse{Success: true, RegResponse: &resp})

		case "login_init":
			if cmd.LoginReq == nil || cmd.RegRecord == nil {
				outputError("missing login_req or reg_record")
				continue
			}
			resp, state, err := server.CreateCredentialResponse(*cmd.LoginReq, *cmd.RegRecord)
			if err != nil {
				outputError(err.Error())
				continue
			}

			serState := SerializedState{
				SessionKey:     base64.StdEncoding.EncodeToString(state.SessionKey),
				ClientMacKey:   base64.StdEncoding.EncodeToString(state.ClientMacKey[:]),
				ServerMacKey:   base64.StdEncoding.EncodeToString(state.ServerMacKey[:]),
				ClientEphemPub: base64.StdEncoding.EncodeToString(state.ClientEphemPub),
				ServerEphemPub: base64.StdEncoding.EncodeToString(state.ServerEphemPub),
			}
			stateBytes, _ := json.Marshal(serState)

			outputSuccess(CLIResponse{
				Success:     true,
				LoginResp:   &resp,
				ServerState: base64.StdEncoding.EncodeToString(stateBytes),
			})

		case "login_finish":
			if cmd.LoginFin == nil || cmd.ServerState == "" {
				outputError("missing login_fin or server_state")
				continue
			}

			stateBytes, err := base64.StdEncoding.DecodeString(cmd.ServerState)
			if err != nil {
				outputError(err.Error())
				continue
			}

			var serState SerializedState
			if err := json.Unmarshal(stateBytes, &serState); err != nil {
				outputError(err.Error())
				continue
			}

			sessKey, _ := base64.StdEncoding.DecodeString(serState.SessionKey)
			cMacKey, _ := base64.StdEncoding.DecodeString(serState.ClientMacKey)
			sMacKey, _ := base64.StdEncoding.DecodeString(serState.ServerMacKey)
			cEphem, _ := base64.StdEncoding.DecodeString(serState.ClientEphemPub)
			sEphem, _ := base64.StdEncoding.DecodeString(serState.ServerEphemPub)

			var cKeyArr, sKeyArr [32]byte
			copy(cKeyArr[:], cMacKey)
			copy(sKeyArr[:], sMacKey)

			state := &opaque.ServerLoginState{
				SessionKey:     sessKey,
				ClientMacKey:   cKeyArr,
				ServerMacKey:   sKeyArr,
				ClientEphemPub: cEphem,
				ServerEphemPub: sEphem,
			}

			resp, sessionKey, err := server.FinishLogin(*cmd.LoginFin, state)
			if err != nil {
				outputError(err.Error())
				continue
			}

			outputSuccess(CLIResponse{
				Success:    true,
				ServerMAC:  base64.StdEncoding.EncodeToString(resp.ServerMAC),
				SessionKey: base64.StdEncoding.EncodeToString(sessionKey),
			})

		default:
			outputError("unknown action: " + cmd.Action)
		}
	}
}

func outputError(msg string) {
	b, _ := json.Marshal(CLIResponse{Success: false, Error: msg})
	fmt.Println(string(b))
}

func outputSuccess(resp CLIResponse) {
	b, _ := json.Marshal(resp)
	fmt.Println(string(b))
}
