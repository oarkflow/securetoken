package opaque

import (
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"math/big"

	"golang.org/x/crypto/hkdf"
)

var (
	ErrAuthenticationFailed       = errors.New("opaque: client authentication failed")
	ErrServerAuthenticationFailed = errors.New("opaque: server authentication failed")
	ErrInvalidPassword            = errors.New("opaque: invalid password (envelope decryption failed)")
	ErrServerPublicKeyMismatch    = errors.New("opaque: server public key mismatch")
)

// ServerConfig stores the static keys required for the OPAQUE server.
type ServerConfig struct {
	OPRFKey          *big.Int          // Secret OPRF scalar (k)
	StaticPrivateKey *ecdh.PrivateKey  // Server static private key
	StaticPublicKey  *ecdh.PublicKey   // Server static public key
}

// GenerateServerConfig generates a new set of random static keys for the OPAQUE server.
func GenerateServerConfig() (*ServerConfig, error) {
	curve := elliptic.P256()
	params := curve.Params()

	var oprfKey *big.Int
	var err error
	for {
		oprfKey, err = rand.Int(rand.Reader, params.N)
		if err != nil {
			return nil, err
		}
		if oprfKey.Sign() > 0 {
			break
		}
	}

	privKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	return &ServerConfig{
		OPRFKey:          oprfKey,
		StaticPrivateKey: privKey,
		StaticPublicKey:  privKey.PublicKey(),
	}, nil
}

// Server handles OPAQUE registration and authentication flows.
type Server struct {
	cfg *ServerConfig
}

// NewServer creates a new OPAQUE Server instance.
func NewServer(cfg *ServerConfig) *Server {
	return &Server{cfg: cfg}
}

// CreateRegistrationResponse evaluates the OPRF on the client's blinded point and returns the evaluated point
// along with the server's static public key.
func (s *Server) CreateRegistrationResponse(req RegistrationRequest) (RegistrationResponse, error) {
	alphaX, alphaY, err := unmarshalPoint(req.BlindedMessage)
	if err != nil {
		return RegistrationResponse{}, err
	}

	betaX, betaY, err := evaluate(alphaX, alphaY, s.cfg.OPRFKey)
	if err != nil {
		return RegistrationResponse{}, err
	}

	return RegistrationResponse{
		EvaluatedMessage: marshalPoint(betaX, betaY),
		ServerPublicKey:  s.cfg.StaticPublicKey.Bytes(),
	}, nil
}

// ServerLoginState holds ephemeral session state between login request and finalization.
type ServerLoginState struct {
	SessionKey      []byte
	ClientMacKey    [32]byte
	ServerMacKey    [32]byte
	ClientEphemPub  []byte
	ServerEphemPub  []byte
}

// CreateCredentialResponse processes the client's login request, evaluates the OPRF,
// initiates the 3DH key exchange with an ephemeral key pair, and returns the response.
func (s *Server) CreateCredentialResponse(req CredentialRequest, record RegistrationRecord) (CredentialResponse, *ServerLoginState, error) {
	alphaX, alphaY, err := unmarshalPoint(req.BlindedMessage)
	if err != nil {
		return CredentialResponse{}, nil, err
	}

	betaX, betaY, err := evaluate(alphaX, alphaY, s.cfg.OPRFKey)
	if err != nil {
		return CredentialResponse{}, nil, err
	}

	clientEphemPub, err := ecdh.P256().NewPublicKey(req.ClientEphemeralPublicKey)
	if err != nil {
		return CredentialResponse{}, nil, err
	}

	clientStaticPub, err := ecdh.P256().NewPublicKey(record.ClientPublicKey)
	if err != nil {
		return CredentialResponse{}, nil, err
	}

	// Generate server ephemeral key pair
	serverEphemPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return CredentialResponse{}, nil, err
	}
	serverEphemPub := serverEphemPriv.PublicKey()

	// 3DH shared secrets:
	// 1. ServerEphem x ClientEphem
	// 2. ServerStatic x ClientEphem
	// 3. ServerEphem x ClientStatic
	ss1, err := serverEphemPriv.ECDH(clientEphemPub)
	if err != nil {
		return CredentialResponse{}, nil, err
	}
	ss2, err := s.cfg.StaticPrivateKey.ECDH(clientEphemPub)
	if err != nil {
		return CredentialResponse{}, nil, err
	}
	ss3, err := serverEphemPriv.ECDH(clientStaticPub)
	if err != nil {
		return CredentialResponse{}, nil, err
	}

	ikm := make([]byte, 0, len(ss1)+len(ss2)+len(ss3))
	ikm = append(ikm, ss1...)
	ikm = append(ikm, ss2...)
	ikm = append(ikm, ss3...)

	kdf := hkdf.New(sha256.New, ikm, nil, []byte("OPAQUE-3DH-SESSION-DERIVATION-v1"))
	sessionKey := make([]byte, 32)
	var clientMacKey, serverMacKey [32]byte

	if _, err := io.ReadFull(kdf, sessionKey); err != nil {
		return CredentialResponse{}, nil, err
	}
	if _, err := io.ReadFull(kdf, clientMacKey[:]); err != nil {
		return CredentialResponse{}, nil, err
	}
	if _, err := io.ReadFull(kdf, serverMacKey[:]); err != nil {
		return CredentialResponse{}, nil, err
	}

	state := &ServerLoginState{
		SessionKey:     sessionKey,
		ClientMacKey:   clientMacKey,
		ServerMacKey:   serverMacKey,
		ClientEphemPub: req.ClientEphemeralPublicKey,
		ServerEphemPub: serverEphemPub.Bytes(),
	}

	resp := CredentialResponse{
		EvaluatedMessage:         marshalPoint(betaX, betaY),
		ServerEphemeralPublicKey: serverEphemPub.Bytes(),
		ServerPublicKey:          s.cfg.StaticPublicKey.Bytes(),
		Envelope:                 record.Envelope,
		Salt:                     record.Salt,
	}

	return resp, state, nil
}

// FinishLogin verifies the client's authentication tag over the transcript and produces the server's tag.
// Upon success, it returns the finalization response and the mutually authenticated session key.
func (s *Server) FinishLogin(req CredentialFinalization, state *ServerLoginState) (CredentialFinalizationResponse, []byte, error) {
	// Compute expected client MAC
	mac := hmac.New(sha256.New, state.ClientMacKey[:])
	mac.Write([]byte("OPAQUE-TRANSCRIPT-CLIENT-AUTH-v1"))
	mac.Write(state.ClientEphemPub)
	mac.Write(state.ServerEphemPub)
	expectedClientTag := mac.Sum(nil)

	if subtle.ConstantTimeCompare(req.ClientMAC, expectedClientTag) != 1 {
		return CredentialFinalizationResponse{}, nil, ErrAuthenticationFailed
	}

	// Compute server MAC for mutual authentication
	sMac := hmac.New(sha256.New, state.ServerMacKey[:])
	sMac.Write([]byte("OPAQUE-TRANSCRIPT-SERVER-AUTH-v1"))
	sMac.Write(state.ServerEphemPub)
	sMac.Write(state.ClientEphemPub)
	serverTag := sMac.Sum(nil)

	return CredentialFinalizationResponse{ServerMAC: serverTag}, state.SessionKey, nil
}

