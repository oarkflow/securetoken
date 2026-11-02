package opaque

import (
	"crypto/elliptic"
	"errors"
	"math/big"
)

var (
	ErrMalformedMessage = errors.New("opaque: malformed protocol message")
)

// RegistrationRequest is sent by the client to initiate registration.
type RegistrationRequest struct {
	BlindedMessage []byte `json:"blinded_message"` // Compressed or uncompressed point alpha
}

// RegistrationResponse is sent by the server with evaluated point and server public key.
type RegistrationResponse struct {
	EvaluatedMessage []byte `json:"evaluated_message"` // Evaluated point beta
	ServerPublicKey  []byte `json:"server_public_key"`  // Server static public key
}

// RegistrationRecord is the credential record stored by the server for a registered user.
// Notice that the server NEVER stores the password or password hash!
type RegistrationRecord struct {
	ClientPublicKey []byte `json:"client_public_key"` // Client static public key
	MaskingKey      []byte `json:"masking_key"`       // Masking key
	Envelope        []byte `json:"envelope"`          // Authenticated ciphertext: Nonce + Ciphertext + Tag
	Salt            []byte `json:"salt,omitempty"`    // Optional client-side stretching salt (e.g. for Argon2id)
}

// CredentialRequest is sent by the client to initiate login.
type CredentialRequest struct {
	BlindedMessage             []byte `json:"blinded_message"`              // Blinded point alpha
	ClientEphemeralPublicKey   []byte `json:"client_ephemeral_public_key"`  // Client ephemeral public key (for 3DH)
}

// CredentialResponse is sent by the server during login.
type CredentialResponse struct {
	EvaluatedMessage           []byte `json:"evaluated_message"`            // Evaluated point beta
	ServerEphemeralPublicKey   []byte `json:"server_ephemeral_public_key"`  // Server ephemeral public key (for 3DH)
	ServerPublicKey            []byte `json:"server_public_key"`            // Server static public key
	Envelope                   []byte `json:"envelope"`                     // Stored user envelope
	Salt                       []byte `json:"salt,omitempty"`                // Optional client-side stretching salt
}

// CredentialFinalization is sent by the client to prove ownership of the envelope and authenticate to the server.
type CredentialFinalization struct {
	ClientMAC []byte `json:"client_mac"` // Client MAC over transcript
}

// CredentialFinalizationResponse is returned by the server to mutually authenticate to the client.
type CredentialFinalizationResponse struct {
	ServerMAC []byte `json:"server_mac"` // Server MAC over transcript
}

// marshalPoint encodes an elliptic curve point into uncompressed SEC1 bytes (65 bytes for P-256).
func marshalPoint(x, y *big.Int) []byte {
	return elliptic.Marshal(elliptic.P256(), x, y)
}

// unmarshalPoint decodes uncompressed SEC1 bytes into an elliptic curve point.
func unmarshalPoint(b []byte) (*big.Int, *big.Int, error) {
	x, y := elliptic.Unmarshal(elliptic.P256(), b)
	if x == nil || y == nil {
		return nil, nil, ErrMalformedMessage
	}
	if !elliptic.P256().IsOnCurve(x, y) {
		return nil, nil, ErrInvalidPoint
	}
	return x, y, nil
}
