package opaque

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"io"
	"math/big"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// HardeningMode defines the client-side key stretching mode.
type HardeningMode int

const (
	// HardeningNone uses raw OPAQUE with HKDF key derivation.
	HardeningNone HardeningMode = iota

	// HardeningArgon2id applies Argon2id key stretching to the OPRF output on the client
	// (as recommended in RFC 9870 §4.4). This ensures that even if an attacker compromises
	// both the database AND the server's private OPRF key, offline brute-force cracking
	// remains memory-hard and economically infeasible.
	HardeningArgon2id
)

// ClientConfig configures the OPAQUE client.
type ClientConfig struct {
	Hardening       HardeningMode
	Argon2idMemory  uint32 // in KiB (default: 64*1024 = 64 MB)
	Argon2idTime    uint32 // iterations (default: 3)
	Argon2idThreads uint8  // threads (default: 1)
}

// DefaultClientConfig returns the recommended client configuration:
// Client-side Argon2id stretching with OWASP memory recommendations (64 MB, 3 passes, 1 thread).
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Hardening:       HardeningArgon2id,
		Argon2idMemory:  64 * 1024,
		Argon2idTime:    3,
		Argon2idThreads: 1,
	}
}

// Client handles OPAQUE operations on the user side.
type Client struct {
	cfg ClientConfig
}

// NewClient creates a new OPAQUE client with default Argon2id client-side hardening.
func NewClient() *Client {
	return NewClientWithConfig(DefaultClientConfig())
}

// NewClientWithConfig creates a new OPAQUE client with a custom configuration.
func NewClientWithConfig(cfg ClientConfig) *Client {
	if cfg.Hardening == HardeningArgon2id {
		if cfg.Argon2idMemory == 0 {
			cfg.Argon2idMemory = 64 * 1024
		}
		if cfg.Argon2idTime == 0 {
			cfg.Argon2idTime = 3
		}
		if cfg.Argon2idThreads == 0 {
			cfg.Argon2idThreads = 1
		}
	}
	return &Client{cfg: cfg}
}

// ClientRegistrationState stores the blinding scalar and password during registration.
type ClientRegistrationState struct {
	password []byte
	r        *big.Int
}

// InitRegistration begins user registration by blinding the password.
func (c *Client) InitRegistration(password []byte) (RegistrationRequest, *ClientRegistrationState, error) {
	bx, by, r, err := blind(password)
	if err != nil {
		return RegistrationRequest{}, nil, err
	}

	state := &ClientRegistrationState{
		password: password,
		r:        r,
	}

	req := RegistrationRequest{
		BlindedMessage: marshalPoint(bx, by),
	}
	return req, state, nil
}

// FinishRegistration unblinds the server's evaluation, applies client-side Argon2id key stretching,
// generates the client static key pair, encrypts the envelope, and returns the RegistrationRecord.
func (c *Client) FinishRegistration(resp RegistrationResponse, state *ClientRegistrationState) (RegistrationRecord, error) {
	betaX, betaY, err := unmarshalPoint(resp.EvaluatedMessage)
	if err != nil {
		return RegistrationRecord{}, err
	}

	serverStaticPub, err := ecdh.P256().NewPublicKey(resp.ServerPublicKey)
	if err != nil {
		return RegistrationRecord{}, err
	}

	nx, ny, err := unblind(betaX, betaY, state.r)
	if err != nil {
		return RegistrationRecord{}, err
	}

	oprfOutput := finalizeOPRF(state.password, nx, ny)

	var salt []byte
	intermediateKey := oprfOutput

	// Apply client-side Argon2id key stretching if enabled
	if c.cfg.Hardening == HardeningArgon2id {
		salt = make([]byte, 16)
		if _, err := io.ReadFull(rand.Reader, salt); err != nil {
			return RegistrationRecord{}, err
		}
		intermediateKey = argon2.IDKey(oprfOutput, salt, c.cfg.Argon2idTime, c.cfg.Argon2idMemory, c.cfg.Argon2idThreads, 32)
	}

	_, envelopeKey, maskingKey, err := deriveKeysFromOPRF(intermediateKey)
	if err != nil {
		return RegistrationRecord{}, err
	}

	clientStaticPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return RegistrationRecord{}, err
	}
	clientStaticPub := clientStaticPriv.PublicKey()

	// Envelope: Nonce + Authenticated ciphertext containing client static private key (32 bytes) + server public key (65 bytes)
	aead, err := chacha20poly1305.New(envelopeKey[:])
	if err != nil {
		return RegistrationRecord{}, err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return RegistrationRecord{}, err
	}

	plaintext := make([]byte, 0, len(clientStaticPriv.Bytes())+len(serverStaticPub.Bytes()))
	plaintext = append(plaintext, clientStaticPriv.Bytes()...)
	plaintext = append(plaintext, serverStaticPub.Bytes()...)

	ciphertext := aead.Seal(nil, nonce, plaintext, nil)
	envelopeWithNonce := append(nonce, ciphertext...)

	return RegistrationRecord{
		ClientPublicKey: clientStaticPub.Bytes(),
		MaskingKey:      maskingKey[:],
		Envelope:        envelopeWithNonce,
		Salt:            salt,
	}, nil
}

// ClientLoginState stores the ephemeral session state during login.
type ClientLoginState struct {
	password        []byte
	r               *big.Int
	clientEphemPriv *ecdh.PrivateKey
	clientEphemPub  []byte
	serverEphemPub  []byte
	serverMacKey    [32]byte
	sessionKey      []byte
}

// InitLogin begins the login flow by blinding the password and generating a fresh ephemeral key pair for 3DH.
func (c *Client) InitLogin(password []byte) (CredentialRequest, *ClientLoginState, error) {
	bx, by, r, err := blind(password)
	if err != nil {
		return CredentialRequest{}, nil, err
	}

	clientEphemPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return CredentialRequest{}, nil, err
	}
	clientEphemPub := clientEphemPriv.PublicKey().Bytes()

	state := &ClientLoginState{
		password:        password,
		r:               r,
		clientEphemPriv: clientEphemPriv,
		clientEphemPub:  clientEphemPub,
	}

	req := CredentialRequest{
		BlindedMessage:           marshalPoint(bx, by),
		ClientEphemeralPublicKey: clientEphemPub,
	}
	return req, state, nil
}

// FinishLogin processes the server's credential response:
// 1. Unblinds the evaluated OPRF point.
// 2. Applies client-side Argon2id key stretching using the salt returned by the server.
// 3. Derives the envelope key and attempts to decrypt the envelope.
//    (If the password was wrong, envelope decryption fails with ErrInvalidPassword).
// 4. Completes 3DH key exchange with server ephemeral and static keys.
// 5. Returns the CredentialFinalization message and the established shared SessionKey.
func (c *Client) FinishLogin(resp CredentialResponse, state *ClientLoginState) (CredentialFinalization, []byte, error) {
	betaX, betaY, err := unmarshalPoint(resp.EvaluatedMessage)
	if err != nil {
		return CredentialFinalization{}, nil, err
	}

	nx, ny, err := unblind(betaX, betaY, state.r)
	if err != nil {
		return CredentialFinalization{}, nil, err
	}

	oprfOutput := finalizeOPRF(state.password, nx, ny)

	intermediateKey := oprfOutput
	// Apply client-side Argon2id stretching if salt is present and client configured with hardening
	if len(resp.Salt) > 0 && c.cfg.Hardening == HardeningArgon2id {
		intermediateKey = argon2.IDKey(oprfOutput, resp.Salt, c.cfg.Argon2idTime, c.cfg.Argon2idMemory, c.cfg.Argon2idThreads, 32)
	}

	_, envelopeKey, _, err := deriveKeysFromOPRF(intermediateKey)
	if err != nil {
		return CredentialFinalization{}, nil, err
	}

	// Decrypt envelope with envelopeKey
	aead, err := chacha20poly1305.New(envelopeKey[:])
	if err != nil {
		return CredentialFinalization{}, nil, err
	}

	if len(resp.Envelope) < aead.NonceSize() {
		return CredentialFinalization{}, nil, ErrInvalidPassword
	}

	nonce := resp.Envelope[:aead.NonceSize()]
	ciphertext := resp.Envelope[aead.NonceSize():]

	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		// Wrong password results in incorrect OPRF output, incorrect envelope key, and AEAD tag mismatch.
		return CredentialFinalization{}, nil, ErrInvalidPassword
	}

	if len(plaintext) < 32 {
		return CredentialFinalization{}, nil, ErrInvalidPassword
	}

	clientStaticPrivBytes := plaintext[:32]
	serverStaticPubBytes := plaintext[32:]

	// Verify server static public key matches envelope
	if !bytes.Equal(serverStaticPubBytes, resp.ServerPublicKey) {
		return CredentialFinalization{}, nil, ErrServerPublicKeyMismatch
	}

	clientStaticPriv, err := ecdh.P256().NewPrivateKey(clientStaticPrivBytes)
	if err != nil {
		return CredentialFinalization{}, nil, err
	}

	serverStaticPub, err := ecdh.P256().NewPublicKey(resp.ServerPublicKey)
	if err != nil {
		return CredentialFinalization{}, nil, err
	}

	serverEphemPub, err := ecdh.P256().NewPublicKey(resp.ServerEphemeralPublicKey)
	if err != nil {
		return CredentialFinalization{}, nil, err
	}

	// 3DH shared secrets on Client:
	// 1. ClientEphem x ServerEphem
	// 2. ClientEphem x ServerStatic
	// 3. ClientStatic x ServerEphem
	ss1, err := state.clientEphemPriv.ECDH(serverEphemPub)
	if err != nil {
		return CredentialFinalization{}, nil, err
	}
	ss2, err := state.clientEphemPriv.ECDH(serverStaticPub)
	if err != nil {
		return CredentialFinalization{}, nil, err
	}
	ss3, err := clientStaticPriv.ECDH(serverEphemPub)
	if err != nil {
		return CredentialFinalization{}, nil, err
	}

	ikm := make([]byte, 0, len(ss1)+len(ss2)+len(ss3))
	ikm = append(ikm, ss1...)
	ikm = append(ikm, ss2...)
	ikm = append(ikm, ss3...)

	kdf := hkdf.New(sha256.New, ikm, nil, []byte("OPAQUE-3DH-SESSION-DERIVATION-v1"))
	sessionKey := make([]byte, 32)
	var clientMacKey, serverMacKey [32]byte

	if _, err := io.ReadFull(kdf, sessionKey); err != nil {
		return CredentialFinalization{}, nil, err
	}
	if _, err := io.ReadFull(kdf, clientMacKey[:]); err != nil {
		return CredentialFinalization{}, nil, err
	}
	if _, err := io.ReadFull(kdf, serverMacKey[:]); err != nil {
		return CredentialFinalization{}, nil, err
	}

	state.serverMacKey = serverMacKey
	state.serverEphemPub = resp.ServerEphemeralPublicKey
	state.sessionKey = sessionKey

	// Compute client authentication tag over transcript
	mac := hmac.New(sha256.New, clientMacKey[:])
	mac.Write([]byte("OPAQUE-TRANSCRIPT-CLIENT-AUTH-v1"))
	mac.Write(state.clientEphemPub)
	mac.Write(state.serverEphemPub)
	clientTag := mac.Sum(nil)

	return CredentialFinalization{ClientMAC: clientTag}, sessionKey, nil
}

// VerifyServerFinalization verifies the server's authentication tag over the transcript to complete mutual authentication.
func (c *Client) VerifyServerFinalization(resp CredentialFinalizationResponse, state *ClientLoginState) error {
	sMac := hmac.New(sha256.New, state.serverMacKey[:])
	sMac.Write([]byte("OPAQUE-TRANSCRIPT-SERVER-AUTH-v1"))
	sMac.Write(state.serverEphemPub)
	sMac.Write(state.clientEphemPub)
	expectedServerTag := sMac.Sum(nil)

	if subtle.ConstantTimeCompare(resp.ServerMAC, expectedServerTag) != 1 {
		return ErrServerAuthenticationFailed
	}
	return nil
}
