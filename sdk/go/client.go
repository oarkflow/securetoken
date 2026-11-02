// Package opaquec provides the official Go client SDK for OPAQUE (RFC 9870) authentication.
package opaquec

import (
	"encoding/json"

	"github.com/oarkflow/securetoken/pkg/opaque"
)

// Re-export core types for clean SDK usage
type (
	Client                         = opaque.Client
	ClientConfig                   = opaque.ClientConfig
	HardeningMode                  = opaque.HardeningMode
	RegistrationRequest            = opaque.RegistrationRequest
	RegistrationResponse           = opaque.RegistrationResponse
	RegistrationRecord             = opaque.RegistrationRecord
	CredentialRequest              = opaque.CredentialRequest
	CredentialResponse             = opaque.CredentialResponse
	CredentialFinalization         = opaque.CredentialFinalization
	CredentialFinalizationResponse = opaque.CredentialFinalizationResponse
	ClientRegistrationState        = opaque.ClientRegistrationState
	ClientLoginState               = opaque.ClientLoginState
)

const (
	HardeningNone     = opaque.HardeningNone
	HardeningArgon2id = opaque.HardeningArgon2id
)

// NewClient creates a new OPAQUE client with default settings (client-side Argon2id hardening).
func NewClient() *Client {
	return opaque.NewClient()
}

// NewClientWithConfig creates a new OPAQUE client with custom configuration.
func NewClientWithConfig(cfg ClientConfig) *Client {
	return opaque.NewClientWithConfig(cfg)
}

// DefaultClientConfig returns the standard client configuration.
func DefaultClientConfig() ClientConfig {
	return opaque.DefaultClientConfig()
}

// JSON serialization helpers for easy network transport

func MarshalJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

func UnmarshalJSON(data []byte, v any) error {
	return json.Unmarshal(data, v)
}
