package middleware

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"

	securetoken "github.com/oarkflow/securetoken"
)

type contextKey string

const ClaimsContextKey contextKey = "securetoken.claims"

type PublicConfig struct {
	PublicKey    ed25519.PublicKey
	Policy       securetoken.ValidationPolicy
	ErrorHandler func(http.ResponseWriter, *http.Request, error)
}

func RequirePublicAuth(cfg PublicConfig, next http.Handler) http.Handler {
	if cfg.ErrorHandler == nil {
		cfg.ErrorHandler = defaultError
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearer(r.Header.Get("Authorization"))
		if token == "" {
			cfg.ErrorHandler(w, r, securetoken.ErrInvalidToken)
			return
		}
		var claims securetoken.Claims
		if err := securetoken.VerifyJSON(r.Context(), token, cfg.PublicKey, &claims, cfg.Policy); err != nil {
			cfg.ErrorHandler(w, r, err)
			return
		}
		ctx := context.WithValue(r.Context(), ClaimsContextKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type AuthConfig struct {
	Key          []byte
	Policy       securetoken.ValidationPolicy
	ErrorHandler func(http.ResponseWriter, *http.Request, error)
}

func RequireSymmetricAuth(cfg AuthConfig, next http.Handler) http.Handler {
	if cfg.ErrorHandler == nil {
		cfg.ErrorHandler = defaultError
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearer(r.Header.Get("Authorization"))
		if token == "" {
			cfg.ErrorHandler(w, r, securetoken.ErrInvalidToken)
			return
		}
		var claims securetoken.Claims
		if err := securetoken.AuthVerifyJSON(r.Context(), token, cfg.Key, &claims, cfg.Policy); err != nil {
			cfg.ErrorHandler(w, r, err)
			return
		}
		ctx := context.WithValue(r.Context(), ClaimsContextKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func ClaimsFromContext(ctx context.Context) (securetoken.Claims, bool) {
	claims, ok := ctx.Value(ClaimsContextKey).(securetoken.Claims)
	return claims, ok
}

func bearer(v string) string {
	if len(v) < 8 {
		return ""
	}
	if !strings.EqualFold(v[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(v[7:])
}

func defaultError(w http.ResponseWriter, _ *http.Request, _ error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
}
