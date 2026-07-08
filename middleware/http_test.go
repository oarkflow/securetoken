package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	securetoken "github.com/oarkflow/securetoken"
)

func TestRequirePublicAuth(t *testing.T) {
	k, _ := securetoken.GenerateEd25519Key("k1")
	tok, _ := securetoken.SignJSON(k.Private, securetoken.NewAccessClaims("u1", time.Hour), securetoken.TokenOptions{})
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFromContext(r.Context())
		if !ok || claims.Subject != "u1" {
			t.Fatalf("missing claims")
		}
		w.WriteHeader(204)
	})
	h := RequirePublicAuth(PublicConfig{PublicKey: k.Public, Policy: securetoken.ValidationPolicy{RequireExp: true}}, next)
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatalf("code %d body %s", w.Code, w.Body.String())
	}
}
