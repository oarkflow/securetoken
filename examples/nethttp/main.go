package main

import (
	"fmt"
	"net/http"
	"time"

	securetoken "github.com/oarkflow/securetoken"
	"github.com/oarkflow/securetoken/pkg/middleware"
)

func main() {
	key, err := securetoken.GenerateEd25519Key("demo")
	if err != nil {
		panic(err)
	}
	token, err := securetoken.SignJSON(key.Private, securetoken.NewAccessClaims("user-123", 15*time.Minute), securetoken.TokenOptions{})
	if err != nil {
		panic(err)
	}
	fmt.Println("Bearer", token)

	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := middleware.ClaimsFromContext(r.Context())
		fmt.Fprintf(w, "hello %s\n", claims.Subject)
	})
	handler := middleware.RequirePublicAuth(middleware.PublicConfig{PublicKey: key.Public, Policy: securetoken.ValidationPolicy{RequireExp: true, RequireSub: true}}, protected)
	http.Handle("/protected", handler)
	panic(http.ListenAndServe(":8080", nil))
}
