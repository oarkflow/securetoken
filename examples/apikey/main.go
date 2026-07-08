package main

import (
	"context"
	"fmt"
	"time"

	"github.com/oarkflow/securetoken/apikey"
)

func main() {
	ctx := context.Background()
	pepper := []byte("load-api-key-pepper-from-kms")
	store := apikey.NewMemoryStore()

	generated, err := apikey.Generate(apikey.Policy{Environment: apikey.Live}, pepper)
	if err != nil {
		panic(err)
	}
	record := apikey.Record{ID: "key-1", LookupPrefix: generated.LookupPrefix, Hash: generated.Hash, Scopes: []string{"messages:send"}, CreatedAt: time.Now()}
	if err := store.Create(ctx, record); err != nil {
		panic(err)
	}

	fmt.Println("Generated API key:")
	fmt.Println(generated.Key)
	fmt.Println()

	authenticated, err := apikey.Authenticate(ctx, store, generated.Key, pepper, time.Now())
	if err != nil {
		panic(err)
	}
	fmt.Println(authenticated.ID, authenticated.Scopes[0])
}
