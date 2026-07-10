package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/oarkflow/securetoken/pkg/apikey"
)

func copyToClipboard(text string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("pbcopy")
	case "linux":
		cmd = exec.Command("xclip", "-selection", "clipboard")
	case "windows":
		cmd = exec.Command("clip")
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
	cmd.Stdin = strings.NewReader(text)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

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
	if err := copyToClipboard(generated.Key); err != nil {
		fmt.Println("Clipboard copy failed:", err)
	}
	fmt.Println()

	authenticated, err := apikey.Authenticate(ctx, store, generated.Key, pepper, time.Now())
	if err != nil {
		panic(err)
	}
	fmt.Println(authenticated.ID, authenticated.Scopes[0])
}
