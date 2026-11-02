# SecureToken OPAQUE Go Client SDK

Official Go client SDK for Zero-Knowledge, Memory-DoS-Immune **OPAQUE (RFC 9870)** authentication.

## Installation

```bash
go get github.com/oarkflow/securetoken/sdk/go
```

## Quickstart

```go
package main

import (
	"fmt"
	opaquec "github.com/oarkflow/securetoken/sdk/go"
)

func main() {
	client := opaquec.NewClient()
	password := []byte("user-secret-password-2026")

	// 1. Registration
	regReq, regState, err := client.InitRegistration(password)
	if err != nil {
		panic(err)
	}

	// Send regReq to your auth server and receive regResp...
	// record, err := client.FinishRegistration(regResp, regState)
	// Send record to your auth server to store in DB

	// 2. Login
	loginReq, loginState, err := client.InitLogin(password)
	if err != nil {
		panic(err)
	}

	// Send loginReq to server and receive loginResp...
	// clientFin, sessionKey, err := client.FinishLogin(loginResp, loginState)
	// Send clientFin to server and receive serverFin...
	// err = client.VerifyServerFinalization(serverFin, loginState)

	_ = regReq
	_ = regState
	_ = loginReq
	_ = loginState
	fmt.Println("Client initialized successfully")
}
```
