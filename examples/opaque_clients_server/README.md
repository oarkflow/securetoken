# Multi-Client OPAQUE Architecture (RFC 9870)

This directory contains full end-to-end client implementations across **5 environments/languages** (**Go**, **TypeScript**, **JavaScript / Node.js**, **Python**, and **PHP**) communicating with the SecureToken **OPAQUE Authentication Server**.

---

## Architecture Overview

```
                                      REGISTRATION PHASE
Client (Go / TS / JS / Python / PHP)                          OPAQUE Server
------------------------------------                          -------------
1. Blinds password: α = Blind(password)  --- reg_request ---> Evaluates OPRF point:
                                                              β = k · α
                                         <-- reg_response --- Returns β and server public key
2. Unblinds OPRF output,
   computes client keypair & envelope
   Sealed Envelope: Encrypt(priv_key)
                                         --- reg_record ----> Stores envelope, salt, and
                                                              client public key in DB.
                                                              (NO PASSWORDS EVER STORED!)

                                         LOGIN PHASE (3DH)
Client (Go / TS / JS / Python / PHP)                          OPAQUE Server
------------------------------------                          -------------
1. Blinds password & generates
   ephemeral keypair                     --- login_req -----> Evaluates OPRF point β,
                                                              fetches user envelope & salt,
                                                              generates server ephemeral key.
                                         <-- login_resp ----- Returns β, envelope, salt,
                                                              and server ephemeral pubkey.
2. Unblinds OPRF, decrypts envelope
   (if password wrong: fails locally!)
   Computes 3DH shared session key
   and client authentication MAC         --- login_fin -----> Verifies client MAC over transcript,
                                                              derives shared session key,
                                                              generates server MAC.
                                         <-- server_fin ----- Returns server MAC.
3. Verifies server MAC.
   MUTUAL AUTHENTICATION COMPLETE!
   Both sides possess identical 256-bit Session Key.
```

---

## Directory Structure

```
examples/opaque_clients_server/
├── README.md               # Architecture documentation and usage guide
├── run_all.sh              # Single script to run and verify all 5 clients
├── server/
│   └── main.go             # OPAQUE Auth Server (supports both stdio IPC and HTTP)
├── client_go/
│   └── main.go             # Go Client SDK example
├── client_ts/
│   └── client.ts           # TypeScript Client SDK example
├── client_js/
│   └── client.js           # JavaScript (Node.js) Client SDK example
├── client_python/
│   └── client.py           # Python Client SDK example
└── client_php/
    └── client.php          # PHP 8+ Client SDK example
```

---

## Running the Complete Suite

To run all 5 client implementations in sequence:

```bash
chmod +x ./examples/opaque_clients_server/run_all.sh
./examples/opaque_clients_server/run_all.sh
```

---

## Running Individual Clients

Each client automatically runs in zero-configuration IPC pipe mode against the Go server, or in HTTP mode if `OPAQUE_SERVER_URL` is set.

### 1. Go Client
```bash
go run ./examples/opaque_clients_server/client_go/main.go
```

### 2. TypeScript Client
```bash
node --experimental-strip-types ./examples/opaque_clients_server/client_ts/client.ts
```

### 3. JavaScript (Node.js) Client
```bash
node ./examples/opaque_clients_server/client_js/client.js
```

### 4. Python Client
```bash
python3 ./examples/opaque_clients_server/client_python/client.py
```

### 5. PHP Client
```bash
php ./examples/opaque_clients_server/client_php/client.php
```

---

## Running in Standalone HTTP Mode

You can also run the server as a standalone HTTP service and connect any of the clients across the network:

### Start the Server:
```bash
go run ./examples/opaque_clients_server/server/main.go -http :8080
```

### Run Any Client Against the HTTP Server:
```bash
export OPAQUE_SERVER_URL=http://localhost:8080

go run ./examples/opaque_clients_server/client_go/main.go
node --experimental-strip-types ./examples/opaque_clients_server/client_ts/client.ts
node ./examples/opaque_clients_server/client_js/client.js
python3 ./examples/opaque_clients_server/client_python/client.py
php ./examples/opaque_clients_server/client_php/client.php
```

---

## HTTP REST Endpoints

When running in HTTP mode (`-http :8080`), the server exposes the following REST API:

| Endpoint | Method | Payload | Description |
| :--- | :--- | :--- | :--- |
| `/api/register/init` | `POST` | `{"username": "alice", "reg_request": {...}}` | Evaluates blind OPRF point $\beta$ |
| `/api/register/finish` | `POST` | `{"username": "alice", "reg_record": {...}}` | Stores encrypted envelope & salt |
| `/api/login/init` | `POST` | `{"username": "alice", "login_req": {...}}` | Returns envelope and ephemeral key |
| `/api/login/finish` | `POST` | `{"session_id": "...", "login_fin": {...}}` | Verifies client MAC & returns server MAC |
| `/api/health` | `GET` | _None_ | Returns server health and registered user count |
