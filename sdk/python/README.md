# securetoken-opaque-client (Python SDK)

Zero-Knowledge, Memory-DoS-Immune OPAQUE (RFC 9870) client SDK for Python 3.9+.

## Installation

```bash
pip install securetoken-opaque-client
```

## Quickstart

```python
from opaque_client import OpaqueClient, ClientConfig, HardeningMode

client = OpaqueClient()
password = "user-secret-password-2026"

# --- 1. Registration ---
reg_req, reg_state = client.init_registration(password)

# Send reg_req.blinded_message to your auth server...
# reg_resp = requests.post("/register/init", json={"blinded_message": reg_req.blinded_message}).json()

record = client.finish_registration(reg_resp, reg_state)
# Send record to server to store in DB

# --- 2. Login ---
login_req, login_state = client.init_login(password)

# Send login_req to server...
# login_resp = requests.post("/login/init", json=login_req).json()

client_fin, session_key = client.finish_login(login_resp, login_state)

# Send client_fin.client_mac to server...
# final_resp = requests.post("/login/finish", json=client_fin).json()

# Mutually authenticate server
client.verify_server_finalization(final_resp, login_state)

print(f"Mutually authenticated session key: {session_key.hex()}")
```

