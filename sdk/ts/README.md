# @securetoken/opaque-client (TypeScript & JavaScript SDK)

Zero-Knowledge, Memory-DoS-Immune OPAQUE (RFC 9870) client SDK for browsers and Node.js.

## Installation

```bash
npm install @securetoken/opaque-client
```

## Quickstart

```typescript
import { OpaqueClient } from '@securetoken/opaque-client';

const client = new OpaqueClient();
const password = 'user-secret-password-2026';

// --- 1. Registration ---
const { request: regReq, state: regState } = client.initRegistration(password);

// Send regReq.blinded_message to your auth server...
// const regResp = await api.post('/register/init', regReq);

const record = client.finishRegistration(regResp, regState);
// Send record (client_public_key, masking_key, envelope, salt) to server to save in DB

// --- 2. Login ---
const { request: loginReq, state: loginState } = client.initLogin(password);

// Send loginReq to server...
// const loginResp = await api.post('/login/init', loginReq);

const { finalization, sessionKey } = client.finishLogin(loginResp, loginState);

// Send finalization.client_mac to server...
// const finalResp = await api.post('/login/finish', finalization);

// Mutually authenticate server
client.verifyServerFinalization(finalResp, loginState);

console.log('Mutually authenticated session key:', sessionKey);
```

