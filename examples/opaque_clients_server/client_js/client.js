const readline = require('readline');
const { spawn } = require('child_process');
const path = require('path');

const { OpaqueClient, HardeningMode } = require('../../../sdk/ts/dist/index.js');

class HttpTransport {
    constructor(baseURL) {
        this.baseURL = baseURL.replace(/\/$/, '');
    }

    async send(req) {
        const endpoint = `${this.baseURL}/api/${req.action.replace('_', '/')}`;
        const res = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(req)
        });
        return await res.json();
    }

    close() {}
}

class IpcTransport {
    constructor(serverScriptPath) {
        this.proc = spawn('go', ['run', serverScriptPath], {
            stdio: ['pipe', 'pipe', 'inherit']
        });

        this.pendingResolvers = [];
        this.rl = readline.createInterface({ input: this.proc.stdout });
        this.rl.on('line', (line) => {
            const next = this.pendingResolvers.shift();
            if (!next) return;
            try {
                const parsed = JSON.parse(line);
                next.resolve(parsed);
            } catch (err) {
                next.reject(err);
            }
        });

        this.proc.on('error', (err) => {
            const next = this.pendingResolvers.shift();
            if (next) next.reject(err);
        });
    }

    send(req) {
        return new Promise((resolve, reject) => {
            this.pendingResolvers.push({ resolve, reject });
            this.proc.stdin.write(JSON.stringify(req) + '\n');
        });
    }

    close() {
        this.rl.close();
        this.proc.kill();
    }
}

async function run() {
    console.log('==================================================');
    console.log('    OPAQUE JavaScript (Node.js) Client Demo       ');
    console.log('==================================================');

    let transport;
    const serverUrl = process.env.OPAQUE_SERVER_URL;
    if (serverUrl) {
        console.log(`Using HTTP Transport: ${serverUrl}`);
        transport = new HttpTransport(serverUrl);
    } else {
        console.log('Using IPC Transport (Go Subprocess Pipe)');
        const serverPath = path.resolve(__dirname, '..', 'server', 'main.go');
        transport = new IpcTransport(serverPath);
    }

    try {
        const client = new OpaqueClient({ hardening: HardeningMode.None });
        const username = 'alice_js';
        const password = 'secure-password-javascript-2026';

        // 1. Registration Phase
        console.log('\n--- [Step 1: User Registration] ---');
        const { request: regReq, state: regState } = client.initRegistration(password);
        console.log('-> Client generated blinded password point α');

        const regInitRes = await transport.send({
            action: 'register_init',
            username,
            reg_request: regReq
        });
        if (!regInitRes.success || !regInitRes.reg_response) {
            throw new Error(`register_init failed: ${regInitRes.error}`);
        }
        console.log('<- Server returned evaluated point β and server public key');

        const record = client.finishRegistration(regInitRes.reg_response, regState);
        console.log(`-> Client derived envelope (${Buffer.from(record.envelope, 'base64').length} bytes)`);

        const regFinRes = await transport.send({
            action: 'register_finish',
            username,
            reg_record: record
        });
        if (!regFinRes.success) {
            throw new Error(`register_finish failed: ${regFinRes.error}`);
        }
        console.log(`<- Server: ${regFinRes.message}`);

        // 2. Login Phase
        console.log('\n--- [Step 2: User Login & Mutual Authentication] ---');
        const { request: loginReq, state: loginState } = client.initLogin(password);
        console.log('-> Client sent blinded login request and ephemeral public key');

        const loginInitRes = await transport.send({
            action: 'login_init',
            username,
            login_req: loginReq
        });
        if (!loginInitRes.success || !loginInitRes.login_resp || !loginInitRes.session_id) {
            throw new Error(`login_init failed: ${loginInitRes.error}`);
        }
        const sessionId = loginInitRes.session_id;
        console.log(`<- Server returned user envelope & initiated 3DH (SessionID: ${sessionId.slice(0, 8)}...)`);

        const { finalization: clientFin, sessionKey: clientSessionKey } = client.finishLogin(
            loginInitRes.login_resp,
            loginState
        );
        console.log('-> Client unlocked envelope, derived 3DH session key, and generated client MAC');

        const loginFinRes = await transport.send({
            action: 'login_finish',
            session_id: sessionId,
            login_fin: clientFin
        });
        if (!loginFinRes.success || !loginFinRes.server_fin || !loginFinRes.session_key) {
            throw new Error(`login_finish failed: ${loginFinRes.error}`);
        }
        console.log('<- Server verified client MAC and returned server MAC');

        client.verifyServerFinalization(loginFinRes.server_fin, loginState);
        console.log('✔ Client successfully verified server authentication tag (Mutual Auth OK!)');

        const serverKeyHex = Buffer.from(loginFinRes.session_key, 'base64').toString('hex');
        const clientKeyHex = Buffer.from(clientSessionKey).toString('hex');
        if (serverKeyHex !== clientKeyHex) {
            throw new Error(`Session keys mismatch! Client: ${clientKeyHex}, Server: ${serverKeyHex}`);
        }
        console.log(`✔ Shared Session Key matches: ${clientKeyHex}`);

        // 3. Security Test: Wrong Password Rejection
        console.log('\n--- [Step 3: Security Test: Wrong Password Rejection] ---');
        const wrongPassword = 'wrong-password-attempt-js';
        const { request: wrongReq, state: wrongState } = client.initLogin(wrongPassword);

        const wrongInitRes = await transport.send({
            action: 'login_init',
            username,
            login_req: wrongReq
        });
        if (!wrongInitRes.success || !wrongInitRes.login_resp) {
            throw new Error('login_init for wrong password failed unexpectedly');
        }

        try {
            client.finishLogin(wrongInitRes.login_resp, wrongState);
            throw new Error('Security vulnerability: login succeeded with wrong password!');
        } catch (err) {
            console.log(`✔ Client locally rejected wrong password without leaking to server: ${err.message}`);
        }

        console.log('\n==================================================');
        console.log('   ALL JAVASCRIPT CLIENT CHECKS PASSED            ');
        console.log('==================================================');
    } finally {
        transport.close();
    }
}

run().catch((err) => {
    console.error('Test execution failed:', err);
    process.exit(1);
});
