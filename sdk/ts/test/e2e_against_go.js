const { spawn } = require('child_process');
const readline = require('readline');
const assert = require('assert');
const { OpaqueClient } = require('../dist');

async function main() {
    console.log('--- Testing TypeScript/JavaScript Client against Go OPAQUE Server ---');

    const goProc = spawn('go', ['run', 'examples/opaque_cross_lang/main.go'], {
        cwd: __dirname + '/../../..',
    });

    const rl = readline.createInterface({
        input: goProc.stdout,
        terminal: false,
    });

    let currentResolver = null;
    rl.on('line', (line) => {
        if (currentResolver) {
            const res = currentResolver;
            currentResolver = null;
            res(JSON.parse(line));
        }
    });

    goProc.stderr.on('data', (d) => {
        console.error('Go server stderr:', d.toString());
    });

    function sendCmd(cmd) {
        return new Promise((resolve) => {
            currentResolver = resolve;
            goProc.stdin.write(JSON.stringify(cmd) + '\n');
        });
    }

    const client = new OpaqueClient({ hardening: 1 });
    const password = 'ts-client-secret-passphrase-2026';

    // 1. Client Init Registration
    const { request: regReq, state: regState } = client.initRegistration(password);

    // 2. Server Create Registration Response
    const regInitRes = await sendCmd({
        action: 'register_init',
        reg_request: {
            blinded_message: regReq.blinded_message,
        },
    });
    assert.strictEqual(regInitRes.success, true);
    console.log('1. Server Registration Response received');

    // 3. Client Finish Registration
    const record = client.finishRegistration({
        evaluated_message: regInitRes.reg_response.evaluated_message,
        server_public_key: regInitRes.reg_response.server_public_key,
    }, regState);
    console.log('2. Client Envelope created (bytes:', Buffer.from(record.envelope, 'base64').length, ')');

    // 4. Client Init Login
    const { request: loginReq, state: loginState } = client.initLogin(password);

    // 5. Server Create Credential Response
    const loginInitRes = await sendCmd({
        action: 'login_init',
        login_req: {
            blinded_message: loginReq.blinded_message,
            client_ephemeral_public_key: loginReq.client_ephemeral_public_key,
        },
        reg_record: {
            client_public_key: record.client_public_key,
            masking_key: record.masking_key,
            envelope: record.envelope,
            salt: record.salt,
        },
    });
    assert.strictEqual(loginInitRes.success, true);
    console.log('3. Server Credential Response received');

    // 6. Client Finish Login
    const { finalization, sessionKey } = client.finishLogin({
        evaluated_message: loginInitRes.login_resp.evaluated_message,
        server_ephemeral_public_key: loginInitRes.login_resp.server_ephemeral_public_key,
        server_public_key: loginInitRes.login_resp.server_public_key,
        envelope: loginInitRes.login_resp.envelope,
        salt: loginInitRes.login_resp.salt,
    }, loginState);
    console.log('4. Client Envelope decrypted & 3DH session key computed');

    // 7. Server Finish Login
    const loginFinRes = await sendCmd({
        action: 'login_finish',
        login_fin: {
            client_mac: finalization.client_mac,
        },
        server_state: loginInitRes.server_state,
    });
    assert.strictEqual(loginFinRes.success, true);
    console.log('5. Server verified client authentication tag');

    // 8. Client Verify Server
    client.verifyServerFinalization({
        server_mac: loginFinRes.server_mac,
    }, loginState);
    console.log('6. Client verified server authentication tag (Mutual Auth OK!)');

    // 9. Compare Session Keys
    const clientKeyHex = Buffer.from(sessionKey).toString('hex');
    const serverKeyHex = Buffer.from(loginFinRes.session_key, 'base64').toString('hex');
    assert.strictEqual(clientKeyHex, serverKeyHex);

    console.log('7. Shared Session Keys MATCH EXACTLY:', clientKeyHex);

    // 10. Test Wrong Password Detection
    console.log('8. Testing Wrong Password Handling...');
    const { request: wrongReq, state: wrongState } = client.initLogin('completely-wrong-password-2026');
    const wrongInitRes = await sendCmd({
        action: 'login_init',
        login_req: {
            blinded_message: wrongReq.blinded_message,
            client_ephemeral_public_key: wrongReq.client_ephemeral_public_key,
        },
        reg_record: {
            client_public_key: record.client_public_key,
            masking_key: record.masking_key,
            envelope: record.envelope,
            salt: record.salt,
        },
    });
    assert.strictEqual(wrongInitRes.success, true);

    let caughtError = false;
    try {
        client.finishLogin({
            evaluated_message: wrongInitRes.login_resp.evaluated_message,
            server_ephemeral_public_key: wrongInitRes.login_resp.server_ephemeral_public_key,
            server_public_key: wrongInitRes.login_resp.server_public_key,
            envelope: wrongInitRes.login_resp.envelope,
            salt: wrongInitRes.login_resp.salt,
        }, wrongState);
    } catch (e) {
        caughtError = true;
        assert.ok(e.message.includes('envelope decryption failed'));
    }
    assert.strictEqual(caughtError, true);
    console.log('9. Client correctly rejected wrong password locally');

    console.log('--- TypeScript/JavaScript Client E2E: ALL TESTS PASSED ---');

    goProc.kill();
    process.exit(0);
}

main().catch((err) => {
    console.error('E2E Test Failed:', err);
    process.exit(1);
});
