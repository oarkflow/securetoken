const test = require('node:test');
const assert = require('node:assert');
const { OpaqueClient, HardeningMode } = require('../dist');

test('OpaqueClient initialization and blinding', () => {
    const client = new OpaqueClient();
    const { request, state } = client.initRegistration('test-password-123');

    assert.ok(request.blinded_message);
    const blinded = Buffer.from(request.blinded_message, 'base64');
    assert.strictEqual(blinded.length, 65);
    assert.strictEqual(blinded[0], 0x04);
});

test('OpaqueClient login request generation', () => {
    const client = new OpaqueClient();
    const { request, state } = client.initLogin('test-password-123');

    assert.ok(request.blinded_message);
    assert.ok(request.client_ephemeral_public_key);
    assert.strictEqual(Buffer.from(request.blinded_message, 'base64').length, 65);
    assert.strictEqual(Buffer.from(request.client_ephemeral_public_key, 'base64').length, 65);
});
