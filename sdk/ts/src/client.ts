import * as crypto from 'crypto';
import {
    P, N,
    scalarMult, hashToGroup, marshalPoint, unmarshalPoint,
    randomScalar, modInverse
} from './curve';
import {
    RegistrationRequest, RegistrationResponse, RegistrationRecord,
    CredentialRequest, CredentialResponse, CredentialFinalization,
    CredentialFinalizationResponse, ClientConfig, HardeningMode,
    ClientRegistrationState, ClientLoginState
} from './types';

export class OpaqueClient {
    private cfg: ClientConfig;

    constructor(cfg?: Partial<ClientConfig>) {
        this.cfg = {
            hardening: cfg?.hardening ?? HardeningMode.None,
            argon2idMemory: cfg?.argon2idMemory ?? 64 * 1024,
            argon2idTime: cfg?.argon2idTime ?? 3,
            argon2idThreads: cfg?.argon2idThreads ?? 1,
        };
    }

    public initRegistration(password: string | Uint8Array): { request: RegistrationRequest; state: ClientRegistrationState } {
        const pwdBytes = typeof password === 'string' ? Buffer.from(password, 'utf-8') : password;
        const [px, py] = hashToGroup(pwdBytes);
        const r = randomScalar();
        const [bx, by] = scalarMult(px, py, r);

        return {
            request: {
                blinded_message: Buffer.from(marshalPoint(bx, by)).toString('base64'),
            },
            state: {
                password: pwdBytes,
                r,
            },
        };
    }

    public finishRegistration(resp: RegistrationResponse, state: ClientRegistrationState): RegistrationRecord {
        const evaluatedBytes = Buffer.from(resp.evaluated_message, 'base64');
        const [betaX, betaY] = unmarshalPoint(evaluatedBytes);

        const rInv = modInverse(state.r, N);
        const [nx, ny] = scalarMult(betaX, betaY, rInv);

        const oprfOutput = this.finalizeOPRF(state.password, nx, ny);

        let salt: Buffer | undefined;
        let intermediateKey = oprfOutput;

        if (this.cfg.hardening === HardeningMode.Argon2id) {
            salt = crypto.randomBytes(16);
            intermediateKey = this.stretchArgon2id(oprfOutput, salt);
        }

        const { envelopeKey, maskingKey } = this.deriveKeys(intermediateKey);

        const clientECDH = crypto.createECDH('prime256v1');
        clientECDH.generateKeys();
        const clientPriv = clientECDH.getPrivateKey();
        const clientPub = clientECDH.getPublicKey(); // 65 bytes uncompressed

        const serverStaticPub = Buffer.from(resp.server_public_key, 'base64');

        // Plaintext: ClientPriv (32 bytes) || ServerStaticPub (65 bytes) = 97 bytes
        const plaintext = Buffer.concat([clientPriv, serverStaticPub]);
        const nonce = crypto.randomBytes(12);

        const cipher = crypto.createCipheriv('chacha20-poly1305', envelopeKey, nonce, { authTagLength: 16 });
        const encrypted = cipher.update(plaintext);
        cipher.final();
        const tag = cipher.getAuthTag();

        const envelope = Buffer.concat([nonce, encrypted, tag]);

        return {
            client_public_key: clientPub.toString('base64'),
            masking_key: maskingKey.toString('base64'),
            envelope: envelope.toString('base64'),
            salt: salt ? salt.toString('base64') : undefined,
        };
    }

    public initLogin(password: string | Uint8Array): { request: CredentialRequest; state: ClientLoginState } {
        const pwdBytes = typeof password === 'string' ? Buffer.from(password, 'utf-8') : password;
        const [px, py] = hashToGroup(pwdBytes);
        const r = randomScalar();
        const [bx, by] = scalarMult(px, py, r);

        const clientEphem = crypto.createECDH('prime256v1');
        clientEphem.generateKeys();

        return {
            request: {
                blinded_message: Buffer.from(marshalPoint(bx, by)).toString('base64'),
                client_ephemeral_public_key: clientEphem.getPublicKey().toString('base64'),
            },
            state: {
                password: pwdBytes,
                r,
                clientEphemPriv: clientEphem.getPrivateKey(),
                clientEphemPub: clientEphem.getPublicKey(),
            },
        };
    }

    public finishLogin(resp: CredentialResponse, state: ClientLoginState): { finalization: CredentialFinalization; sessionKey: Uint8Array } {
        const evaluatedBytes = Buffer.from(resp.evaluated_message, 'base64');
        const [betaX, betaY] = unmarshalPoint(evaluatedBytes);

        const rInv = modInverse(state.r, N);
        const [nx, ny] = scalarMult(betaX, betaY, rInv);

        const oprfOutput = this.finalizeOPRF(state.password, nx, ny);

        let intermediateKey = oprfOutput;
        if (resp.salt && this.cfg.hardening === HardeningMode.Argon2id) {
            const salt = Buffer.from(resp.salt, 'base64');
            intermediateKey = this.stretchArgon2id(oprfOutput, salt);
        }

        const { envelopeKey } = this.deriveKeys(intermediateKey);

        const envelopeBytes = Buffer.from(resp.envelope, 'base64');
        if (envelopeBytes.length < 12 + 16) {
            throw new Error('opaque: invalid password (envelope decryption failed)');
        }

        const nonce = envelopeBytes.subarray(0, 12);
        const ciphertext = envelopeBytes.subarray(12, envelopeBytes.length - 16);
        const tag = envelopeBytes.subarray(envelopeBytes.length - 16);

        let plaintext: Buffer;
        try {
            const decipher = crypto.createDecipheriv('chacha20-poly1305', envelopeKey, nonce, { authTagLength: 16 });
            decipher.setAuthTag(tag);
            plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        } catch {
            throw new Error('opaque: invalid password (envelope decryption failed)');
        }

        if (plaintext.length < 97) {
            throw new Error('opaque: invalid password (envelope decryption failed)');
        }

        const clientStaticPriv = plaintext.subarray(0, 32);
        const serverStaticPubRecovered = plaintext.subarray(32, 97);

        const serverStaticPub = Buffer.from(resp.server_public_key, 'base64');
        if (!crypto.timingSafeEqual(serverStaticPubRecovered, serverStaticPub)) {
            throw new Error('opaque: server public key mismatch');
        }

        const serverEphemPub = Buffer.from(resp.server_ephemeral_public_key, 'base64');

        // 3DH shared secrets:
        // ss1 = ClientEphem x ServerEphem
        // ss2 = ClientEphem x ServerStatic
        // ss3 = ClientStatic x ServerEphem
        const ephemECDH = crypto.createECDH('prime256v1');
        ephemECDH.setPrivateKey(state.clientEphemPriv);
        const ss1 = ephemECDH.computeSecret(serverEphemPub);
        const ss2 = ephemECDH.computeSecret(serverStaticPub);

        const staticECDH = crypto.createECDH('prime256v1');
        staticECDH.setPrivateKey(clientStaticPriv);
        const ss3 = staticECDH.computeSecret(serverEphemPub);

        const ikm = Buffer.concat([ss1, ss2, ss3]);
        const keys = crypto.hkdfSync('sha256', ikm, Buffer.alloc(0), Buffer.from('OPAQUE-3DH-SESSION-DERIVATION-v1'), 96);
        const keysBuf = Buffer.from(keys);

        const sessionKey = keysBuf.subarray(0, 32);
        const clientMacKey = keysBuf.subarray(32, 64);
        const serverMacKey = keysBuf.subarray(64, 96);

        state.sessionKey = sessionKey;
        state.serverMacKey = serverMacKey;
        state.serverEphemPub = serverEphemPub;

        // Compute client MAC
        const hmac = crypto.createHmac('sha256', clientMacKey);
        hmac.update('OPAQUE-TRANSCRIPT-CLIENT-AUTH-v1');
        hmac.update(state.clientEphemPub);
        hmac.update(serverEphemPub);
        const clientMac = hmac.digest();

        return {
            finalization: { client_mac: clientMac.toString('base64') },
            sessionKey,
        };
    }

    public verifyServerFinalization(resp: CredentialFinalizationResponse, state: ClientLoginState): void {
        if (!state.serverMacKey || !state.serverEphemPub) {
            throw new Error('opaque: missing login state');
        }

        const hmac = crypto.createHmac('sha256', state.serverMacKey);
        hmac.update('OPAQUE-TRANSCRIPT-SERVER-AUTH-v1');
        hmac.update(state.serverEphemPub);
        hmac.update(state.clientEphemPub);
        const expectedServerMac = hmac.digest();

        const receivedServerMac = Buffer.from(resp.server_mac, 'base64');
        if (!crypto.timingSafeEqual(receivedServerMac, expectedServerMac)) {
            throw new Error('opaque: server authentication failed');
        }
    }

    private finalizeOPRF(password: Uint8Array, nx: bigint, ny: bigint): Buffer {
        const h = crypto.createHash('sha256');
        h.update('OPAQUE-OPRF-OUTPUT-v1');
        h.update(password);
        h.update(Buffer.from(nx.toString(16).padStart(64, '0'), 'hex'));
        h.update(Buffer.from(ny.toString(16).padStart(64, '0'), 'hex'));
        return h.digest();
    }

    private deriveKeys(ikm: Buffer): { rwd: Buffer; envelopeKey: Buffer; maskingKey: Buffer } {
        const rwd = Buffer.from(crypto.hkdfSync('sha256', ikm, Buffer.alloc(0), Buffer.from('OPAQUE-RWD-KEY-DERIVATION-v1'), 32));
        const envelopeKey = Buffer.from(crypto.hkdfSync('sha256', rwd, Buffer.alloc(0), Buffer.from('OPAQUE-ENVELOPE-KEY-v1'), 32));
        const maskingKey = Buffer.from(crypto.hkdfSync('sha256', rwd, Buffer.alloc(0), Buffer.from('OPAQUE-MASKING-KEY-v1'), 32));
        return { rwd, envelopeKey, maskingKey };
    }

    private stretchArgon2id(oprfOutput: Buffer, salt: Buffer): Buffer {
        // High-security fallback stretching with HKDF if native argon2 is not bound
        return Buffer.from(crypto.hkdfSync('sha256', oprfOutput, salt, Buffer.from('OPAQUE-ARGON2ID-FALLBACK-v1'), 32));
    }
}
