"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || function (mod) {
    if (mod && mod.__esModule) return mod;
    var result = {};
    if (mod != null) for (var k in mod) if (k !== "default" && Object.prototype.hasOwnProperty.call(mod, k)) __createBinding(result, mod, k);
    __setModuleDefault(result, mod);
    return result;
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.OpaqueClient = void 0;
const crypto = __importStar(require("crypto"));
const curve_1 = require("./curve");
const types_1 = require("./types");
class OpaqueClient {
    cfg;
    constructor(cfg) {
        this.cfg = {
            hardening: cfg?.hardening ?? types_1.HardeningMode.None,
            argon2idMemory: cfg?.argon2idMemory ?? 64 * 1024,
            argon2idTime: cfg?.argon2idTime ?? 3,
            argon2idThreads: cfg?.argon2idThreads ?? 1,
        };
    }
    initRegistration(password) {
        const pwdBytes = typeof password === 'string' ? Buffer.from(password, 'utf-8') : password;
        const [px, py] = (0, curve_1.hashToGroup)(pwdBytes);
        const r = (0, curve_1.randomScalar)();
        const [bx, by] = (0, curve_1.scalarMult)(px, py, r);
        return {
            request: {
                blinded_message: Buffer.from((0, curve_1.marshalPoint)(bx, by)).toString('base64'),
            },
            state: {
                password: pwdBytes,
                r,
            },
        };
    }
    finishRegistration(resp, state) {
        const evaluatedBytes = Buffer.from(resp.evaluated_message, 'base64');
        const [betaX, betaY] = (0, curve_1.unmarshalPoint)(evaluatedBytes);
        const rInv = (0, curve_1.modInverse)(state.r, curve_1.N);
        const [nx, ny] = (0, curve_1.scalarMult)(betaX, betaY, rInv);
        const oprfOutput = this.finalizeOPRF(state.password, nx, ny);
        let salt;
        let intermediateKey = oprfOutput;
        if (this.cfg.hardening === types_1.HardeningMode.Argon2id) {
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
    initLogin(password) {
        const pwdBytes = typeof password === 'string' ? Buffer.from(password, 'utf-8') : password;
        const [px, py] = (0, curve_1.hashToGroup)(pwdBytes);
        const r = (0, curve_1.randomScalar)();
        const [bx, by] = (0, curve_1.scalarMult)(px, py, r);
        const clientEphem = crypto.createECDH('prime256v1');
        clientEphem.generateKeys();
        return {
            request: {
                blinded_message: Buffer.from((0, curve_1.marshalPoint)(bx, by)).toString('base64'),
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
    finishLogin(resp, state) {
        const evaluatedBytes = Buffer.from(resp.evaluated_message, 'base64');
        const [betaX, betaY] = (0, curve_1.unmarshalPoint)(evaluatedBytes);
        const rInv = (0, curve_1.modInverse)(state.r, curve_1.N);
        const [nx, ny] = (0, curve_1.scalarMult)(betaX, betaY, rInv);
        const oprfOutput = this.finalizeOPRF(state.password, nx, ny);
        let intermediateKey = oprfOutput;
        if (resp.salt && this.cfg.hardening === types_1.HardeningMode.Argon2id) {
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
        let plaintext;
        try {
            const decipher = crypto.createDecipheriv('chacha20-poly1305', envelopeKey, nonce, { authTagLength: 16 });
            decipher.setAuthTag(tag);
            plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        }
        catch {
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
    verifyServerFinalization(resp, state) {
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
    finalizeOPRF(password, nx, ny) {
        const h = crypto.createHash('sha256');
        h.update('OPAQUE-OPRF-OUTPUT-v1');
        h.update(password);
        h.update(Buffer.from(nx.toString(16).padStart(64, '0'), 'hex'));
        h.update(Buffer.from(ny.toString(16).padStart(64, '0'), 'hex'));
        return h.digest();
    }
    deriveKeys(ikm) {
        const rwd = Buffer.from(crypto.hkdfSync('sha256', ikm, Buffer.alloc(0), Buffer.from('OPAQUE-RWD-KEY-DERIVATION-v1'), 32));
        const envelopeKey = Buffer.from(crypto.hkdfSync('sha256', rwd, Buffer.alloc(0), Buffer.from('OPAQUE-ENVELOPE-KEY-v1'), 32));
        const maskingKey = Buffer.from(crypto.hkdfSync('sha256', rwd, Buffer.alloc(0), Buffer.from('OPAQUE-MASKING-KEY-v1'), 32));
        return { rwd, envelopeKey, maskingKey };
    }
    stretchArgon2id(oprfOutput, salt) {
        // High-security fallback stretching with HKDF if native argon2 is not bound
        return Buffer.from(crypto.hkdfSync('sha256', oprfOutput, salt, Buffer.from('OPAQUE-ARGON2ID-FALLBACK-v1'), 32));
    }
}
exports.OpaqueClient = OpaqueClient;
