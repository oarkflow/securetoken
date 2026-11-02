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
exports.randomScalar = exports.unmarshalPoint = exports.marshalPoint = exports.hashToGroup = exports.scalarMult = exports.modInverse = exports.modPow = exports.Gy = exports.Gx = exports.N = exports.B = exports.P = void 0;
const crypto = __importStar(require("crypto"));
exports.P = BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
exports.B = BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
exports.N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
exports.Gx = BigInt('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296');
exports.Gy = BigInt('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5');
function modPow(base, exp, mod) {
    let res = 1n;
    base = ((base % mod) + mod) % mod;
    while (exp > 0n) {
        if (exp & 1n)
            res = (res * base) % mod;
        base = (base * base) % mod;
        exp >>= 1n;
    }
    return res;
}
exports.modPow = modPow;
function modInverse(val, mod) {
    return modPow(val, mod - 2n, mod);
}
exports.modInverse = modInverse;
function double(x, y, z) {
    if (z === 0n)
        return [0n, 0n, 0n];
    const s = (4n * x * y * y) % exports.P;
    const m = (3n * (x - z * z) * (x + z * z)) % exports.P;
    const nx = ((m * m - 2n * s) % exports.P + exports.P) % exports.P;
    const y4 = modPow(y, 4n, exports.P);
    const ny = ((m * (s - nx) - 8n * y4) % exports.P + exports.P) % exports.P;
    const nz = (2n * y * z) % exports.P;
    return [nx, ny, nz];
}
function add(x1, y1, z1, x2, y2, z2) {
    if (z1 === 0n)
        return [x2, y2, z2];
    if (z2 === 0n)
        return [x1, y1, z1];
    const u1 = (x1 * modPow(z2, 2n, exports.P)) % exports.P;
    const u2 = (x2 * modPow(z1, 2n, exports.P)) % exports.P;
    const s1 = (y1 * modPow(z2, 3n, exports.P)) % exports.P;
    const s2 = (y2 * modPow(z1, 3n, exports.P)) % exports.P;
    if (u1 === u2) {
        if (s1 !== s2)
            return [0n, 0n, 0n];
        return double(x1, y1, z1);
    }
    const h = ((u2 - u1) % exports.P + exports.P) % exports.P;
    const r = ((s2 - s1) % exports.P + exports.P) % exports.P;
    const h2 = (h * h) % exports.P;
    const h3 = (h * h2) % exports.P;
    const nx = ((r * r - h3 - 2n * u1 * h2) % exports.P + exports.P) % exports.P;
    const ny = ((r * (u1 * h2 - nx) - s1 * h3) % exports.P + exports.P) % exports.P;
    const nz = (h * z1 * z2) % exports.P;
    return [nx, ny, nz];
}
function scalarMult(x, y, k) {
    let rx = 0n, ry = 0n, rz = 0n;
    let bx = x, by = y, bz = 1n;
    let scalar = ((k % exports.N) + exports.N) % exports.N;
    while (scalar > 0n) {
        if (scalar & 1n) {
            [rx, ry, rz] = add(rx, ry, rz, bx, by, bz);
        }
        [bx, by, bz] = double(bx, by, bz);
        scalar >>= 1n;
    }
    if (rz === 0n)
        return [0n, 0n];
    const invZ = modInverse(rz, exports.P);
    const invZ2 = (invZ * invZ) % exports.P;
    const invZ3 = (invZ2 * invZ) % exports.P;
    return [(rx * invZ2) % exports.P, (ry * invZ3) % exports.P];
}
exports.scalarMult = scalarMult;
function hashToGroup(data) {
    let counter = 0;
    while (true) {
        const h = crypto.createHash('sha256');
        h.update('OPAQUE-P256-HASH-TO-GROUP-v1');
        h.update(data);
        const buf = Buffer.alloc(4);
        buf.writeUInt32BE(counter, 0);
        h.update(buf);
        const digest = h.digest();
        const x = BigInt('0x' + digest.toString('hex')) % exports.P;
        let rhs = (modPow(x, 3n, exports.P) - (3n * x) % exports.P + exports.B) % exports.P;
        if (rhs < 0n)
            rhs += exports.P;
        const y = modPow(rhs, (exports.P + 1n) / 4n, exports.P);
        if (modPow(y, 2n, exports.P) === rhs) {
            return [x, y];
        }
        counter++;
    }
}
exports.hashToGroup = hashToGroup;
function marshalPoint(x, y) {
    const out = new Uint8Array(65);
    out[0] = 0x04;
    const xHex = x.toString(16).padStart(64, '0');
    const yHex = y.toString(16).padStart(64, '0');
    Buffer.from(xHex, 'hex').copy(out, 1);
    Buffer.from(yHex, 'hex').copy(out, 33);
    return out;
}
exports.marshalPoint = marshalPoint;
function unmarshalPoint(bytes) {
    if (bytes.length !== 65 || bytes[0] !== 0x04) {
        throw new Error('invalid uncompressed EC point');
    }
    const x = BigInt('0x' + Buffer.from(bytes.slice(1, 33)).toString('hex'));
    const y = BigInt('0x' + Buffer.from(bytes.slice(33, 65)).toString('hex'));
    return [x, y];
}
exports.unmarshalPoint = unmarshalPoint;
function randomScalar() {
    while (true) {
        const bytes = crypto.randomBytes(32);
        const r = BigInt('0x' + bytes.toString('hex')) % exports.N;
        if (r > 0n)
            return r;
    }
}
exports.randomScalar = randomScalar;
