import * as crypto from 'crypto';

export const P = BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
export const B = BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
export const N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
export const Gx = BigInt('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296');
export const Gy = BigInt('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5');

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
    let res = 1n;
    base = ((base % mod) + mod) % mod;
    while (exp > 0n) {
        if (exp & 1n) res = (res * base) % mod;
        base = (base * base) % mod;
        exp >>= 1n;
    }
    return res;
}

export function modInverse(val: bigint, mod: bigint): bigint {
    return modPow(val, mod - 2n, mod);
}

function double(x: bigint, y: bigint, z: bigint): [bigint, bigint, bigint] {
    if (z === 0n) return [0n, 0n, 0n];
    const s = (4n * x * y * y) % P;
    const m = (3n * (x - z * z) * (x + z * z)) % P;
    const nx = ((m * m - 2n * s) % P + P) % P;
    const y4 = modPow(y, 4n, P);
    const ny = ((m * (s - nx) - 8n * y4) % P + P) % P;
    const nz = (2n * y * z) % P;
    return [nx, ny, nz];
}

function add(x1: bigint, y1: bigint, z1: bigint, x2: bigint, y2: bigint, z2: bigint): [bigint, bigint, bigint] {
    if (z1 === 0n) return [x2, y2, z2];
    if (z2 === 0n) return [x1, y1, z1];
    const u1 = (x1 * modPow(z2, 2n, P)) % P;
    const u2 = (x2 * modPow(z1, 2n, P)) % P;
    const s1 = (y1 * modPow(z2, 3n, P)) % P;
    const s2 = (y2 * modPow(z1, 3n, P)) % P;
    if (u1 === u2) {
        if (s1 !== s2) return [0n, 0n, 0n];
        return double(x1, y1, z1);
    }
    const h = ((u2 - u1) % P + P) % P;
    const r = ((s2 - s1) % P + P) % P;
    const h2 = (h * h) % P;
    const h3 = (h * h2) % P;
    const nx = ((r * r - h3 - 2n * u1 * h2) % P + P) % P;
    const ny = ((r * (u1 * h2 - nx) - s1 * h3) % P + P) % P;
    const nz = (h * z1 * z2) % P;
    return [nx, ny, nz];
}

export function scalarMult(x: bigint, y: bigint, k: bigint): [bigint, bigint] {
    let rx = 0n, ry = 0n, rz = 0n;
    let bx = x, by = y, bz = 1n;
    let scalar = ((k % N) + N) % N;
    while (scalar > 0n) {
        if (scalar & 1n) {
            [rx, ry, rz] = add(rx, ry, rz, bx, by, bz);
        }
        [bx, by, bz] = double(bx, by, bz);
        scalar >>= 1n;
    }
    if (rz === 0n) return [0n, 0n];
    const invZ = modInverse(rz, P);
    const invZ2 = (invZ * invZ) % P;
    const invZ3 = (invZ2 * invZ) % P;
    return [(rx * invZ2) % P, (ry * invZ3) % P];
}

export function hashToGroup(data: Uint8Array): [bigint, bigint] {
    let counter = 0;
    while (true) {
        const h = crypto.createHash('sha256');
        h.update('OPAQUE-P256-HASH-TO-GROUP-v1');
        h.update(data);
        const buf = Buffer.alloc(4);
        buf.writeUInt32BE(counter, 0);
        h.update(buf);

        const digest = h.digest();
        const x = BigInt('0x' + digest.toString('hex')) % P;
        let rhs = (modPow(x, 3n, P) - (3n * x) % P + B) % P;
        if (rhs < 0n) rhs += P;

        const y = modPow(rhs, (P + 1n) / 4n, P);
        if (modPow(y, 2n, P) === rhs) {
            return [x, y];
        }
        counter++;
    }
}

export function marshalPoint(x: bigint, y: bigint): Uint8Array {
    const out = new Uint8Array(65);
    out[0] = 0x04;
    const xHex = x.toString(16).padStart(64, '0');
    const yHex = y.toString(16).padStart(64, '0');
    Buffer.from(xHex, 'hex').copy(out, 1);
    Buffer.from(yHex, 'hex').copy(out, 33);
    return out;
}

export function unmarshalPoint(bytes: Uint8Array): [bigint, bigint] {
    if (bytes.length !== 65 || bytes[0] !== 0x04) {
        throw new Error('invalid uncompressed EC point');
    }
    const x = BigInt('0x' + Buffer.from(bytes.slice(1, 33)).toString('hex'));
    const y = BigInt('0x' + Buffer.from(bytes.slice(33, 65)).toString('hex'));
    return [x, y];
}

export function randomScalar(): bigint {
    while (true) {
        const bytes = crypto.randomBytes(32);
        const r = BigInt('0x' + bytes.toString('hex')) % N;
        if (r > 0n) return r;
    }
}

