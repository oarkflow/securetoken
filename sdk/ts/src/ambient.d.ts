declare module 'crypto' {
    export interface Hash {
        update(data: any): Hash;
        digest(): Buffer;
    }
    export interface Hmac {
        update(data: any): Hmac;
        digest(): Buffer;
    }
    export interface Cipher {
        update(data: Uint8Array | Buffer): Buffer;
        final(): Buffer;
        getAuthTag(): Buffer;
    }
    export interface Decipher {
        setAuthTag(tag: Uint8Array | Buffer): void;
        update(data: Uint8Array | Buffer): Buffer;
        final(): Buffer;
    }
    export interface ECDH {
        generateKeys(): Buffer;
        getPrivateKey(): Buffer;
        getPublicKey(): Buffer;
        setPrivateKey(key: Uint8Array | Buffer): void;
        computeSecret(otherPublicKey: Uint8Array | Buffer): Buffer;
    }
    export function createHash(algorithm: string): Hash;
    export function createHmac(algorithm: string, key: Uint8Array | Buffer): Hmac;
    export function createCipheriv(algorithm: string, key: Uint8Array | Buffer, iv: Uint8Array | Buffer, options?: any): Cipher;
    export function createDecipheriv(algorithm: string, key: Uint8Array | Buffer, iv: Uint8Array | Buffer, options?: any): Decipher;
    export function createECDH(curveName: string): ECDH;
    export function randomBytes(size: number): Buffer;
    export function hkdfSync(digest: string, ikm: Uint8Array | Buffer, salt: Uint8Array | Buffer, info: Uint8Array | Buffer, keylen: number): ArrayBuffer;
    export function timingSafeEqual(a: Uint8Array | Buffer, b: Uint8Array | Buffer): boolean;
}

declare interface Buffer extends Uint8Array {
    toString(encoding?: string): string;
    subarray(start?: number, end?: number): Buffer;
    copy(target: Uint8Array, targetStart?: number, sourceStart?: number, sourceEnd?: number): number;
    writeUInt32BE(value: number, offset?: number): number;
}

declare const Buffer: {
    from(data: any, byteOffset?: any, length?: any): Buffer;
    alloc(size: number): Buffer;
    concat(list: readonly (Uint8Array | Buffer)[]): Buffer;
};
