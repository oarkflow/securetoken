export interface RegistrationRequest {
    blinded_message: string; // Base64 uncompressed SEC1 point (65 bytes)
}

export interface RegistrationResponse {
    evaluated_message: string; // Base64
    server_public_key: string;  // Base64
}

export interface RegistrationRecord {
    client_public_key: string; // Base64
    masking_key: string;       // Base64
    envelope: string;          // Base64 (nonce + ciphertext + tag)
    salt?: string;             // Base64 (optional client-side Argon2id salt)
}

export interface CredentialRequest {
    blinded_message: string;             // Base64
    client_ephemeral_public_key: string; // Base64
}

export interface CredentialResponse {
    evaluated_message: string;           // Base64
    server_ephemeral_public_key: string; // Base64
    server_public_key: string;           // Base64
    envelope: string;                    // Base64
    salt?: string;                       // Base64
}

export interface CredentialFinalization {
    client_mac: string; // Base64
}

export interface CredentialFinalizationResponse {
    server_mac: string; // Base64
}

export enum HardeningMode {
    None = 0,
    Argon2id = 1,
}

export interface ClientConfig {
    hardening: HardeningMode;
    argon2idMemory?: number;  // in KiB (default: 64*1024)
    argon2idTime?: number;    // passes (default: 3)
    argon2idThreads?: number; // threads (default: 1)
}

export interface ClientRegistrationState {
    password: Uint8Array;
    r: bigint;
}

export interface ClientLoginState {
    password: Uint8Array;
    r: bigint;
    clientEphemPriv: Uint8Array;
    clientEphemPub: Uint8Array;
    serverEphemPub?: Uint8Array;
    serverMacKey?: Uint8Array;
    sessionKey?: Uint8Array;
}

