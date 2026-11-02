export interface RegistrationRequest {
    blinded_message: string;
}
export interface RegistrationResponse {
    evaluated_message: string;
    server_public_key: string;
}
export interface RegistrationRecord {
    client_public_key: string;
    masking_key: string;
    envelope: string;
    salt?: string;
}
export interface CredentialRequest {
    blinded_message: string;
    client_ephemeral_public_key: string;
}
export interface CredentialResponse {
    evaluated_message: string;
    server_ephemeral_public_key: string;
    server_public_key: string;
    envelope: string;
    salt?: string;
}
export interface CredentialFinalization {
    client_mac: string;
}
export interface CredentialFinalizationResponse {
    server_mac: string;
}
export declare enum HardeningMode {
    None = 0,
    Argon2id = 1
}
export interface ClientConfig {
    hardening: HardeningMode;
    argon2idMemory?: number;
    argon2idTime?: number;
    argon2idThreads?: number;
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
