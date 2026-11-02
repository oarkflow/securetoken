import { RegistrationRequest, RegistrationResponse, RegistrationRecord, CredentialRequest, CredentialResponse, CredentialFinalization, CredentialFinalizationResponse, ClientConfig, ClientRegistrationState, ClientLoginState } from './types';
export declare class OpaqueClient {
    private cfg;
    constructor(cfg?: Partial<ClientConfig>);
    initRegistration(password: string | Uint8Array): {
        request: RegistrationRequest;
        state: ClientRegistrationState;
    };
    finishRegistration(resp: RegistrationResponse, state: ClientRegistrationState): RegistrationRecord;
    initLogin(password: string | Uint8Array): {
        request: CredentialRequest;
        state: ClientLoginState;
    };
    finishLogin(resp: CredentialResponse, state: ClientLoginState): {
        finalization: CredentialFinalization;
        sessionKey: Uint8Array;
    };
    verifyServerFinalization(resp: CredentialFinalizationResponse, state: ClientLoginState): void;
    private finalizeOPRF;
    private deriveKeys;
    private stretchArgon2id;
}
