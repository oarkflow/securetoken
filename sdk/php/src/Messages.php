<?php

namespace SecureToken\Opaque;

class RegistrationRequest
{
    public function __construct(public string $blinded_message) {}
}

class RegistrationResponse
{
    public function __construct(
        public string $evaluated_message,
        public string $server_public_key
    ) {}
}

class RegistrationRecord
{
    public function __construct(
        public string $client_public_key,
        public string $masking_key,
        public string $envelope,
        public ?string $salt = null
    ) {}
}

class CredentialRequest
{
    public function __construct(
        public string $blinded_message,
        public string $client_ephemeral_public_key
    ) {}
}

class CredentialResponse
{
    public function __construct(
        public string $evaluated_message,
        public string $server_ephemeral_public_key,
        public string $server_public_key,
        public string $envelope,
        public ?string $salt = null
    ) {}
}

class CredentialFinalization
{
    public function __construct(public string $client_mac) {}
}

class CredentialFinalizationResponse
{
    public function __construct(public string $server_mac) {}
}

