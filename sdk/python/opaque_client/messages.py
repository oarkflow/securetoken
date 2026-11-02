from dataclasses import dataclass
from typing import Optional

@dataclass
class RegistrationRequest:
    blinded_message: str

@dataclass
class RegistrationResponse:
    evaluated_message: str
    server_public_key: str

@dataclass
class RegistrationRecord:
    client_public_key: str
    masking_key: str
    envelope: str
    salt: Optional[str] = None

@dataclass
class CredentialRequest:
    blinded_message: str
    client_ephemeral_public_key: str

@dataclass
class CredentialResponse:
    evaluated_message: str
    server_ephemeral_public_key: str
    server_public_key: str
    envelope: str
    salt: Optional[str] = None

@dataclass
class CredentialFinalization:
    client_mac: str

@dataclass
class CredentialFinalizationResponse:
    server_mac: str

