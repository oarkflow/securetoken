import base64
import hashlib
import hmac
import os
from enum import IntEnum
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from .curve import (
    P, N, Gx, Gy,
    scalar_mult, hash_to_group, marshal_point, unmarshal_point,
    random_scalar, mod_inverse
)
from .messages import (
    RegistrationRequest, RegistrationResponse, RegistrationRecord,
    CredentialRequest, CredentialResponse, CredentialFinalization,
    CredentialFinalizationResponse
)

class HardeningMode(IntEnum):
    NONE = 0
    ARGON2ID = 1

class ClientConfig:
    def __init__(
        self,
        hardening: HardeningMode = HardeningMode.NONE,
        argon2id_memory: int = 64 * 1024,
        argon2id_time: int = 3,
        argon2id_threads: int = 1
    ):
        self.hardening = hardening
        self.argon2id_memory = argon2id_memory
        self.argon2id_time = argon2id_time
        self.argon2id_threads = argon2id_threads

class OpaqueClient:
    def __init__(self, cfg: Optional[ClientConfig] = None):
        self.cfg = cfg or ClientConfig()

    def init_registration(self, password: str | bytes) -> tuple[RegistrationRequest, dict]:
        pwd_bytes = password.encode("utf-8") if isinstance(password, str) else password
        px, py = hash_to_group(pwd_bytes)
        r = random_scalar()
        bx, by = scalar_mult(px, py, r)

        req = RegistrationRequest(
            blinded_message=base64.b64encode(marshal_point(bx, by)).decode("utf-8")
        )
        state = {
            "password": pwd_bytes,
            "r": r,
        }
        return req, state

    def finish_registration(self, resp: RegistrationResponse, state: dict) -> RegistrationRecord:
        evaluated_bytes = base64.b64decode(resp.evaluated_message)
        beta_x, beta_y = unmarshal_point(evaluated_bytes)

        r_inv = mod_inverse(state["r"], N)
        nx, ny = scalar_mult(beta_x, beta_y, r_inv)

        oprf_output = self._finalize_oprf(state["password"], nx, ny)

        salt = None
        intermediate_key = oprf_output

        if self.cfg.hardening == HardeningMode.ARGON2ID:
            salt = os.urandom(16)
            intermediate_key = self._stretch_argon2id(oprf_output, salt)

        envelope_key, masking_key = self._derive_keys(intermediate_key)

        # Generate client static keypair
        client_priv_scalar = random_scalar()
        client_pub_x, client_pub_y = scalar_mult(Gx, Gy, client_priv_scalar)
        client_priv_bytes = client_priv_scalar.to_bytes(32, "big")
        client_pub_bytes = marshal_point(client_pub_x, client_pub_y)

        server_static_pub_bytes = base64.b64decode(resp.server_public_key)

        # Plaintext: ClientPriv (32) || ServerStaticPub (65) = 97 bytes
        plaintext = client_priv_bytes + server_static_pub_bytes
        nonce = os.urandom(12)

        chacha = ChaCha20Poly1305(envelope_key)
        ciphertext = chacha.encrypt(nonce, plaintext, None)
        envelope = nonce + ciphertext

        return RegistrationRecord(
            client_public_key=base64.b64encode(client_pub_bytes).decode("utf-8"),
            masking_key=base64.b64encode(masking_key).decode("utf-8"),
            envelope=base64.b64encode(envelope).decode("utf-8"),
            salt=base64.b64encode(salt).decode("utf-8") if salt else None
        )

    def init_login(self, password: str | bytes) -> tuple[CredentialRequest, dict]:
        pwd_bytes = password.encode("utf-8") if isinstance(password, str) else password
        px, py = hash_to_group(pwd_bytes)
        r = random_scalar()
        bx, by = scalar_mult(px, py, r)

        ephem_priv_scalar = random_scalar()
        ephem_pub_x, ephem_pub_y = scalar_mult(Gx, Gy, ephem_priv_scalar)
        ephem_pub_bytes = marshal_point(ephem_pub_x, ephem_pub_y)

        req = CredentialRequest(
            blinded_message=base64.b64encode(marshal_point(bx, by)).decode("utf-8"),
            client_ephemeral_public_key=base64.b64encode(ephem_pub_bytes).decode("utf-8"),
        )
        state = {
            "password": pwd_bytes,
            "r": r,
            "client_ephem_priv": ephem_priv_scalar,
            "client_ephem_pub": ephem_pub_bytes,
        }
        return req, state

    def finish_login(self, resp: CredentialResponse, state: dict) -> tuple[CredentialFinalization, bytes]:
        evaluated_bytes = base64.b64decode(resp.evaluated_message)
        beta_x, beta_y = unmarshal_point(evaluated_bytes)

        r_inv = mod_inverse(state["r"], N)
        nx, ny = scalar_mult(beta_x, beta_y, r_inv)

        oprf_output = self._finalize_oprf(state["password"], nx, ny)

        intermediate_key = oprf_output
        if resp.salt and self.cfg.hardening == HardeningMode.ARGON2ID:
            salt = base64.b64decode(resp.salt)
            intermediate_key = self._stretch_argon2id(oprf_output, salt)

        envelope_key, _ = self._derive_keys(intermediate_key)

        envelope_bytes = base64.b64decode(resp.envelope)
        if len(envelope_bytes) < 28:
            raise ValueError("opaque: invalid password (envelope decryption failed)")

        nonce = envelope_bytes[:12]
        ciphertext = envelope_bytes[12:]

        try:
            chacha = ChaCha20Poly1305(envelope_key)
            plaintext = chacha.decrypt(nonce, ciphertext, None)
        except Exception:
            raise ValueError("opaque: invalid password (envelope decryption failed)")

        if len(plaintext) < 97:
            raise ValueError("opaque: invalid password (envelope decryption failed)")

        client_static_priv_bytes = plaintext[:32]
        server_static_pub_recovered = plaintext[32:97]

        server_static_pub_bytes = base64.b64decode(resp.server_public_key)
        if not hmac.compare_digest(server_static_pub_recovered, server_static_pub_bytes):
            raise ValueError("opaque: server public key mismatch")

        server_ephem_pub_bytes = base64.b64decode(resp.server_ephemeral_public_key)
        server_ephem_pub_x, server_ephem_pub_y = unmarshal_point(server_ephem_pub_bytes)
        server_static_pub_x, server_static_pub_y = unmarshal_point(server_static_pub_bytes)

        # 3DH Shared Secrets
        ss1_x, _ = scalar_mult(server_ephem_pub_x, server_ephem_pub_y, state["client_ephem_priv"])
        ss2_x, _ = scalar_mult(server_static_pub_x, server_static_pub_y, state["client_ephem_priv"])

        client_static_priv_scalar = int.from_bytes(client_static_priv_bytes, "big")
        ss3_x, _ = scalar_mult(server_ephem_pub_x, server_ephem_pub_y, client_static_priv_scalar)

        ss1 = ss1_x.to_bytes(32, "big")
        ss2 = ss2_x.to_bytes(32, "big")
        ss3 = ss3_x.to_bytes(32, "big")

        ikm = ss1 + ss2 + ss3
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=96,
            salt=None,
            info=b"OPAQUE-3DH-SESSION-DERIVATION-v1"
        )
        keys = hkdf.derive(ikm)

        session_key = keys[:32]
        client_mac_key = keys[32:64]
        server_mac_key = keys[64:96]

        state["session_key"] = session_key
        state["server_mac_key"] = server_mac_key
        state["server_ephem_pub"] = server_ephem_pub_bytes

        # Client MAC
        mac = hmac.new(client_mac_key, b"OPAQUE-TRANSCRIPT-CLIENT-AUTH-v1" + state["client_ephem_pub"] + server_ephem_pub_bytes, hashlib.sha256).digest()

        return CredentialFinalization(client_mac=base64.b64encode(mac).decode("utf-8")), session_key

    def verify_server_finalization(self, resp: CredentialFinalizationResponse, state: dict) -> None:
        if "server_mac_key" not in state or "server_ephem_pub" not in state:
            raise ValueError("opaque: missing login state")

        expected_server_mac = hmac.new(
            state["server_mac_key"],
            b"OPAQUE-TRANSCRIPT-SERVER-AUTH-v1" + state["server_ephem_pub"] + state["client_ephem_pub"],
            hashlib.sha256
        ).digest()

        received_server_mac = base64.b64decode(resp.server_mac)
        if not hmac.compare_digest(received_server_mac, expected_server_mac):
            raise ValueError("opaque: server authentication failed")

    def _finalize_oprf(self, password: bytes, nx: int, ny: int) -> bytes:
        h = hashlib.sha256()
        h.update(b"OPAQUE-OPRF-OUTPUT-v1")
        h.update(password)
        h.update(nx.to_bytes(32, "big"))
        h.update(ny.to_bytes(32, "big"))
        return h.digest()

    def _derive_keys(self, ikm: bytes) -> tuple[bytes, bytes]:
        rwd = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"OPAQUE-RWD-KEY-DERIVATION-v1").derive(ikm)
        env_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"OPAQUE-ENVELOPE-KEY-v1").derive(rwd)
        mask_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"OPAQUE-MASKING-KEY-v1").derive(rwd)
        return env_key, mask_key

    def _stretch_argon2id(self, oprf_output: bytes, salt: bytes) -> bytes:
        try:
            from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
            kdf = Argon2id(
                salt=salt,
                length=32,
                iterations=self.cfg.argon2id_time,
                lanes=self.cfg.argon2id_threads,
                memory_cost=self.cfg.argon2id_memory
            )
            return kdf.derive(oprf_output)
        except Exception:
            # Fallback stretching
            return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"OPAQUE-ARGON2ID-FALLBACK-v1").derive(oprf_output)

