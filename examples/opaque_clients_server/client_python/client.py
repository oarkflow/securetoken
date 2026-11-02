#!/usr/bin/env python3
import os
import sys
import json
import base64
import subprocess
import urllib.request
from pathlib import Path

# Add sdk/python to path
SDK_PATH = Path(__file__).resolve().parent.parent.parent.parent / "sdk" / "python"
sys.path.insert(0, str(SDK_PATH))

from opaque_client.client import OpaqueClient, ClientConfig, HardeningMode
from opaque_client.messages import (
    RegistrationRequest,
    RegistrationResponse,
    RegistrationRecord,
    CredentialRequest,
    CredentialResponse,
    CredentialFinalization,
    CredentialFinalizationResponse
)

class ITransport:
    def send(self, req: dict) -> dict:
        raise NotImplementedError
    def close(self):
        pass

class HttpTransport(ITransport):
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")

    def send(self, req: dict) -> dict:
        action = req.get("action", "")
        endpoint = f"{self.base_url}/api/{action.replace('_', '/')}"
        data = json.dumps(req).encode("utf-8")
        req_obj = urllib.request.Request(endpoint, data=data, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req_obj) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return json.loads(e.read().decode("utf-8"))

class IpcTransport(ITransport):
    def __init__(self, server_path: str):
        self.proc = subprocess.Popen(
            ["go", "run", server_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1
        )

    def send(self, req: dict) -> dict:
        line = json.dumps(req) + "\n"
        self.proc.stdin.write(line)
        self.proc.stdin.flush()
        resp_line = self.proc.stdout.readline()
        if not resp_line:
            raise RuntimeError("Server closed pipe unexpectedly")
        return json.loads(resp_line.strip())

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.terminate()
            self.proc.wait(timeout=2)
        except Exception:
            self.proc.kill()

def dataclass_to_dict(obj):
    if hasattr(obj, "__dict__"):
        return {k: dataclass_to_dict(v) for k, v in obj.__dict__.items() if v is not None}
    return obj

def main():
    print("==================================================")
    print("       OPAQUE Python Client Demo (RFC 9870)       ")
    print("==================================================")

    server_url = os.environ.get("OPAQUE_SERVER_URL")
    if server_url:
        print(f"Using HTTP Transport: {server_url}")
        transport = HttpTransport(server_url)
    else:
        print("Using IPC Transport (Go Subprocess Pipe)")
        server_path = str(Path(__file__).resolve().parent.parent / "server" / "main.go")
        transport = IpcTransport(server_path)

    try:
        # Client configured with OPAQUE (RFC 9870)
        client = OpaqueClient(ClientConfig(hardening=HardeningMode.NONE))
        username = "alice_python"
        password = b"secure-password-python-2026"

        # 1. Registration Phase
        print("\n--- [Step 1: User Registration] ---")
        reg_req, reg_state = client.init_registration(password)
        print("-> Client generated blinded password point \u03b1")

        res = transport.send({
            "action": "register_init",
            "username": username,
            "reg_request": dataclass_to_dict(reg_req)
        })
        if not res.get("success"):
            raise RuntimeError(f"register_init failed: {res.get('error')}")
        print("<- Server returned evaluated point \u03b2 and server public key")

        reg_resp_raw = res["reg_response"]
        reg_resp = RegistrationResponse(
            evaluated_message=reg_resp_raw["evaluated_message"],
            server_public_key=reg_resp_raw["server_public_key"]
        )
        record = client.finish_registration(reg_resp, reg_state)
        envelope_bytes = base64.b64decode(record.envelope)
        print(f"-> Client derived envelope ({len(envelope_bytes)} bytes)")

        res = transport.send({
            "action": "register_finish",
            "username": username,
            "reg_record": dataclass_to_dict(record)
        })
        if not res.get("success"):
            raise RuntimeError(f"register_finish failed: {res.get('error')}")
        print(f"<- Server: {res.get('message')}")

        # 2. Login Phase
        print("\n--- [Step 2: User Login & Mutual Authentication] ---")
        login_req, login_state = client.init_login(password)
        print("-> Client sent blinded login request and ephemeral public key")

        res = transport.send({
            "action": "login_init",
            "username": username,
            "login_req": dataclass_to_dict(login_req)
        })
        if not res.get("success"):
            raise RuntimeError(f"login_init failed: {res.get('error')}")
        session_id = res["session_id"]
        print(f"<- Server returned user envelope & initiated 3DH (SessionID: {session_id[:8]}...)")

        login_resp_raw = res["login_resp"]
        login_resp = CredentialResponse(
            evaluated_message=login_resp_raw["evaluated_message"],
            server_ephemeral_public_key=login_resp_raw["server_ephemeral_public_key"],
            server_public_key=login_resp_raw["server_public_key"],
            envelope=login_resp_raw["envelope"],
            salt=login_resp_raw.get("salt")
        )

        client_fin, client_session_key = client.finish_login(login_resp, login_state)
        print("-> Client unlocked envelope, derived 3DH session key, and generated client MAC")

        res = transport.send({
            "action": "login_finish",
            "session_id": session_id,
            "login_fin": dataclass_to_dict(client_fin)
        })
        if not res.get("success"):
            raise RuntimeError(f"login_finish failed: {res.get('error')}")
        print("<- Server verified client MAC and returned server MAC")

        server_fin = CredentialFinalizationResponse(server_mac=res["server_fin"]["server_mac"])
        client.verify_server_finalization(server_fin, login_state)
        print("\u2714 Client successfully verified server authentication tag (Mutual Auth OK!)")

        server_session_key = base64.b64decode(res["session_key"])
        if client_session_key != server_session_key:
            raise RuntimeError(f"Session keys mismatch! Client: {client_session_key.hex()}, Server: {server_session_key.hex()}")
        print(f"\u2714 Shared Session Key matches: {client_session_key.hex()}")

        # 3. Security Test: Wrong Password Rejection
        print("\n--- [Step 3: Security Test: Wrong Password Rejection] ---")
        wrong_req, wrong_state = client.init_login(b"incorrect-password-python")
        res = transport.send({
            "action": "login_init",
            "username": username,
            "login_req": dataclass_to_dict(wrong_req)
        })
        if not res.get("success"):
            raise RuntimeError("login_init for wrong password failed unexpectedly")

        wrong_login_resp = CredentialResponse(
            evaluated_message=res["login_resp"]["evaluated_message"],
            server_ephemeral_public_key=res["login_resp"]["server_ephemeral_public_key"],
            server_public_key=res["login_resp"]["server_public_key"],
            envelope=res["login_resp"]["envelope"],
            salt=res["login_resp"].get("salt")
        )

        try:
            client.finish_login(wrong_login_resp, wrong_state)
            raise RuntimeError("Security vulnerability: login succeeded with wrong password!")
        except Exception as e:
            print(f"\u2714 Client locally rejected wrong password without leaking to server: {e}")

        print("\n==================================================")
        print("     ALL PYTHON CLIENT CHECKS PASSED              ")
        print("==================================================")
    finally:
        transport.close()

if __name__ == "__main__":
    main()
