import base64
import json
import subprocess
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from opaque_client import OpaqueClient, ClientConfig, HardeningMode

def main():
    print("--- Testing Python Client against Go OPAQUE Server ---")

    go_proc = subprocess.Popen(
        ["go", "run", "examples/opaque_cross_lang/main.go"],
        cwd=os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )

    def send_cmd(cmd):
        go_proc.stdin.write(json.dumps(cmd) + "\n")
        go_proc.stdin.flush()
        line = go_proc.stdout.readline()
        return json.loads(line)

    client = OpaqueClient(ClientConfig(hardening=HardeningMode.ARGON2ID, argon2id_memory=8 * 1024, argon2id_time=1, argon2id_threads=1))
    password = "python-client-secret-passphrase-2026"

    # 1. Registration Init
    reg_req, reg_state = client.init_registration(password)

    # 2. Server Registration Response
    reg_res = send_cmd({
        "action": "register_init",
        "reg_request": {
            "blinded_message": reg_req.blinded_message,
        }
    })
    assert reg_res["success"], reg_res.get("error")
    print("1. Server Registration Response received")

    from opaque_client import RegistrationResponse
    # 3. Client Finish Registration
    record = client.finish_registration(
        RegistrationResponse(
            evaluated_message=reg_res["reg_response"]["evaluated_message"],
            server_public_key=reg_res["reg_response"]["server_public_key"]
        ),
        reg_state
    )
    print("2. Client Envelope created")

    # 4. Login Init
    login_req, login_state = client.init_login(password)

    # 5. Server Credential Response
    login_res = send_cmd({
        "action": "login_init",
        "login_req": {
            "blinded_message": login_req.blinded_message,
            "client_ephemeral_public_key": login_req.client_ephemeral_public_key
        },
        "reg_record": {
            "client_public_key": record.client_public_key,
            "masking_key": record.masking_key,
            "envelope": record.envelope,
            "salt": record.salt
        }
    })
    assert login_res["success"], login_res.get("error")
    print("3. Server Credential Response received")

    from opaque_client import CredentialResponse
    # 6. Client Finish Login
    client_fin, session_key = client.finish_login(
        CredentialResponse(
            evaluated_message=login_res["login_resp"]["evaluated_message"],
            server_ephemeral_public_key=login_res["login_resp"]["server_ephemeral_public_key"],
            server_public_key=login_res["login_resp"]["server_public_key"],
            envelope=login_res["login_resp"]["envelope"],
            salt=login_res["login_resp"].get("salt")
        ),
        login_state
    )
    print("4. Client Envelope decrypted & 3DH session key computed")

    # 7. Server Finish Login
    fin_res = send_cmd({
        "action": "login_finish",
        "login_fin": {
            "client_mac": client_fin.client_mac
        },
        "server_state": login_res["server_state"]
    })
    assert fin_res["success"], fin_res.get("error")
    print("5. Server verified client authentication tag")

    from opaque_client import CredentialFinalizationResponse
    # 8. Client Verify Server
    client.verify_server_finalization(
        CredentialFinalizationResponse(server_mac=fin_res["server_mac"]),
        login_state
    )
    print("6. Client verified server authentication tag (Mutual Auth OK!)")

    # 9. Compare Session Keys
    client_hex = session_key.hex()
    server_hex = base64.b64decode(fin_res["session_key"]).hex()
    assert client_hex == server_hex, f"Mismatch: {client_hex} != {server_hex}"

    print(f"7. Shared Session Keys MATCH EXACTLY: {client_hex}")

    # 10. Test Wrong Password Handling
    print("8. Testing Wrong Password Handling...")
    wrong_req, wrong_state = client.init_login("completely-wrong-password-2026")
    wrong_res = send_cmd({
        "action": "login_init",
        "login_req": {
            "blinded_message": wrong_req.blinded_message,
            "client_ephemeral_public_key": wrong_req.client_ephemeral_public_key
        },
        "reg_record": {
            "client_public_key": record.client_public_key,
            "masking_key": record.masking_key,
            "envelope": record.envelope,
            "salt": record.salt
        }
    })
    assert wrong_res["success"], wrong_res.get("error")

    caught_error = False
    try:
        client.finish_login(
            CredentialResponse(
                evaluated_message=wrong_res["login_resp"]["evaluated_message"],
                server_ephemeral_public_key=wrong_res["login_resp"]["server_ephemeral_public_key"],
                server_public_key=wrong_res["login_resp"]["server_public_key"],
                envelope=wrong_res["login_resp"]["envelope"],
                salt=wrong_res["login_resp"].get("salt")
            ),
            wrong_state
        )
    except ValueError as e:
        caught_error = True
        assert "envelope decryption failed" in str(e)

    assert caught_error, "Expected ValueError on wrong password"
    print("9. Client correctly rejected wrong password locally")

    print("--- Python Client E2E: ALL TESTS PASSED ---")

    go_proc.kill()

if __name__ == "__main__":
    main()
