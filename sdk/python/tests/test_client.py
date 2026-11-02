import base64
import sys
import os

# Add parent directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from opaque_client import OpaqueClient, ClientConfig, HardeningMode

def test_registration_init():
    client = OpaqueClient()
    req, state = client.init_registration("py-test-password-123")
    assert req.blinded_message is not None
    decoded = base64.b64decode(req.blinded_message)
    assert len(decoded) == 65
    assert decoded[0] == 0x04
    print("Python Registration Init: PASS")

def test_login_init():
    client = OpaqueClient()
    req, state = client.init_login("py-test-password-123")
    assert req.blinded_message is not None
    assert req.client_ephemeral_public_key is not None
    assert len(base64.b64decode(req.client_ephemeral_public_key)) == 65
    print("Python Login Init: PASS")

if __name__ == "__main__":
    test_registration_init()
    test_login_init()

