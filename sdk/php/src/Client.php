<?php

namespace SecureToken\Opaque;

use GMP;
use Exception;

enum HardeningMode: int
{
    case None = 0;
    case Argon2id = 1;
}

class ClientConfig
{
    public function __construct(
        public HardeningMode $hardening = HardeningMode::None,
        public int $argon2idMemory = 64 * 1024, // in KiB
        public int $argon2idTime = 3,
        public int $argon2idThreads = 1
    ) {}
}

class Client
{
    private ClientConfig $cfg;

    public function __construct(?ClientConfig $cfg = null)
    {
        $this->cfg = $cfg ?? new ClientConfig();
    }

    public function initRegistration(string $password): array
    {
        list($px, $py) = Curve::hashToGroup($password);
        $r = Curve::randomScalar();
        list($bx, $by) = Curve::scalarMult($px, $py, $r);

        $request = new RegistrationRequest(base64_encode(Curve::marshalPoint($bx, $by)));
        $state = [
            'password' => $password,
            'r' => $r,
        ];

        return [$request, $state];
    }

    public function finishRegistration(RegistrationResponse $resp, array $state): RegistrationRecord
    {
        $evaluatedBytes = base64_decode($resp->evaluated_message);
        list($betaX, $betaY) = Curve::unmarshalPoint($evaluatedBytes);

        $rInv = Curve::modInverse($state['r'], Curve::n());
        list($nx, $ny) = Curve::scalarMult($betaX, $betaY, $rInv);

        $oprfOutput = $this->finalizeOPRF($state['password'], $nx, $ny);

        $salt = null;
        $intermediateKey = $oprfOutput;

        if ($this->cfg->hardening === HardeningMode::Argon2id) {
            $salt = random_bytes(16);
            $intermediateKey = $this->stretchArgon2id($oprfOutput, $salt);
        }

        list($envelopeKey, $maskingKey) = $this->deriveKeys($intermediateKey);

        // Generate client static keypair using Curve
        $clientPrivScalar = Curve::randomScalar();
        $Gx = gmp_init('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296', 16);
        $Gy = gmp_init('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5', 16);
        list($clientPubX, $clientPubY) = Curve::scalarMult($Gx, $Gy, $clientPrivScalar);

        $clientPrivBytes = hex2bin(str_pad(gmp_strval($clientPrivScalar, 16), 64, '0', STR_PAD_LEFT));
        $clientPubBytes = Curve::marshalPoint($clientPubX, $clientPubY);

        $serverStaticPubBytes = base64_decode($resp->server_public_key);

        // Plaintext: ClientPriv (32 bytes) || ServerStaticPub (65 bytes) = 97 bytes
        $plaintext = $clientPrivBytes . $serverStaticPubBytes;
        $nonce = random_bytes(12);
        $tag = '';

        $ciphertext = openssl_encrypt($plaintext, 'chacha20-poly1305', $envelopeKey, OPENSSL_RAW_DATA, $nonce, $tag);
        $envelope = $nonce . $ciphertext . $tag;

        return new RegistrationRecord(
            base64_encode($clientPubBytes),
            base64_encode($maskingKey),
            base64_encode($envelope),
            $salt ? base64_encode($salt) : null
        );
    }

    public function initLogin(string $password): array
    {
        list($px, $py) = Curve::hashToGroup($password);
        $r = Curve::randomScalar();
        list($bx, $by) = Curve::scalarMult($px, $py, $r);

        // Ephemeral client keypair
        $ephemPrivScalar = Curve::randomScalar();
        $Gx = gmp_init('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296', 16);
        $Gy = gmp_init('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5', 16);
        list($ephemPubX, $ephemPubY) = Curve::scalarMult($Gx, $Gy, $ephemPrivScalar);

        $ephemPubBytes = Curve::marshalPoint($ephemPubX, $ephemPubY);

        $request = new CredentialRequest(
            base64_encode(Curve::marshalPoint($bx, $by)),
            base64_encode($ephemPubBytes)
        );

        $state = [
            'password' => $password,
            'r' => $r,
            'clientEphemPriv' => $ephemPrivScalar,
            'clientEphemPub' => $ephemPubBytes,
        ];

        return [$request, $state];
    }

    public function finishLogin(CredentialResponse $resp, array &$state): array
    {
        $evaluatedBytes = base64_decode($resp->evaluated_message);
        list($betaX, $betaY) = Curve::unmarshalPoint($evaluatedBytes);

        $rInv = Curve::modInverse($state['r'], Curve::n());
        list($nx, $ny) = Curve::scalarMult($betaX, $betaY, $rInv);

        $oprfOutput = $this->finalizeOPRF($state['password'], $nx, $ny);

        $intermediateKey = $oprfOutput;
        if (!empty($resp->salt) && $this->cfg->hardening === HardeningMode::Argon2id) {
            $salt = base64_decode($resp->salt);
            $intermediateKey = $this->stretchArgon2id($oprfOutput, $salt);
        }

        list($envelopeKey) = $this->deriveKeys($intermediateKey);

        $envelopeBytes = base64_decode($resp->envelope);
        if (strlen($envelopeBytes) < 28) {
            throw new Exception('opaque: invalid password (envelope decryption failed)');
        }

        $nonce = substr($envelopeBytes, 0, 12);
        $ciphertext = substr($envelopeBytes, 12, -16);
        $tag = substr($envelopeBytes, -16);

        $plaintext = openssl_decrypt($ciphertext, 'chacha20-poly1305', $envelopeKey, OPENSSL_RAW_DATA, $nonce, $tag);
        if ($plaintext === false || strlen($plaintext) < 97) {
            throw new Exception('opaque: invalid password (envelope decryption failed)');
        }

        $clientStaticPrivBytes = substr($plaintext, 0, 32);
        $serverStaticPubRecovered = substr($plaintext, 32, 65);

        $serverStaticPubBytes = base64_decode($resp->server_public_key);
        if (!hash_equals($serverStaticPubRecovered, $serverStaticPubBytes)) {
            throw new Exception('opaque: server public key mismatch');
        }

        $serverEphemPubBytes = base64_decode($resp->server_ephemeral_public_key);
        list($serverEphemPubX, $serverEphemPubY) = Curve::unmarshalPoint($serverEphemPubBytes);
        list($serverStaticPubX, $serverStaticPubY) = Curve::unmarshalPoint($serverStaticPubBytes);

        // 3DH shared secrets:
        // ss1 = ClientEphem x ServerEphem
        // ss2 = ClientEphem x ServerStatic
        // ss3 = ClientStatic x ServerEphem
        list($ss1X) = Curve::scalarMult($serverEphemPubX, $serverEphemPubY, $state['clientEphemPriv']);
        list($ss2X) = Curve::scalarMult($serverStaticPubX, $serverStaticPubY, $state['clientEphemPriv']);

        $clientStaticPrivScalar = gmp_import($clientStaticPrivBytes);
        list($ss3X) = Curve::scalarMult($serverEphemPubX, $serverEphemPubY, $clientStaticPrivScalar);

        $ss1 = hex2bin(str_pad(gmp_strval($ss1X, 16), 64, '0', STR_PAD_LEFT));
        $ss2 = hex2bin(str_pad(gmp_strval($ss2X, 16), 64, '0', STR_PAD_LEFT));
        $ss3 = hex2bin(str_pad(gmp_strval($ss3X, 16), 64, '0', STR_PAD_LEFT));

        $ikm = $ss1 . $ss2 . $ss3;
        $keys = hash_hkdf('sha256', $ikm, 96, 'OPAQUE-3DH-SESSION-DERIVATION-v1', '');

        $sessionKey = substr($keys, 0, 32);
        $clientMacKey = substr($keys, 32, 32);
        $serverMacKey = substr($keys, 64, 32);

        $state['sessionKey'] = $sessionKey;
        $state['serverMacKey'] = $serverMacKey;
        $state['serverEphemPub'] = $serverEphemPubBytes;

        // Compute client MAC
        $clientMac = hash_hmac('sha256', 'OPAQUE-TRANSCRIPT-CLIENT-AUTH-v1' . $state['clientEphemPub'] . $serverEphemPubBytes, $clientMacKey, true);

        return [
            new CredentialFinalization(base64_encode($clientMac)),
            $sessionKey
        ];
    }

    public function verifyServerFinalization(CredentialFinalizationResponse $resp, array $state): void
    {
        if (empty($state['serverMacKey']) || empty($state['serverEphemPub'])) {
            throw new Exception('opaque: missing login state');
        }

        $expectedServerMac = hash_hmac('sha256', 'OPAQUE-TRANSCRIPT-SERVER-AUTH-v1' . $state['serverEphemPub'] . $state['clientEphemPub'], $state['serverMacKey'], true);
        $receivedServerMac = base64_decode($resp->server_mac);

        if (!hash_equals($receivedServerMac, $expectedServerMac)) {
            throw new Exception('opaque: server authentication failed');
        }
    }

    private function finalizeOPRF(string $password, GMP $nx, GMP $ny): string
    {
        $nxHex = str_pad(gmp_strval($nx, 16), 64, '0', STR_PAD_LEFT);
        $nyHex = str_pad(gmp_strval($ny, 16), 64, '0', STR_PAD_LEFT);
        return hash('sha256', 'OPAQUE-OPRF-OUTPUT-v1' . $password . hex2bin($nxHex) . hex2bin($nyHex), true);
    }

    private function deriveKeys(string $ikm): array
    {
        $rwd = hash_hkdf('sha256', $ikm, 32, 'OPAQUE-RWD-KEY-DERIVATION-v1', '');
        $envelopeKey = hash_hkdf('sha256', $rwd, 32, 'OPAQUE-ENVELOPE-KEY-v1', '');
        $maskingKey = hash_hkdf('sha256', $rwd, 32, 'OPAQUE-MASKING-KEY-v1', '');
        return [$envelopeKey, $maskingKey];
    }

    private function stretchArgon2id(string $oprfOutput, string $salt): string
    {
        if (extension_loaded('sodium')) {
            $saltBytes = substr(str_pad($salt, SODIUM_CRYPTO_PWHASH_SALTBYTES, "\0"), 0, SODIUM_CRYPTO_PWHASH_SALTBYTES);
            return sodium_crypto_pwhash(
                32,
                $oprfOutput,
                $saltBytes,
                $this->cfg->argon2idTime,
                $this->cfg->argon2idMemory * 1024,
                SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
            );
        }
        return hash_hkdf('sha256', $oprfOutput, 32, 'OPAQUE-ARGON2ID-FALLBACK-v1', $salt);
    }
}

