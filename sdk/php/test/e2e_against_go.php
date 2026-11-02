<?php

require_once __DIR__ . '/../src/Curve.php';
require_once __DIR__ . '/../src/Messages.php';
require_once __DIR__ . '/../src/Client.php';

use SecureToken\Opaque\Client;
use SecureToken\Opaque\ClientConfig;
use SecureToken\Opaque\HardeningMode;
use SecureToken\Opaque\RegistrationResponse;
use SecureToken\Opaque\CredentialResponse;
use SecureToken\Opaque\CredentialFinalizationResponse;

echo "--- Testing PHP Client against Go OPAQUE Server ---\n";

$descriptors = [
    0 => ['pipe', 'r'], // stdin
    1 => ['pipe', 'w'], // stdout
    2 => ['pipe', 'w'], // stderr
];

$cmd = 'go run examples/opaque_cross_lang/main.go';
$proc = proc_open($cmd, $descriptors, $pipes, __DIR__ . '/../../..');
if (!is_resource($proc)) {
    die("Failed to start Go server\n");
}

function sendCmd($pipes, array $cmd): array {
    fwrite($pipes[0], json_encode($cmd) . "\n");
    fflush($pipes[0]);
    $line = fgets($pipes[1]);
    return json_decode($line, true);
}

$client = new Client(new ClientConfig(HardeningMode::Argon2id, 8 * 1024, 1, 1));
$password = "php-client-secret-passphrase-2026";

// 1. Registration Init
list($regReq, $regState) = $client->initRegistration($password);

// 2. Server Registration Response
$regRes = sendCmd($pipes, [
    'action' => 'register_init',
    'reg_request' => [
        'blinded_message' => $regReq->blinded_message,
    ],
]);
assert($regRes['success'] === true);
echo "1. Server Registration Response received\n";

// 3. Client Finish Registration
$record = $client->finishRegistration(
    new RegistrationResponse(
        $regRes['reg_response']['evaluated_message'],
        $regRes['reg_response']['server_public_key']
    ),
    $regState
);
echo "2. Client Envelope created\n";

// 4. Login Init
list($loginReq, $loginState) = $client->initLogin($password);

// 5. Server Credential Response
$loginRes = sendCmd($pipes, [
    'action' => 'login_init',
    'login_req' => [
        'blinded_message' => $loginReq->blinded_message,
        'client_ephemeral_public_key' => $loginReq->client_ephemeral_public_key,
    ],
    'reg_record' => [
        'client_public_key' => $record->client_public_key,
        'masking_key' => $record->masking_key,
        'envelope' => $record->envelope,
        'salt' => $record->salt,
    ],
]);
assert($loginRes['success'] === true);
echo "3. Server Credential Response received\n";

// 6. Client Finish Login
list($clientFin, $sessionKey) = $client->finishLogin(
    new CredentialResponse(
        $loginRes['login_resp']['evaluated_message'],
        $loginRes['login_resp']['server_ephemeral_public_key'],
        $loginRes['login_resp']['server_public_key'],
        $loginRes['login_resp']['envelope'],
        $loginRes['login_resp']['salt'] ?? null
    ),
    $loginState
);
echo "4. Client Envelope decrypted & 3DH session key computed\n";

// 7. Server Finish Login
$finRes = sendCmd($pipes, [
    'action' => 'login_finish',
    'login_fin' => [
        'client_mac' => $clientFin->client_mac,
    ],
    'server_state' => $loginRes['server_state'],
]);
assert($finRes['success'] === true);
echo "5. Server verified client authentication tag\n";

// 8. Client Verify Server
$client->verifyServerFinalization(
    new CredentialFinalizationResponse($finRes['server_mac']),
    $loginState
);
echo "6. Client verified server authentication tag (Mutual Auth OK!)\n";

// 9. Compare Session Keys
$clientHex = bin2hex($sessionKey);
$serverHex = bin2hex(base64_decode($finRes['session_key']));
assert($clientHex === $serverHex, "Session keys mismatch: $clientHex !== $serverHex");

echo "7. Shared Session Keys MATCH EXACTLY: $clientHex\n";

// 10. Test Wrong Password Handling
echo "8. Testing Wrong Password Handling...\n";
list($wrongReq, $wrongState) = $client->initLogin("completely-wrong-password-2026");
$wrongRes = sendCmd($pipes, [
    'action' => 'login_init',
    'login_req' => [
        'blinded_message' => $wrongReq->blinded_message,
        'client_ephemeral_public_key' => $wrongReq->client_ephemeral_public_key,
    ],
    'reg_record' => [
        'client_public_key' => $record->client_public_key,
        'masking_key' => $record->masking_key,
        'envelope' => $record->envelope,
        'salt' => $record->salt,
    ],
]);
assert($wrongRes['success'] === true);

$caughtError = false;
try {
    $client->finishLogin(
        new CredentialResponse(
            $wrongRes['login_resp']['evaluated_message'],
            $wrongRes['login_resp']['server_ephemeral_public_key'],
            $wrongRes['login_resp']['server_public_key'],
            $wrongRes['login_resp']['envelope'],
            $wrongRes['login_resp']['salt'] ?? null
        ),
        $wrongState
    );
} catch (\Exception $e) {
    $caughtError = true;
    assert(str_contains($e->getMessage(), 'envelope decryption failed'));
}
assert($caughtError === true, 'Expected exception on wrong password');
echo "9. Client correctly rejected wrong password locally\n";

echo "--- PHP Client E2E: ALL TESTS PASSED ---\n";

fclose($pipes[0]);
fclose($pipes[1]);
fclose($pipes[2]);
proc_close($proc);
