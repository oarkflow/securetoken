<?php

require_once __DIR__ . '/../src/Curve.php';
require_once __DIR__ . '/../src/Messages.php';
require_once __DIR__ . '/../src/Client.php';

use SecureToken\Opaque\Client;
use SecureToken\Opaque\ClientConfig;
use SecureToken\Opaque\HardeningMode;

$client = new Client();
list($req, $state) = $client->initRegistration("php-test-password-123");

assert(!empty($req->blinded_message));
$bytes = base64_decode($req->blinded_message);
assert(strlen($bytes) === 65);
assert(ord($bytes[0]) === 0x04);
echo "PHP Registration Init: PASS\n";

list($loginReq, $loginState) = $client->initLogin("php-test-password-123");
assert(!empty($loginReq->blinded_message));
assert(!empty($loginReq->client_ephemeral_public_key));
assert(strlen(base64_decode($loginReq->client_ephemeral_public_key)) === 65);
echo "PHP Login Init: PASS\n";

