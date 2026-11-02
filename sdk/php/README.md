# securetoken/opaque-client (PHP SDK)

Zero-Knowledge, Memory-DoS-Immune OPAQUE (RFC 9870) client SDK for PHP 8.2+.

## Installation

```bash
composer require securetoken/opaque-client
```

## Quickstart

```php
use SecureToken\Opaque\Client;
use SecureToken\Opaque\RegistrationResponse;
use SecureToken\Opaque\CredentialResponse;
use SecureToken\Opaque\CredentialFinalizationResponse;

$client = new Client();
$password = 'user-secret-password-2026';

// --- 1. Registration ---
list($regReq, $regState) = $client->initRegistration($password);

// Send $regReq->blinded_message to your auth server...
// $regResp = $api->post('/register/init', $regReq);

$record = $client->finishRegistration($regResp, $regState);
// Send $record to server to store in DB

// --- 2. Login ---
list($loginReq, $loginState) = $client->initLogin($password);

// Send $loginReq to server...
// $loginResp = $api->post('/login/init', $loginReq);

list($finalization, $sessionKey) = $client->finishLogin($loginResp, $loginState);

// Send $finalization->client_mac to server...
// $finalResp = $api->post('/login/finish', $finalization);

// Mutually authenticate server
$client->verifyServerFinalization($finalResp, $loginState);

echo 'Mutually authenticated session key: ' . bin2hex($sessionKey) . PHP_EOL;
```

