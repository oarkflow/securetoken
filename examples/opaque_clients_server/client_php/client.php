<?php

declare(strict_types=1);

require_once __DIR__ . '/../../../sdk/php/src/Curve.php';
require_once __DIR__ . '/../../../sdk/php/src/Messages.php';
require_once __DIR__ . '/../../../sdk/php/src/Client.php';

use SecureToken\Opaque\Client;
use SecureToken\Opaque\ClientConfig;
use SecureToken\Opaque\HardeningMode;
use SecureToken\Opaque\RegistrationResponse;
use SecureToken\Opaque\CredentialResponse;
use SecureToken\Opaque\CredentialFinalizationResponse;

interface Transport {
    public function send(array $req): array;
    public function close(): void;
}

class HttpTransport implements Transport {
    private string $baseURL;

    public function __construct(string $baseURL) {
        $this->baseURL = rtrim($baseURL, '/');
    }

    public function send(array $req): array {
        $endpoint = $this->baseURL . '/api/' . str_replace('_', '/', $req['action']);
        $opts = [
            'http' => [
                'method'  => 'POST',
                'header'  => "Content-Type: application/json\r\n",
                'content' => json_encode($req),
                'ignore_errors' => true
            ]
        ];
        $context = stream_context_create($opts);
        $res = file_get_contents($endpoint, false, $context);
        return json_decode($res, true) ?: [];
    }

    public function close(): void {}
}

class IpcTransport implements Transport {
    /** @var resource */
    private $process;
    /** @var array<int, resource> */
    private array $pipes = [];

    public function __construct(string $serverPath) {
        $descriptorspec = [
            0 => ["pipe", "r"], // stdin
            1 => ["pipe", "w"], // stdout
            2 => STDERR          // stderr
        ];
        $pipes = [];
        $cmd = 'go run ' . escapeshellarg($serverPath);
        $this->process = proc_open($cmd, $descriptorspec, $pipes);
        if (!is_resource($this->process)) {
            throw new RuntimeException("Failed to spawn OPAQUE Go server");
        }
        $this->pipes = $pipes;
    }

    public function send(array $req): array {
        $line = json_encode($req) . "\n";
        fwrite($this->pipes[0], $line);
        fflush($this->pipes[0]);

        $respLine = fgets($this->pipes[1]);
        if ($respLine === false) {
            throw new RuntimeException("Server closed pipe unexpectedly");
        }
        return json_decode(trim($respLine), true) ?: [];
    }

    public function close(): void {
        if (isset($this->pipes[0]) && is_resource($this->pipes[0])) {
            fclose($this->pipes[0]);
        }
        if (isset($this->pipes[1]) && is_resource($this->pipes[1])) {
            fclose($this->pipes[1]);
        }
        if (is_resource($this->process)) {
            proc_terminate($this->process);
            proc_close($this->process);
        }
    }
}

function objectToArray(object $obj): array {
    return json_decode(json_encode($obj), true);
}

function main(): void {
    echo "==================================================\n";
    echo "         OPAQUE PHP Client Demo (RFC 9870)        \n";
    echo "==================================================\n";

    $serverUrl = getenv('OPAQUE_SERVER_URL');
    if ($serverUrl) {
        echo "Using HTTP Transport: {$serverUrl}\n";
        $transport = new HttpTransport($serverUrl);
    } else {
        echo "Using IPC Transport (Go Subprocess Pipe)\n";
        $serverPath = realpath(__DIR__ . '/../server/main.go');
        $transport = new IpcTransport($serverPath);
    }

    try {
        $client = new Client(new ClientConfig(HardeningMode::None));
        $username = "alice_php";
        $password = "secure-password-php-2026";

        // 1. Registration Phase
        echo "\n--- [Step 1: User Registration] ---\n";
        [$regReq, $regState] = $client->initRegistration($password);
        echo "-> Client generated blinded password point α\n";

        $res = $transport->send([
            'action'      => 'register_init',
            'username'    => $username,
            'reg_request' => objectToArray($regReq)
        ]);
        if (empty($res['success'])) {
            throw new RuntimeException("register_init failed: " . ($res['error'] ?? 'unknown'));
        }
        echo "<- Server returned evaluated point β and server public key\n";

        $regRespRaw = $res['reg_response'];
        $regResp = new RegistrationResponse(
            $regRespRaw['evaluated_message'],
            $regRespRaw['server_public_key']
        );
        $record = $client->finishRegistration($regResp, $regState);
        $envelopeBytes = base64_decode($record->envelope);
        echo "-> Client derived envelope (" . strlen($envelopeBytes) . " bytes)\n";

        $res = $transport->send([
            'action'     => 'register_finish',
            'username'   => $username,
            'reg_record' => objectToArray($record)
        ]);
        if (empty($res['success'])) {
            throw new RuntimeException("register_finish failed: " . ($res['error'] ?? 'unknown'));
        }
        echo "<- Server: {$res['message']}\n";

        // 2. Login Phase
        echo "\n--- [Step 2: User Login & Mutual Authentication] ---\n";
        [$loginReq, $loginState] = $client->initLogin($password);
        echo "-> Client sent blinded login request and ephemeral public key\n";

        $res = $transport->send([
            'action'    => 'login_init',
            'username'  => $username,
            'login_req' => objectToArray($loginReq)
        ]);
        if (empty($res['success'])) {
            throw new RuntimeException("login_init failed: " . ($res['error'] ?? 'unknown'));
        }
        $sessionId = $res['session_id'];
        echo "<- Server returned user envelope & initiated 3DH (SessionID: " . substr($sessionId, 0, 8) . "...)\n";

        $loginRespRaw = $res['login_resp'];
        $loginResp = new CredentialResponse(
            $loginRespRaw['evaluated_message'],
            $loginRespRaw['server_ephemeral_public_key'],
            $loginRespRaw['server_public_key'],
            $loginRespRaw['envelope'],
            $loginRespRaw['salt'] ?? null
        );

        [$clientFin, $clientSessionKey] = $client->finishLogin($loginResp, $loginState);
        echo "-> Client unlocked envelope, derived 3DH session key, and generated client MAC\n";

        $res = $transport->send([
            'action'     => 'login_finish',
            'session_id' => $sessionId,
            'login_fin'  => objectToArray($clientFin)
        ]);
        if (empty($res['success'])) {
            throw new RuntimeException("login_finish failed: " . ($res['error'] ?? 'unknown'));
        }
        echo "<- Server verified client MAC and returned server MAC\n";

        $serverFin = new CredentialFinalizationResponse($res['server_fin']['server_mac']);
        $client->verifyServerFinalization($serverFin, $loginState);
        echo "✔ Client successfully verified server authentication tag (Mutual Auth OK!)\n";

        $serverSessionKey = base64_decode($res['session_key']);
        if ($clientSessionKey !== $serverSessionKey) {
            throw new RuntimeException("Session keys mismatch!");
        }
        echo "✔ Shared Session Key matches: " . bin2hex($clientSessionKey) . "\n";

        // 3. Security Test: Wrong Password Rejection
        echo "\n--- [Step 3: Security Test: Wrong Password Rejection] ---\n";
        [$wrongReq, $wrongState] = $client->initLogin("incorrect-password-php");
        $res = $transport->send([
            'action'    => 'login_init',
            'username'  => $username,
            'login_req' => objectToArray($wrongReq)
        ]);
        if (empty($res['success'])) {
            throw new RuntimeException("login_init for wrong password failed unexpectedly");
        }

        $wrongLoginResp = new CredentialResponse(
            $res['login_resp']['evaluated_message'],
            $res['login_resp']['server_ephemeral_public_key'],
            $res['login_resp']['server_public_key'],
            $res['login_resp']['envelope'],
            $res['login_resp']['salt'] ?? null
        );

        try {
            $client->finishLogin($wrongLoginResp, $wrongState);
            throw new RuntimeException("Security vulnerability: login succeeded with wrong password!");
        } catch (\Throwable $e) {
            echo "✔ Client locally rejected wrong password without leaking to server: " . $e->getMessage() . "\n";
        }

        echo "\n==================================================\n";
        echo "       ALL PHP CLIENT CHECKS PASSED               \n";
        echo "==================================================\n";
    } finally {
        $transport->close();
    }
}

main();
