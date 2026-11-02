# SecureToken OPAQUE Client SDKs

Official client SDKs for Zero-Knowledge, Memory-DoS-Immune **OPAQUE (RFC 9870)** authentication.

Supported languages:
- **Go** (`sdk/go`): Go 1.20+ client SDK
- **TypeScript & JavaScript** (`sdk/ts`): Web browsers (React, Vue, Angular, Svelte) and Node.js
- **PHP** (`sdk/php`): PHP 8.2+ (Laravel, Symfony, WordPress)
- **Python** (`sdk/python`): Python 3.9+ (FastAPI, Django, Flask)

All SDKs implement the exact RFC 9870 specification with NIST P-256 curve arithmetic and optional client-side Argon2id key stretching, interoperating seamlessly with the Go SecureToken OPAQUE server.
