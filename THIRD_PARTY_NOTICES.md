# Third-party notices

This repository vendors a small subset of Go's `golang.org/x/crypto` implementation internally for Argon2id and BLAKE2b so the module can build in offline environments without fetching external modules.

The vendored source files retain the original Go copyright headers and BSD-style license references.

Upstream:

- `golang.org/x/crypto/argon2`
- `golang.org/x/crypto/blake2b`

Keep these files updated with upstream security releases when maintaining this package long-term.
