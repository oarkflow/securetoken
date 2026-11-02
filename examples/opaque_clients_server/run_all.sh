#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$DIR/../.." && pwd)"

echo "================================================================================"
echo "          RUNNING OPAQUE PROTOCOL CLIENT-SERVER SUITE (RFC 9870)                "
echo "================================================================================"

PASSED=0
TOTAL=5

run_step() {
    local title="$1"
    shift
    echo ""
    echo "================================================================================"
    echo ">>> Running: $title"
    echo "================================================================================"
    if "$@"; then
        PASSED=$((PASSED + 1))
        echo ">>> [SUCCESS] $title completed without errors"
    else
        echo ">>> [FAILURE] $title failed!"
        exit 1
    fi
}

# 1. Go Client
run_step "1/5: Go Client" go run "$DIR/client_go/main.go"

# 2. TypeScript Client
run_step "2/5: TypeScript Client" node --experimental-strip-types "$DIR/client_ts/client.ts"

# 3. JavaScript Client
run_step "3/5: JavaScript (Node.js) Client" node "$DIR/client_js/client.js"

# 4. Python Client
run_step "4/5: Python Client" python3 "$DIR/client_python/client.py"

# 5. PHP Client
run_step "5/5: PHP Client" php "$DIR/client_php/client.php"

echo ""
echo "================================================================================"
echo "                            ALL $PASSED/$TOTAL CLIENTS PASSED!                         "
echo "================================================================================"
echo "Every client (Go, TypeScript, JavaScript, Python, PHP) successfully:"
echo " 1. Initialized blinded registration and stored envelope on the server."
echo " 2. Completed 3DH authenticated key exchange and verified mutual auth MAC tags."
echo " 3. Derived exact matching 256-bit session keys with the server."
echo " 4. Verified offline password rejection without revealing incorrect passwords to server."
echo "================================================================================"
