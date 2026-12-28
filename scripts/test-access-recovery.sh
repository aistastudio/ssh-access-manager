#!/usr/bin/env bash
# The host side uses a test binary with a disposable protector, never Keychain.
set -euo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
exec python3 -I -B -u tests/fixtures/access_transaction/restart.py "$@"
