#!/usr/bin/env bash
set -euo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
exec python3 -I -B -u tests/fixtures/access_transaction/coordinated.py "$@"
