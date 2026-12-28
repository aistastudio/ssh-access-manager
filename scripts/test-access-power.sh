#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."

fixture=tests/fixtures/access_transaction
context=$(mktemp -d)
trap 'rm -rf -- "$context"' EXIT
cp "$fixture/vm/Dockerfile" "$fixture/vm/init" "$fixture/vm/make-initramfs.sh" \
    "$fixture/vm/run.py" "$fixture/ledger.py" "$fixture/managed_file.py" \
    "$fixture/power_case.py" "$context/"

docker build --platform linux/arm64 --iidfile "$context/image-id" "$context"
docker run --rm --platform linux/arm64 --network none --cap-drop ALL \
    --security-opt no-new-privileges "$(cat "$context/image-id")"
