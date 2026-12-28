#!/usr/bin/env bash
# Run in a logged-in macOS desktop session. Only the test process receives events.
set -euo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/sheet" "$tmp/prompt"; rmdir "$tmp"' EXIT
clang -fobjc-arc -fblocks -framework AppKit src-tauri/src/preview_sheet.m \
    tests/fixtures/preview_sheet.m -o "$tmp/sheet"
"$tmp/sheet"
clang -fobjc-arc -fblocks -framework AppKit src-tauri/src/login_sheet.m \
    tests/fixtures/install_prompt.m -o "$tmp/prompt"
"$tmp/prompt"
