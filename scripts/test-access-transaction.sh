#!/usr/bin/env bash
# Exercise the single-file transaction prototype on disposable, offline hosts.
set -euo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
if [[ $# -eq 0 ]]; then set -- bookworm trixie; fi
for suite; do
    case "$suite" in
        bookworm|trixie) ;;
        *) echo "Use bookworm or trixie" >&2; exit 2 ;;
    esac
done

lab=tests/fixtures/access_transaction
for suite; do
    echo "Building Debian $suite SSH fixture"
    image=$(docker build --quiet --build-arg "SUITE=$suite" - < "$lab/Dockerfile")
    # Only the test sources and the production read-only probe enter the
    # container. No bind mounts, agent forwarding, host ports or network.
    COPYFILE_DISABLE=1 tar --format=ustar -cf - -C src-tauri/src access_preview.py \
        -C "../../$lab" start.sh driver.py remote.py transaction.py scenarios.py recovery.py |
        docker run --rm --init --network none -i "$image"
done
