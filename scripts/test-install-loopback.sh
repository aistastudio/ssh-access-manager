#!/usr/bin/env bash
# Run the installation and immediate import regression in disposable Debian containers.
# Usage: scripts/test-install-loopback.sh [bookworm|trixie ...]
set -euo pipefail

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT

# Copy the working tree's Rust sources without mounting any host files into the container.
git -C "$repo" ls-files -z -- Cargo.toml Cargo.lock crates src-tauri |
    tar -C "$repo" --null -T - -cf - |
    tar -C "$context" -xf -

cat >"$context/Dockerfile" <<'DOCKERFILE'
ARG SUITE
FROM rust:1-${SUITE}
ARG SUITE
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    libgtk-3-dev libwebkit2gtk-4.1-dev openssh-server python3 \
    && rm -rf /var/lib/apt/lists/*
ENV CARGO_PROFILE_TEST_DEBUG=0
WORKDIR /work
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY src-tauri src-tauri
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/work/target,id=sshkey-loopback-${SUITE} \
    cargo test --locked -p ssh-access-manager --lib --no-run --message-format=json | \
    python3 -c 'import json, shutil, sys; (test,) = (m["executable"] for m in map(json.loads, sys.stdin) if m.get("executable")); shutil.copy(test, "/install-tests")'
COPY fixture /fixture
ENTRYPOINT ["bash", "/fixture"]
DOCKERFILE

cat >"$context/fixture" <<'FIXTURE'
set -euo pipefail
tmp=$(mktemp -d)
port=2222
mkdir -p /run/sshd
useradd -m tester
fixture_password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
printf 'tester:%s\n' "$fixture_password" | chpasswd
export FIXTURE_PASSWORD="$fixture_password"
cat >"$tmp/askpass" <<'ASKPASS'
#!/bin/sh
printf '%s\n' "$FIXTURE_PASSWORD"
ASKPASS
chmod 700 "$tmp/askpass"
export SSH_ASKPASS="$tmp/askpass"
for algorithm in ed25519 ecdsa rsa; do
    ssh-keygen -q -t "$algorithm" -N '' -f "$tmp/host_$algorithm"
done
cat >"$tmp/sshd_config" <<CONFIG
Port $port
ListenAddress 127.0.0.1
PidFile $tmp/sshd.pid
HostKey $tmp/host_ed25519
HostKey $tmp/host_ecdsa
HostKey $tmp/host_rsa
PasswordAuthentication yes
PermitRootLogin no
AllowUsers tester
LogLevel VERBOSE
CONFIG
if [[ "${FIXTURE_AMPLIFY_PENALTIES:-}" == 1 ]]; then
    # Keep the default ratio of 15 pre-auth connections before a refusal.
    # Scale the times so slower test runs do not lose the accumulated penalty.
    printf 'PerSourcePenalties noauth:10s min:150s\n' >>"$tmp/sshd_config"
fi
export FIXTURE_PORT="$port"
export FIXTURE_PIN
FIXTURE_PIN=$(ssh-keygen -lf "$tmp/host_ed25519.pub" | cut -d ' ' -f 2)
sshd_log="$tmp/sshd.log"
/usr/sbin/sshd -V
/usr/sbin/sshd -E "$sshd_log" -f "$tmp/sshd_config"
if ! /install-tests install::tests::t05_loopback --ignored --exact --nocapture; then
    cat "$sshd_log" >&2
    exit 1
fi
FIXTURE

if (($# == 0)); then
    set -- bookworm trixie
fi
for suite; do
    case "$suite" in
        bookworm|trixie) ;;
        *) printf 'Unsupported Debian suite: %s\n' "$suite" >&2; exit 2 ;;
    esac
    docker build --build-arg "SUITE=$suite" --iidfile "$context/image-$suite" "$context"
    image=$(cat "$context/image-$suite")
    docker run --rm --network none "$image"
    if [[ "$suite" == trixie ]]; then
        docker run --rm --network none -e FIXTURE_AMPLIFY_PENALTIES=1 "$image"
    fi
done
