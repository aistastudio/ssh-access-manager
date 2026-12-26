#!/usr/bin/env bash
# Run the local Rust install/import test against disposable Debian SSH servers.
# Usage: scripts/test-install-loopback.sh [bookworm|trixie ...]
set -euo pipefail
set +x

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$repo"
if (($# == 0)); then
    set -- bookworm trixie
fi
for suite; do
    case "$suite" in
        bookworm|trixie) ;;
        *) printf 'Unsupported Debian suite: %s\n' "$suite" >&2; exit 2 ;;
    esac
done

context=$(mktemp -d)
network="sshkey-install-${context##*/}"
container=
cleanup() {
    if [[ -n "$container" ]]; then
        docker rm -f "$container" >/dev/null 2>&1 || true
    fi
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$context"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cat >"$context/Dockerfile" <<'DOCKERFILE'
ARG SUITE=trixie
FROM debian:${SUITE}-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openssh-server python3 socat && rm -rf /var/lib/apt/lists/*
COPY fixture /fixture
ENTRYPOINT ["bash", "/fixture"]
DOCKERFILE

cat >"$context/fixture" <<'FIXTURE'
set -euo pipefail
umask 077
work=/fixture-data
mkdir -p "$work"
install -d -m 755 /run/sshd
useradd -m tester
password=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
printf 'tester:%s\n' "$password" | chpasswd
printf '%s\n' "$password" >"$work/password"
for algorithm in ed25519 ecdsa rsa; do
    ssh-keygen -q -t "$algorithm" -N '' -f "$work/host_$algorithm"
done
cat >"$work/sshd_config" <<CONFIG
Port 2222
ListenAddress 127.0.0.1
PidFile $work/sshd.pid
HostKey $work/host_ed25519
HostKey $work/host_ecdsa
HostKey $work/host_rsa
PasswordAuthentication yes
PermitRootLogin no
AllowUsers tester
LogLevel VERBOSE
CONFIG
if [[ "${FIXTURE_AMPLIFY_PENALTIES:-}" == 1 ]]; then
    # Keep the default ratio of 15 pre-auth connections before a refusal.
    # Scale the times so slower test runs do not lose the accumulated penalty.
    printf 'PerSourcePenalties noauth:10s min:150s\n' >>"$work/sshd_config"
fi
/usr/sbin/sshd -V
/usr/sbin/sshd -E "$work/sshd.log" -f "$work/sshd_config"

# Docker publishes the relay from a dedicated bridge. The SSH daemon itself
# listens only on the container's loopback interface.
socat -d -d TCP4-LISTEN:2223,reuseaddr,fork TCP4:127.0.0.1:2222 2>"$work/relay.log" &
relay=$!
for attempt in {1..50}; do
    if grep -Fq 'listening on AF=2' "$work/relay.log"; then
        ssh-keygen -lf "$work/host_ed25519.pub" | cut -d ' ' -f 2 >"$work/pin"
        wait "$relay"
        exit
    fi
    sleep 0.1
done
cat "$work/relay.log" >&2
exit 1
FIXTURE

cat >"$context/askpass" <<'ASKPASS'
#!/bin/sh
printf '%s\n' "$FIXTURE_PASSWORD"
ASKPASS
chmod 700 "$context/askpass"
# The Docker build needs only the public fixture script and Dockerfile.
printf '*\n!Dockerfile\n!fixture\n' >"$context/.dockerignore"

run_fixture() {
    local suite=$1 image=$2 amplified=$3 address pin password attempt
    container="$network-$suite-$amplified"
    docker run --rm -d --name "$container" --network "$network" \
        --publish 127.0.0.1::2223/tcp -e "FIXTURE_AMPLIFY_PENALTIES=$amplified" "$image" >/dev/null
    for attempt in {1..50}; do
        if docker exec "$container" test -s /fixture-data/pin 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    address=$(docker port "$container" 2223/tcp)
    if [[ ! "$address" =~ ^127\.0\.0\.1:[0-9]+$ ]]; then
        printf 'Expected the fixture port on host loopback only.\n' >&2
        return 1
    fi
    pin=$(docker exec "$container" cat /fixture-data/pin)
    password=$(docker exec "$container" cat /fixture-data/password)
    docker logs "$container"
    if ! FIXTURE_PORT="${address##*:}" FIXTURE_PIN="$pin" FIXTURE_PASSWORD="$password" \
        SSH_ASKPASS="$context/askpass" cargo test --locked -p ssh-access-manager --lib \
        install::tests::t05_loopback -- --ignored --exact --nocapture; then
        docker exec "$container" cat /fixture-data/sshd.log >&2
        return 1
    fi
    docker stop -t 1 "$container" >/dev/null
    container=
}

docker network create "$network" >/dev/null
for suite; do
    docker build --build-arg "SUITE=$suite" --iidfile "$context/image-$suite" "$context"
    image=$(cat "$context/image-$suite")
    printf '\nOpenSSH fixture: %s\n' "$suite"
    run_fixture "$suite" "$image" 0
    if [[ "$suite" == trixie ]]; then
        printf '\nOpenSSH fixture: %s with scaled penalties\n' "$suite"
        run_fixture "$suite" "$image" 1
    fi
done
