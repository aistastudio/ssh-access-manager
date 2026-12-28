#!/usr/bin/env bash
# Run the local Rust install/import test against disposable Debian SSH servers.
# Usage: scripts/test-install-loopback.sh [bookworm|trixie ...]
set -euo pipefail
set +x

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$repo"
node_bin=$(command -v node)
[[ "$node_bin" == /* ]] || { echo "An absolute path to Node.js is required." >&2; exit 2; }
"$node_bin" --input-type=module -e 'import "./src/lib/receiptRecovery.ts"; import "./src/lib/accessReceipts.ts"'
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
COPY --chmod=0644 fixture /fixture
COPY --chmod=0644 receipt_interruption.py /run/receipt-interruption/apply.py
ENTRYPOINT ["bash", "/fixture"]
DOCKERFILE
cp scripts/fixtures/receipt_interruption.py "$context/receipt_interruption.py"

cat >"$context/fixture" <<'FIXTURE'
set -euo pipefail
umask 077
work=/fixture-data
mkdir -p "$work"
# BuildKit can apply COPY --chmod to a newly created parent as well.
install -d -m 755 /run/sshd /run/receipt-interruption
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
# Channel-open messages stay on the disposable server. The positive controls
# below verify they are observable on each supported sshd build.
LogLevel DEBUG1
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
    if [[ -f "$work/relay.log" ]] && grep -Fq 'listening on AF=2' "$work/relay.log"; then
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
# Independent witness for T19 and T12. Only this fixture simulates a second
# operator. The application gets no Docker access or path to a remote writer.
cat >"$context/inspect" <<'INSPECT'
#!/bin/bash
set -euo pipefail
export DOCKER_CONFIG="$FIXTURE_DOCKER_CONFIG"
case "${1:-}" in
    q_prepare|q_finish|q_edit|q_snapshot|r_crash|r_recover|r_replace|r_lose|\
    s_crash|s_reconcile|s_pending|s_finished|s_copy|s_foreign|s_edit|s_lose)
        exec docker exec "$FIXTURE_CONTAINER" python3 -I -B /run/receipt-interruption/apply.py "$@"
        ;;
esac
docker exec -i "$FIXTURE_CONTAINER" python3 -I -B - "$@" <<'PYTHON'
from pathlib import Path
import hashlib, os, sys

home = Path("/home/tester")
target = home / ".ssh/authorized_keys"
log = Path("/fixture-data/sshd.log")
mark = Path("/fixture-data/login-offset")
# Only this Docker-side witness provisions the root-owned test source.
# The application connects as tester and never receives a writer.
if sys.argv[1].startswith("marker_"):
    import json, pwd, re
    directory = Path("/var/lib/ssh-access/operations") / str(pwd.getpwnam("tester").pw_uid)
    action = sys.argv[1]
    if action == "marker_empty":
        directory.mkdir(parents=True, mode=0o755)
    elif action == "marker_seed":
        record = json.loads(sys.argv[2])
        operation = sys.argv[3]
        assert re.fullmatch("[0-9a-f]{64}", operation)
        path = directory / (operation + ".json")
        path.write_text(json.dumps(record))
        path.chmod(0o644)
    elif action != "marker_inspect":
        raise SystemExit(2)
    digest = hashlib.sha256()
    if directory.exists():
        for path in [directory, *sorted(directory.iterdir())]:
            st = path.lstat()
            digest.update(repr((path.name, st.st_ino, st.st_mode, st.st_uid,
                                st.st_gid, st.st_mtime_ns, st.st_ctime_ns)).encode())
            if path.is_file():
                digest.update(path.read_bytes())
    print(digest.hexdigest())
    raise SystemExit(0)
if sys.argv[1] == "mark_login":
    mark.write_text(str(log.stat().st_size))
    raise SystemExit(0)
if sys.argv[1] == "assert_marker_reads":
    lines = log.read_bytes()[int(mark.read_text()):].splitlines()
    assert sum(b"Connection from " in line for line in lines) == 5
    assert sum(b"Accepted publickey for tester from " in line for line in lines) == 5
    raise SystemExit(0)
if sys.argv[1] in ("accepted", "rejected", "assert_cut", "assert_recovery_reads"):
    # Independent evidence from sshd, after the exact request boundary. Only
    # the fixture receives these logs. A key probe must never open a channel.
    lines = log.read_bytes()[int(mark.read_text()):].splitlines()
    expected = 2 if sys.argv[1] == "assert_recovery_reads" else 1
    assert sum(b"Connection from " in line for line in lines) == expected
    decisions = [line for line in lines if b" for tester from " in line
                 and (b"Accepted " in line or b"Failed " in line)]
    outcome = b"Failed" if sys.argv[1] == "rejected" else b"Accepted"
    assert len(decisions) == expected
    assert all(outcome + b" publickey for tester from " in line and
               line.split()[-1] == sys.argv[2].encode("ascii") for line in decisions)
    channels = [line for line in lines if b"ctype " in line and b" rchan " in line]
    sessions = [line for line in lines if b"Starting session:" in line]
    if sys.argv[1] in ("assert_cut", "assert_recovery_reads"):
        assert len(channels) == expected, (len(channels), expected)
        assert len(sessions) == expected
        assert all(b"Starting session: command for tester " in line for line in sessions)
    else:
        assert not channels
        assert not sessions
    raise SystemExit(0)
if sys.argv[1] == "connections":
    # Compare connection starts independently of the application's own log.
    # Disconnect messages can arrive after the client has already exited.
    entries = [line for line in log.read_bytes().splitlines()
               if b"Connection from " in line]
    assert entries
    print(hashlib.sha256(b"\n".join(entries)).hexdigest())
    raise SystemExit(0)
if sys.argv[1] in ("install_foreign", "install_clear_foreign"):
    import pwd
    actor = pwd.getpwnam("tester")
    os.setgroups([])
    os.setegid(actor.pw_gid)
    os.seteuid(actor.pw_uid)
    sample = b"# fixture edit before first installation\n"
    if sys.argv[1] == "install_foreign":
        target.parent.mkdir(mode=0o700, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(sample)
        target.chmod(0o600)
    else:
        assert not target.is_symlink() and target.read_bytes() == sample
        target.unlink()
    os.seteuid(0)
    os.setegid(0)
elif sys.argv[1] == "edit":
    with target.open("ab") as stream:
        stream.write(b"# independent fixture edit\n")
elif sys.argv[1] == "force":
    # A legitimate forced command could treat stdin as a request to modify files.
    Path("/fixture-data/original").write_bytes(target.read_bytes())
    target.write_bytes(b'command="timeout 1 cat > /home/tester/forced.stdin" ' + target.read_bytes())
elif sys.argv[1] == "assert_empty":
    assert (home / "forced.stdin").read_bytes() == b""
    target.write_bytes(Path("/fixture-data/original").read_bytes())
elif sys.argv[1] != "inspect":
    raise SystemExit(2)
pid = int(Path("/fixture-data/sshd.pid").read_text())
os.kill(pid, 0)
fingerprint = hashlib.sha256()
fingerprint.update(str(pid).encode())
fingerprint.update(Path(f"/proc/{pid}/stat").read_bytes().split()[21])  # service start time
for path in [home, *sorted(home.rglob("*")), Path("/etc/passwd"), Path("/etc/group"),
             Path("/etc/shadow"), Path("/fixture-data/sshd_config")]:
    st = path.lstat()
    fingerprint.update(repr((str(path), st.st_ino, st.st_mode, st.st_uid, st.st_gid,
                             st.st_mtime_ns, st.st_ctime_ns)).encode())
    if path.is_file():
        fingerprint.update(path.read_bytes())
print(fingerprint.hexdigest())
PYTHON
INSPECT
chmod 700 "$context/inspect"
# No keys or host helpers enter the build context.
printf '*\n!Dockerfile\n!fixture\n!receipt_interruption.py\n' >"$context/.dockerignore"

run_fixture() {
    local suite=$1 image=$2 amplified=$3 address pin password attempt key_type
    case "$suite-$amplified" in
        bookworm-*) key_type=ed25519 ;;
        trixie-0) key_type=rsa ;;
        trixie-1) key_type=ecdsa ;;
    esac
    printf 'Fixture login key: %s\n' "$key_type"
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
    if ! FIXTURE_DOCKER_CONFIG="${DOCKER_CONFIG:-$HOME/.docker}" \
        FIXTURE_NODE="$node_bin" FIXTURE_SUMMARY="$repo/scripts/check-receipt-interruption.mjs" \
        FIXTURE_CONTAINER="$container" FIXTURE_INSPECT="$context/inspect" FIXTURE_KEY_TYPE="$key_type" \
        FIXTURE_PORT="${address##*:}" FIXTURE_PIN="$pin" FIXTURE_PASSWORD="$password" \
        SSH_ASKPASS="$context/askpass" cargo test --locked -p ssh-access-manager --lib \
        install::tests::t05_loopback -- --ignored --exact --nocapture 2>&1 | tee "$context/test-output"; then
        echo "SSH fixture failed. The raw sshd log stays on the disposable server." >&2
        return 1
    fi
    # Cargo also succeeds when --exact no longer matches a test. Require
    # evidence from the actual application assessment for this run only.
    sed -n '/^PASS /p' "$context/test-output" >"$context/observed"
    cat >"$context/expected" <<'EXPECTED'
PASS first installation T12 and T19
PASS before incomplete
PASS pending incomplete
PASS after consistent
PASS edited conflict
PASS conflict incomplete
PASS lost incomplete
PASS version incomplete
PASS published consistent
PASS confirmed consistent
PASS copied consistent
PASS substituted conflict
PASS modified conflict
PASS unlogged consistent
PASS backup verified
EXPECTED
    if [[ "$(uname -s)" == Darwin ]]; then
        printf 'PASS backup agent verified\n' >>"$context/expected"
    fi
    printf 'PASS native backup evidence\n' >>"$context/expected"
    if ! diff -u "$context/expected" "$context/observed"; then
        echo "Unexpected recovery results for $suite" >&2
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
