#!/bin/bash
set -euo pipefail
[[ "$PWD" == /opt/access-lab && -f /.dockerenv && ! -e /fixture-data ]]
umask 077
mkdir /fixture-data
chmod 755 /fixture-data
chmod 644 ./*.py
printf 'ST-3.1b\n' > /fixture-data/stage31b
chmod 444 /fixture-data/stage31b
useradd -m -p '*' tester
for name in host login candidate other; do
    ssh-keygen -q -t ed25519 -N '' -C fixture -f "/fixture-data/$name"
done
for port in 2222 2223; do
    printf '[127.0.0.1]:%s %s\n' "$port" "$(cat /fixture-data/host.pub)"
done > /fixture-data/known_hosts
# Only the second listener has an independent, root-owned recovery source.
install -m 644 /fixture-data/login.pub /fixture-data/reserve.pub
install -m 644 /dev/null /fixture-data/revoked
cat > /fixture-data/sshd_config <<'CONFIG'
ListenAddress 127.0.0.1
Port 2222
HostKey /fixture-data/host
PidFile /fixture-data/sshd.pid
AuthorizedKeysFile .ssh/authorized_keys
StrictModes yes
RevokedKeys /fixture-data/revoked
PermitRootLogin no
AllowUsers tester
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
DisableForwarding yes
PermitTTY no
CONFIG
sed -e 's/Port 2222/Port 2223/' -e 's/sshd.pid/reserve.pid/' \
    -e '/^AuthorizedKeysFile /s|$| /fixture-data/reserve.pub|' \
    /fixture-data/sshd_config > /fixture-data/reserve_config
if [[ ${ACCESS_MANAGED_LAB:-} == 1 ]]; then
    printf 'ST-3.1e\n' > /fixture-data/stage31e
    chmod 444 /fixture-data/stage31e
    useradd -M -s /usr/sbin/nologin registrar
    install -d -o registrar -g registrar -m 0700 /var/lib/access-ledger
    install -d -m 0700 /var/lib/access-backups
    install -d -m 0755 /var/lib/access-managed
    cut -d ' ' -f1,2 /fixture-data/login.pub > /var/lib/access-managed/tester
    chmod 0644 /var/lib/access-managed/tester
    sed -i 's|^AuthorizedKeysFile .*|AuthorizedKeysFile /var/lib/access-managed/tester|' /fixture-data/sshd_config
    install -m 644 /fixture-data/other.pub /fixture-data/reserve.pub
    sed -i 's|^AuthorizedKeysFile .*|AuthorizedKeysFile /fixture-data/reserve.pub|' /fixture-data/reserve_config
fi
/usr/sbin/sshd -V
/usr/sbin/sshd -E /fixture-data/reserve.log -f /fixture-data/reserve_config
/usr/sbin/sshd -t -f /fixture-data/sshd_config
/usr/sbin/sshd -E /fixture-data/sshd.log -f /fixture-data/sshd_config
for attempt in {1..100}; do
    if [[ -s /fixture-data/sshd.pid && -s /fixture-data/reserve.pid ]]; then
        if [[ ${ACCESS_MANAGED_LAB:-} == 1 ]]; then
            exec /usr/bin/python3 -I -B -u managed_lab.py
        fi
        if [[ ${ACCESS_RECOVERY_LAB:-} == 1 ]]; then
            if [[ ${ACCESS_TRUST_LAB:-} == 1 ]]; then
                useradd -M -s /usr/sbin/nologin registrar
                install -d -o registrar -g registrar -m 0700 /var/lib/access-ledger
            fi
            exec /usr/bin/python3 -I -B -u bridge.py
        fi
        exec /usr/bin/python3 -I -B -u driver.py
    fi
    sleep 0.05
done
exit 1
