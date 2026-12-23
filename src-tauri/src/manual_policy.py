"""One interactive SSH shell, Linux. Only sshd runs under sudo."""
import ipaddress
import os
import pwd
import re
import signal
import socket
import stat
import struct
import subprocess
import sys


def context():
    uid = os.getuid()
    user = pwd.getpwuid(uid).pw_name
    if not uid or uid != os.geteuid() or not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}[$]?", user):
        raise ValueError()
    src, _, dst, port = os.environ["SSH_CONNECTION"].split()
    src, dst = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    return f"user={user},addr={src},host={src},laddr={dst},lport={int(port)}"


def read_policy(ctx):
    for path in ("/", "/usr", "/usr/bin", "/usr/sbin", "/usr/bin/sudo", "/usr/sbin/sshd"):
        st = os.lstat(path)
        check = stat.S_ISREG if path.endswith(("/sudo", "/sshd")) else stat.S_ISDIR
        if not check(st.st_mode) or st.st_uid or st.st_mode & 0o022:
            raise ValueError()
    command = ["/usr/bin/sudo", "-k", "-u", "root", "--", "/usr/sbin/sshd", "-T", "-C", ctx]
    with subprocess.Popen(command, stdout=subprocess.PIPE, env={"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}) as proc:
        output = proc.stdout.read(65537)
        if len(output) > 65536:
            proc.kill()
            raise ValueError()
        if proc.wait() or not output:
            raise ValueError()
        return output


def serve(token):
    ctx = context()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.bind("\0ssh-access-" + token)
        output = read_policy(ctx)
        server.listen(1)
        signal.alarm(120)
        print("Готово. Запустите аудит в течение 2 минут. / Ready. Run the audit within 2 minutes.", flush=True)
        while True:
            conn, _ = server.accept()
            with conn:
                cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                if struct.unpack("iII", cred)[1] != os.getuid():
                    continue
                conn.settimeout(2)
                if conn.recv(512) != ctx.encode():
                    continue
                if conn.send(output) != len(output):
                    raise ValueError()
                print("Передано. Проверьте результат аудита. / Sent. Check the audit result.")
                return


if __name__ == "__main__":
    try:
        serve(sys.argv[1])
    except (OSError, KeyError, ValueError):
        sys.exit("Не удалось подготовить правила SSH. Проверьте сеанс Linux и права sudo. / Could not prepare SSH policy. Check the Linux session and sudo permissions.")
