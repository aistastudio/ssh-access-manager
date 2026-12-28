ARG SUITE=trixie
FROM debian:${SUITE}-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openssh-server python3 acl && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && install -d -m 755 /opt/access-lab /run/sshd
WORKDIR /opt/access-lab
ENTRYPOINT ["/bin/bash", "-ec", "tar --no-same-owner -xf - && exec /bin/bash start.sh"]
