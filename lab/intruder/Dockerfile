# A "staff laptop" that an intruder controls. It only ever runs inside the
# lab's isolated networks.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nmap openssh-client sshpass curl mariadb-client netcat-openbsd iproute2 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY scenario.sh /usr/local/bin/scenario.sh
RUN chmod 755 /usr/local/bin/scenario.sh
CMD ["/usr/local/bin/scenario.sh"]
