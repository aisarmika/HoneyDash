# OpenCanary decoy for the HoneyDash lab. Runs as an unprivileged user; the
# compose file lets it bind low ports with a per-container sysctl.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.txt /tmp/requirements.txt
# --no-deps: the lockfile is complete and overrides some of OpenCanary's exact
# pins with patched versions (see overrides.txt), which pip's resolver refuses.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --require-hashes --no-deps -r /tmp/requirements.txt \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin canary \
    && mkdir -p /var/log/opencanary /etc/opencanaryd \
    && chown canary /var/log/opencanary

USER canary
VOLUME ["/var/log/opencanary"]
# The config is mounted at /etc/opencanaryd/opencanary.conf. twistd is run
# directly: the opencanaryd wrapper insists on sudo.
CMD ["twistd", "--nodaemon", "--no_save", "--pidfile=", "--python=/usr/local/bin/opencanary.tac"]
