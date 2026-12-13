FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt /tmp/requirements.txt
# OS security updates on top of the base image, then the hash-pinned dependencies.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --require-hashes -r /tmp/requirements.txt \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin honeydash \
    && install -d -o honeydash -g honeydash -m 700 /var/lib/honeydash/sensor-keys
# /var/lib/honeydash/sensor-keys: where `python -m backend.cli sensors ensure`
# writes keys when a volume is mounted there (the decoy lab does).

# The package lives at /app/backend so `backend.main:app` and relative imports work.
COPY . /app/backend/

USER honeydash
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"]

# Only nginx (frontend) can reach this port, and it overwrites X-Forwarded-For,
# so the client address used for login throttling cannot be spoofed.
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
