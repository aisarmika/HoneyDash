# The forwarder needs only the standard library.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin forwarder \
    && mkdir /state && chown forwarder /state

COPY forwarder.py /app/forwarder.py

USER forwarder
ENV STATE_FILE=/state/forwarder.state.json
VOLUME ["/state"]
CMD ["python", "/app/forwarder.py"]
