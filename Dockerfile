# SPDX-License-Identifier: AGPL-3.0-or-later
# TDCPC Web. Builds on linux/amd64 and linux/arm64 (the base image has both).
ARG BASE=python:3.12-slim
FROM ${BASE}

LABEL org.opencontainers.image.title="TDCPC Web" \
      org.opencontainers.image.description="TAK Data Connection Package Creator for the web" \
      org.opencontainers.image.version="2.0.6" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    TDCPC_DATA=/data TDCPC_TAK_DIR=/tak TDCPC_PORT=8096

WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --disable-pip-version-check --require-hashes --only-binary=:all: -r requirements.txt
COPY tdcpc ./tdcpc
COPY LICENSE ./

# Not root unless the server's compose files say so (they name the owner of TAK Server's certificates)
USER 65534:65534

# The install script sets the listen address: 127.0.0.1:8096 behind Caddy, or 0.0.0.0:<port> with
# HTTPS (TDCPC_TLS=1, certificate in /tls) when there is no Caddy.
CMD ["python", "-m", "tdcpc.serve"]
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s \
  CMD python -c "import os,ssl,urllib.request; b=os.environ.get('TDCPC_BIND','127.0.0.1:8096').replace('0.0.0.0','127.0.0.1'); s='https' if os.environ.get('TDCPC_TLS') else 'http'; urllib.request.urlopen('%s://%s/healthz' % (s, b), timeout=4, context=ssl._create_unverified_context())"
