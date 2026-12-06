# syntax=docker/dockerfile:1.7
#
# Lynx Gaze image: the CLI plus every pinned tool, each in its own virtualenv.
#
#   docker compose build
#   docker compose run --rm lynx init
#
# Behind a TLS-intercepting proxy, pass its CA certificate as a build secret:
#   docker build --secret id=extra_ca,src=/path/to/ca.crt .

ARG PYTHON_IMAGE=python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.11.32@sha256:df4cae8f3a96d175e2e5f992e597550000edbe78fdc2594d5cd8de1a217f504c

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3.13
COPY --from=uv /uv /usr/local/bin/uv

# --- third-party tools and data (separate virtualenvs, hash-locked) --------------
FROM base AS tools
# git fetches commit-pinned tools (tools/*.src); curl fetches tools/data.lock.
# Both stay in this build stage only.
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources; \
    CA_OPT=""; \
    if [ -s /run/secrets/extra_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/ca.pem; \
      CA_OPT="-o Acquire::https::CAInfo=/tmp/ca.pem"; fi; \
    apt-get $CA_OPT update; \
    apt-get $CA_OPT install -y --no-install-recommends git curl; \
    rm -rf /var/lib/apt/lists/*
COPY tools/ /build/tools/
COPY scripts/install-tools.sh /build/scripts/install-tools.sh
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/ca.pem; \
      export SSL_CERT_FILE=/tmp/ca.pem CURL_CA_BUNDLE=/tmp/ca.pem GIT_SSL_CAINFO=/tmp/ca.pem; fi; \
    /build/scripts/install-tools.sh /opt/lynx-tools; \
    # The tools' own Python needs no pip at run time either.
    rm -rf /opt/lynx-tools/python/*/lib/python3.*/site-packages/pip \
      /opt/lynx-tools/python/*/lib/python3.*/site-packages/pip-*.dist-info \
      /opt/lynx-tools/python/*/lib/python3.*/ensurepip /opt/lynx-tools/python/*/bin/pip*

# --- Lynx Gaze itself ------------------------------------------------------------
FROM base AS app
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/ca.pem; \
      export SSL_CERT_FILE=/tmp/ca.pem; fi; \
    uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/ca.pem; \
      export SSL_CERT_FILE=/tmp/ca.pem; fi; \
    uv sync --locked --no-dev --no-editable

# --- runtime ------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS runtime
LABEL org.opencontainers.image.title="Lynx Gaze" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/jeevansai-k/lynxgaze"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/app/.venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    LYNX_DATA_DIR=/data \
    XDG_CACHE_HOME=/tmp/.cache \
    LYNX_SANDBOX__TOOLS_BIN_DIRS='["/opt/lynx-tools/bin"]'
# Pango, HarfBuzz and a font for PDF reports (WeasyPrint). Packages come over HTTPS;
# prlimit (util-linux) is already in the base image and applies per-tool limits.
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources; \
    CA_OPT=""; \
    if [ -s /run/secrets/extra_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/ca.pem; \
      CA_OPT="-o Acquire::https::CAInfo=/tmp/ca.pem"; fi; \
    apt-get $CA_OPT update; \
    # Security updates published since the base image was built (e.g. PAM, zlib).
    apt-get $CA_OPT upgrade -y --no-install-recommends; \
    apt-get $CA_OPT install -y --no-install-recommends \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core; \
    rm -rf /var/lib/apt/lists/* /tmp/ca.pem; \
    # Nothing runs pip at run time (Holehe's self-update is refused by a shim), so
    # remove it and its vendored libraries from the image.
    rm -rf /usr/local/lib/python3.13/site-packages/pip /usr/local/lib/python3.13/site-packages/pip-*.dist-info \
      /usr/local/lib/python3.13/ensurepip /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.13; \
    groupadd --gid 10001 lynx; \
    useradd --uid 10001 --gid lynx --no-create-home --shell /usr/sbin/nologin lynx; \
    mkdir -p /data && chown lynx:lynx /data && chmod 700 /data; \
    command -v prlimit
COPY --from=tools /opt/lynx-tools /opt/lynx-tools
COPY --from=app /app/.venv /app/.venv
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/share/doc/lynxgaze/
EXPOSE 8000
USER lynx
WORKDIR /data
VOLUME ["/data"]
ENTRYPOINT ["lynx"]
CMD ["--help"]
