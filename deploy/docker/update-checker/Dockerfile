FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go-base

FROM python:3.15.2-alpine3.24@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd

# Install Go from the base image
COPY --from=go-base /usr/local/go/ /usr/local/go/
ENV PATH="/usr/local/go/bin:${PATH}" \
    GOCACHE=/tmp/gocache \
    GOPATH=/tmp/gopath \
    PIP_CACHE_DIR=/tmp/pip-cache \
    PYTHONUSERBASE=/tmp/pyuser

# Install Node.js and other tools, and prepare writable cache dirs for non-root user
RUN apk add --no-cache nodejs npm git && \
    addgroup -S checker && adduser -S -G checker checker && \
    mkdir -p /tmp/gocache /tmp/gopath /tmp/pip-cache /tmp/pyuser && \
    chmod 1777 /tmp/gocache /tmp/gopath /tmp/pip-cache /tmp/pyuser

WORKDIR /app

HEALTHCHECK NONE

USER checker

# The user will mount the project root to /app
ENTRYPOINT ["python3", "scripts/check_updates.py"]
