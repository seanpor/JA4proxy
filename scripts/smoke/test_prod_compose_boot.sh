#!/usr/bin/env bash
# scripts/smoke/test_prod_compose_boot.sh — End-to-end boot gate for
# deploy/docker/docker-compose.prod.yml (Phase 884c, [TEST-01]).
#
# Verifies:
#   1. proxy boots cleanly as distroless nonroot under config/seccomp/proxy.json
#      and authenticates to Redis via Unix socket + ACL template.
#   2. /livez and /readyz return 200 and HAProxy marks ja4proxy_workers UP.
#   3. A real TLS 1.3 handshake + payload flows HAProxy -> ja4pd -> upstream.
#   4. Redis events:connection stream records >= 1 connection event.
#
# Safe for developer workstations and CI: stores ephemeral 0644 secrets only in
# mktemp -d (never touching deploy/secrets/), remaps host ports via an ephemeral
# compose override, and tears down all resources on EXIT.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker CLI is required" >&2
  exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl is required" >&2
  exit 1
fi

PROJECT_NAME="ja4prod-smoke-$$"
TMP_DIR="$(mktemp -d)"
HAPROXY_TLS_PORT="${PROD_SMOKE_TLS_PORT:-18443}"
HAPROXY_HTTP_PORT="${PROD_SMOKE_HTTP_PORT:-18080}"
HAPROXY_STATS_PORT="${PROD_SMOKE_STATS_PORT:-18404}"

cleanup() {
  local rc=$?
  docker compose -p "$PROJECT_NAME" \
    -f deploy/docker/docker-compose.prod.yml \
    -f "$TMP_DIR/compose.override.yml" \
    down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
  exit "$rc"
}
trap cleanup EXIT INT TERM

mkdir -p "$TMP_DIR/logs" "$TMP_DIR/secrets"
chmod 0777 "$TMP_DIR/logs"

SECRET_NAMES=(
  redis_password
  management_redis_password
  analytics_redis_password
  ja4tap_redis_password
  exporter_redis_password
  grafana_password
  abuseipdb_api_key
  metrics_auth_token
)
HOST_GID="$(id -g)"
SECRETS_OVERRIDE="secrets:"
for name in "${SECRET_NAMES[@]}"; do
  path="${TMP_DIR}/secrets/${name}.txt"
  openssl rand -hex 24 > "$path"
  # Least-privilege group-readable (no world bits); containers share HOST_GID via group_add.
  chmod 640 "$path"
  SECRETS_OVERRIDE="${SECRETS_OVERRIDE}
  ${name}:
    file: ${path}"
done

# Ephemeral self-signed TLS 1.3 echo backend (no dependency on host certs).
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TMP_DIR/upstream.key" \
  -out "$TMP_DIR/upstream.crt" \
  -subj "/CN=mock-upstream" \
  -days 1 >/dev/null 2>&1
chmod 644 "$TMP_DIR/upstream.key" "$TMP_DIR/upstream.crt"

cat > "$TMP_DIR/mock_upstream.py" <<'PY'
import socket, ssl, threading

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain("/tls/upstream.crt", "/tls/upstream.key")

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 8443))
srv.listen(64)

def handle(raw):
    try:
        with ctx.wrap_socket(raw, server_side=True) as conn:
            conn.settimeout(5.0)
            data = conn.recv(4096)
            if data:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
    except Exception:
        pass
    finally:
        raw.close()

while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY

# Omit apparmor:ja4proxy-docker only when the host kernel has not loaded it;
# seccomp:../../config/seccomp/proxy.json is ALWAYS kept enforced.
SECURITY_OPT_BLOCK="      - no-new-privileges:true
      - seccomp:${REPO_ROOT}/config/seccomp/proxy.json"
if [ -r /sys/kernel/security/apparmor/profiles ] && grep -q '^ja4proxy-docker ' /sys/kernel/security/apparmor/profiles 2>/dev/null; then
  SECURITY_OPT_BLOCK="${SECURITY_OPT_BLOCK}
      - apparmor:ja4proxy-docker"
fi

cat > "$TMP_DIR/compose.override.yml" <<EOF
services:
  mock-upstream:
    image: python:3.15.3-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1
    command: ["python3", "/app/mock_upstream.py"]
    volumes:
      - ${TMP_DIR}/mock_upstream.py:/app/mock_upstream.py:ro
      - ${TMP_DIR}/upstream.crt:/tls/upstream.crt:ro
      - ${TMP_DIR}/upstream.key:/tls/upstream.key:ro
    networks:
      - ja4proxy-backend
  haproxy:
    ports: !override
      - "127.0.0.1:${HAPROXY_TLS_PORT}:443"
      - "127.0.0.1:${HAPROXY_HTTP_PORT}:80"
      - "127.0.0.1:${HAPROXY_STATS_PORT}:8404"
  redis:
    group_add:
      - "${HOST_GID}"
  tarpit:
    group_add:
      - "${HOST_GID}"
  proxy:
    group_add: !override
      - "999"
      - "${HOST_GID}"
    volumes: !override
      - ${REPO_ROOT}/config:/app/config:ro
      - ${TMP_DIR}/logs:/app/logs
      - redis-sock:/var/run/redis
    security_opt: !override
${SECURITY_OPT_BLOCK}
${SECRETS_OVERRIDE}
EOF

export BACKEND_HOST=mock-upstream
export BACKEND_PORT=8443
export TAP_INTERFACE=lo
export HAPROXY_STATS_USER="ja4smoke"
export HAPROXY_STATS_PASSWORD
HAPROXY_STATS_PASSWORD="$(openssl rand -hex 16)"
export ANALYTICS_REDIS_PASSWORD
ANALYTICS_REDIS_PASSWORD="$(cat "${TMP_DIR}/secrets/analytics_redis_password.txt")"

echo "=== Starting production compose data plane (${PROJECT_NAME}) ==="
docker compose -p "$PROJECT_NAME" \
  -f deploy/docker/docker-compose.prod.yml \
  -f "$TMP_DIR/compose.override.yml" \
  up -d --build redis tarpit mock-upstream proxy haproxy

echo "=== Waiting for proxy /livez, /readyz, and HAProxy backend UP ==="
ready=0
for _ in $(seq 1 60); do
  if stats="$(curl -sf --max-time 3 -u "${HAPROXY_STATS_USER}:${HAPROXY_STATS_PASSWORD}" "http://127.0.0.1:${HAPROXY_STATS_PORT}/stats;csv" 2>/dev/null)"; then
    if echo "$stats" | awk -F, '$1=="ja4proxy_workers" && $2=="BACKEND" && $18=="UP" {found=1} END{exit !found}'; then
      ready=1
      break
    fi
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "ERROR: HAProxy backend ja4proxy_workers did not report UP within 60s" >&2
  docker compose -p "$PROJECT_NAME" -f deploy/docker/docker-compose.prod.yml -f "$TMP_DIR/compose.override.yml" logs --tail=80 proxy redis haproxy >&2 || true
  exit 1
fi
echo "  ✓ HAProxy reports ja4proxy_workers UP"

# Query /livez, /readyz, and tarpit /metrics auth enforcement from backend network.
METRICS_TOKEN_VAL="$(cat "${TMP_DIR}/secrets/metrics_auth_token.txt")"
docker run --rm --network "${PROJECT_NAME}_ja4proxy-backend" \
  -e METRICS_TOKEN_VAL="$METRICS_TOKEN_VAL" \
  python:3.15.3-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1 \
  python3 -c '
import json, os, urllib.error, urllib.request
for path in ("/livez", "/readyz"):
    with urllib.request.urlopen(f"http://proxy:9090{path}", timeout=5) as resp:
        assert resp.status == 200, f"{path} returned {resp.status}"
        if path == "/readyz":
            body = json.loads(resp.read().decode())
            assert body.get("redis") == "ok", f"/readyz redis not ok: {body}"
print("  ✓ proxy /livez and /readyz (redis=ok) returned 200")
try:
    urllib.request.urlopen("http://tarpit:9099/metrics", timeout=5)
    raise AssertionError("unauthenticated tarpit /metrics unexpectedly succeeded")
except urllib.error.HTTPError as exc:
    assert exc.code == 401, f"expected 401 from unauth tarpit /metrics, got {exc.code}"
tok = os.environ["METRICS_TOKEN_VAL"]
req = urllib.request.Request(
    "http://tarpit:9099/metrics",
    headers={"Authorization": f"Bearer {tok}"},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    assert resp.status == 200, f"auth tarpit /metrics returned {resp.status}"
print("  ✓ tarpit /metrics enforces bearer auth (401 unauth, 200 authed)")
'

echo "=== Sending TLS 1.3 handshake + HTTP request via HAProxy -> ja4pd -> mock-upstream ==="
resp="$(printf 'GET / HTTP/1.1\r\nHost: mock-upstream\r\nConnection: close\r\n\r\n' \
  | openssl s_client -connect "127.0.0.1:${HAPROXY_TLS_PORT}" -servername mock-upstream -tls1_3 -quiet 2>/dev/null || true)"
if ! grep -q "200 OK" <<< "$resp"; then
  echo "ERROR: TLS 1.3 end-to-end request failed (response=${resp})" >&2
  docker compose -p "$PROJECT_NAME" -f deploy/docker/docker-compose.prod.yml -f "$TMP_DIR/compose.override.yml" logs --tail=80 proxy haproxy >&2 || true
  exit 1
fi
echo "  ✓ TLS 1.3 request succeeded end-to-end"

echo "=== Verifying Redis events:connection stream incremented ==="
xlen=0
for _ in $(seq 1 15); do
  xlen="$(docker compose -p "$PROJECT_NAME" \
    -f deploy/docker/docker-compose.prod.yml \
    -f "$TMP_DIR/compose.override.yml" \
    exec -T redis sh -c 'redis-cli --no-auth-warning --user management --pass "$(cat /run/secrets/management_redis_password)" XLEN events:connection' 2>/dev/null | tr -d '[:space:]' || echo 0)"
  if [ "${xlen:-0}" -ge 1 ] 2>/dev/null; then
    break
  fi
  sleep 1
done
if [ "${xlen:-0}" -lt 1 ] 2>/dev/null; then
  echo "ERROR: events:connection XLEN=${xlen} (expected >= 1)" >&2
  docker compose -p "$PROJECT_NAME" -f deploy/docker/docker-compose.prod.yml -f "$TMP_DIR/compose.override.yml" logs --tail=80 proxy redis >&2 || true
  exit 1
fi
echo "  ✓ events:connection XLEN=${xlen}"
echo "✓ Production Compose boot smoke test PASSED"
