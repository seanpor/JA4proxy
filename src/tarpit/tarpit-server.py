#!/usr/bin/env python3
"""
Tarpit server for JA4proxy.

Accepts TCP connections and responds extremely slowly, wasting attacker
resources (sockets, threads, bandwidth) while costing us almost nothing.

The server pretends to be a slow TLS endpoint — it sends bytes at
~1 byte/second for a configurable duration, keeping the attacker's
connection open and their socket occupied.
"""

import asyncio
import hmac
import logging
import os
import signal
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

# Metrics
TARPIT_CONNECTIONS = Counter("tarpit_connections_total", "Total connections received")
TARPIT_OVERFLOW_REJECTED = Counter(
    "tarpit_overflow_rejected_total", "Connections rejected immediately at capacity"
)
TARPIT_ACTIVE = Gauge(
    "tarpit_active_connections", "Currently active tarpit connections"
)
TARPIT_DURATION = Histogram(
    "tarpit_connection_duration_seconds",
    "Time connections were held",
    buckets=[1, 5, 10, 15, 30, 45, 60, 90, 120],
)
TARPIT_BYTES_SENT = Counter(
    "tarpit_bytes_sent_total", "Total bytes trickled to clients"
)

logger = logging.getLogger("tarpit")

# Configurable via environment
TARPIT_PORT = int(os.environ.get("TARPIT_PORT", 8888))
TARPIT_DURATION_SECS = int(os.environ.get("TARPIT_DURATION", 60))
TARPIT_MAX_LIFETIME = int(os.environ.get("TARPIT_MAX_LIFETIME", max(TARPIT_DURATION_SECS, 60)))
TARPIT_METRICS_PORT = int(os.environ.get("TARPIT_METRICS_PORT", 9099))
TARPIT_MAX_CONNECTIONS = int(os.environ.get("TARPIT_MAX_CONNECTIONS", 1000))
TARPIT_SO_RCVBUF = 4096

# Fake TLS ServerHello-ish bytes to trickle (looks like a slow TLS server)
TARPIT_PAYLOAD = (
    b"\x16\x03\x03"  # TLS record header (handshake, TLS 1.2)
    + b"\x00" * 64  # Padding — sent very slowly
)

_active_connections = 0


_DEV_ENVS = frozenset({"dev", "development", "test", "testing", "local", "ci"})


def _metrics_token() -> str:
    tok = os.environ.get("TARPIT_METRICS_TOKEN", "").strip()
    if tok:
        return tok
    token_file = os.environ.get("TARPIT_METRICS_TOKEN_FILE", "").strip()
    if token_file:
        try:
            return Path(token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            logger.warning("tarpit | event=metrics_token_read_error | path=%s | error=%s", token_file, exc)
            return ""
    return ""


def handle_http_request(path: str, headers: dict[str, str]) -> tuple[int, bytes]:
    """Handle split /health (unauthenticated) vs /metrics (fail-closed bearer auth)."""
    clean_path = path.split("?", 1)[0]
    if clean_path == "/health":
        return 200, b"ok\n"
    if clean_path == "/metrics":
        expected = _metrics_token()
        if not expected:
            has_token_cfg = bool(
                os.environ.get("TARPIT_METRICS_TOKEN", "").strip()
                or os.environ.get("TARPIT_METRICS_TOKEN_FILE", "").strip()
            )
            env = os.environ.get("ENVIRONMENT", "").strip().lower()
            if has_token_cfg or env not in _DEV_ENVS:
                return 503, b"metrics auth token unavailable\n"
            return 200, generate_latest()
        auth = headers.get("authorization", "") or headers.get("Authorization", "")
        if not hmac.compare_digest(auth, f"Bearer {expected}"):
            return 401, b"unauthorized\n"
        return 200, generate_latest()
    return 404, b"not found\n"


class _TarpitHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        status, body = handle_http_request(self.path, dict(self.headers.items()))
        self.send_response(status)
        if self.path.split("?", 1)[0] == "/metrics" and status == 200:
            self.send_header("Content-Type", CONTENT_TYPE_LATEST)
        else:
            self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def _clamp_rcvbuf(writer) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, TARPIT_SO_RCVBUF)
        except OSError:
            pass


async def _drain_input(reader) -> None:
    try:
        await asyncio.wait_for(reader.read(4096), timeout=0.01)
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass


async def handle_tarpit_connection(reader, writer):
    """Hold a connection open, trickling bytes slowly up to TARPIT_MAX_LIFETIME."""
    client_addr = writer.get_extra_info("peername")
    client_ip = client_addr[0] if client_addr else "unknown"

    _clamp_rcvbuf(writer)
    TARPIT_CONNECTIONS.inc()
    TARPIT_ACTIVE.inc()
    start_time = time.monotonic()
    deadline = start_time + TARPIT_MAX_LIFETIME

    logger.info("TARPIT: Trapping connection from %s", client_ip)

    try:
        for i in range(TARPIT_DURATION_SECS):
            if time.monotonic() >= deadline:
                break
            byte_to_send = TARPIT_PAYLOAD[
                i % len(TARPIT_PAYLOAD) : i % len(TARPIT_PAYLOAD) + 1
            ]
            writer.write(byte_to_send)
            await writer.drain()
            TARPIT_BYTES_SENT.inc()
            await _drain_input(reader)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            await asyncio.sleep(min(1.0, remaining))
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
        pass
    except Exception as e:  # noqa: BLE001
        logger.debug("Tarpit connection ended: %s", e)
    finally:
        duration = time.monotonic() - start_time
        TARPIT_DURATION.observe(duration)
        TARPIT_ACTIVE.dec()
        logger.info("TARPIT: Released %s after %.1fs", client_ip, duration)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass


async def limited_handler(reader, writer):
    """Reject immediately at capacity instead of queueing behind a semaphore."""
    global _active_connections
    if _active_connections >= TARPIT_MAX_CONNECTIONS:
        TARPIT_OVERFLOW_REJECTED.inc()
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        return
    _active_connections += 1
    try:
        await handle_tarpit_connection(reader, writer)
    finally:
        _active_connections -= 1


async def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )

    httpd = ThreadingHTTPServer(("0.0.0.0", TARPIT_METRICS_PORT), _TarpitHTTPHandler)
    Thread(target=httpd.serve_forever, daemon=True).start()
    logger.info("Tarpit HTTP (/health, authed /metrics) on :%s", TARPIT_METRICS_PORT)

    server = await asyncio.start_server(limited_handler, "0.0.0.0", TARPIT_PORT)
    logger.info("Tarpit server listening on :%s", TARPIT_PORT)
    logger.info("Tarpit duration: %ss (max lifetime %ss)", TARPIT_DURATION_SECS, TARPIT_MAX_LIFETIME)

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, lambda: asyncio.create_task(shutdown(server)))

    try:
        async with server:
            await server.serve_forever()
    finally:
        httpd.shutdown()


async def shutdown(server):
    logger.info("Tarpit shutting down...")
    server.close()
    await server.wait_closed()


if __name__ == "__main__":
    asyncio.run(main())
