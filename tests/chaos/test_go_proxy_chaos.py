"""
Chaos and resilience tests for the Go proxy (hardened Phase 884b, [TEST-05]).

Verifies that the Go proxy remains stable and fails open under adverse
conditions: blackholed Redis (real TLS 1.3 ClientHello + payload round-trip
< 250ms with circuit breaker open), malformed TLS input, bad PROXY protocol
headers, graceful SIGTERM drain, and unknown config keys.

Requires: Go binary at bin/ja4pd (or GO_BINARY env var).
Build with: GOROOT=/snap/go/current go build -o bin/ja4pd ./cmd/ja4pd
"""

import glob
import os
import pathlib
import re
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request

import pytest

GO_BINARY = os.environ.get("GO_BINARY", "bin/ja4pd")

pytestmark = pytest.mark.skipif(
    not (os.path.exists(GO_BINARY) or os.path.exists("/usr/local/bin/ja4pd")),
    reason=(
        "Go binary not built; run: "
        "GOROOT=/snap/go/current go build -o bin/ja4pd ./cmd/ja4pd"
    ),
)

_GO_BIN = GO_BINARY if os.path.exists(GO_BINARY) else "/usr/local/bin/ja4pd"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _check_port(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _wait_for_port(host: str, port: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _check_port(host, port, timeout=0.5):
            return True
        time.sleep(0.1)
    return False


def _build_tls13_client_hello(sni: str = "chaos.example.com") -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_ext = (
        struct.pack("!HHH", 0x0000, 2 + 1 + 2 + len(sni_bytes), 1 + 2 + len(sni_bytes))
        + b"\x00"
        + struct.pack("!H", len(sni_bytes))
        + sni_bytes
    )
    sv_ext = struct.pack("!HHBBB", 0x002B, 3, 2, 0x03, 0x04)
    exts = sni_ext + sv_ext
    body = (
        b"\x03\x03"
        + (b"\x01" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def _write_temp_config(
    proxy_port: int,
    metrics_port: int,
    redis_port: int,
    backend_port: int,
    *,
    proxy_protocol: bool = False,
) -> str:
    cfg = f"""proxy:
  bind_host: "127.0.0.1"
  bind_port: {proxy_port}
  backend_host: "127.0.0.1"
  backend_port: {backend_port}
  proxy_protocol: {"true" if proxy_protocol else "false"}
  read_timeout: 3
  write_timeout: 3
  connection_timeout: 5
  drain_timeout_seconds: 5
redis:
  host: "127.0.0.1"
  port: {redis_port}
  timeout: 1
metrics:
  enabled: true
  port: {metrics_port}
  bind_host: "127.0.0.1"
logging:
  level: "warn"
  format: "json"
"""
    fd, path = tempfile.mkstemp(prefix="ja4chaos-", suffix=".yml")
    with os.fdopen(fd, "w") as f:
        f.write(cfg)
    return path


def _start_echo_server() -> tuple[int, threading.Event, socket.socket]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port = int(srv.getsockname()[1])
    stop = threading.Event()

    def _serve() -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            def _echo(c: socket.socket) -> None:
                try:
                    c.settimeout(3.0)
                    while not stop.is_set():
                        data = c.recv(4096)
                        if not data:
                            break
                        c.sendall(data)
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=_echo, args=(conn,), daemon=True).start()

    threading.Thread(target=_serve, daemon=True).start()
    return port, stop, srv


def _start_blackhole_server() -> tuple[int, threading.Event, socket.socket]:
    """TCP listener that accepts connections and never replies (wedged Redis)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port = int(srv.getsockname()[1])
    stop = threading.Event()
    held: list[socket.socket] = []

    def _serve() -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
                held.append(conn)
            except socket.timeout:
                continue
            except OSError:
                break
        for c in held:
            try:
                c.close()
            except OSError:
                pass

    threading.Thread(target=_serve, daemon=True).start()
    return port, stop, srv


def _start_proxy_with_config(cfg_path: str) -> subprocess.Popen[bytes]:
    env = {
        **os.environ,
        "CONFIG_PATH": cfg_path,
        "JA4PROXY_ALLOW_UNAUTH_REDIS": "1",
        "JA4PROXY_ALLOW_UNAUTH_METRICS": "1",
    }
    return subprocess.Popen(
        [_GO_BIN],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def _stop_proxy(proc: subprocess.Popen[bytes], cfg_path: str) -> None:
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    finally:
        try:
            os.unlink(cfg_path)
        except OSError:
            pass


def _require_started(proc: subprocess.Popen[bytes], port: int, timeout: float = 10.0) -> None:
    started = _wait_for_port("127.0.0.1", port, timeout=timeout)
    if not started:
        if proc.poll() is not None:
            _, err = proc.communicate(timeout=2)
            pytest.fail(
                f"Go proxy exited unexpectedly (rc={proc.returncode}): "
                f"{err.decode(errors='replace')[:500]}"
            )
        pytest.fail(f"Go proxy did not start listening on 127.0.0.1:{port} within {timeout}s")


def test_go_proxy_adversarial_clienthello_no_panic() -> None:
    """Every adversarial corpus file must not crash the Go proxy."""
    corpus = glob.glob("tests/adversarial/corpus/*.bin")
    assert corpus, "expected adversarial corpus files in tests/adversarial/corpus/"

    backend_port, stop_be, be_srv = _start_echo_server()
    proxy_port = _free_port()
    metrics_port = _free_port()
    redis_port = _free_port()
    cfg_path = _write_temp_config(proxy_port, metrics_port, redis_port, backend_port)
    proc = _start_proxy_with_config(cfg_path)
    try:
        _require_started(proc, proxy_port)
        for path in corpus:
            data = pathlib.Path(path).read_bytes()
            if not data:
                continue
            try:
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=2) as sock:
                    sock.sendall(data)
                    sock.settimeout(0.5)
                    try:
                        sock.recv(4096)
                    except OSError:
                        pass
            except OSError:
                pass
        assert proc.poll() is None, f"Go proxy exited during corpus replay (rc={proc.returncode})"
        assert _check_port("127.0.0.1", proxy_port, timeout=2.0)
    finally:
        _stop_proxy(proc, cfg_path)
        stop_be.set()
        be_srv.close()


def test_go_proxy_starts_with_unknown_config_keys() -> None:
    """Go proxy must either reject cleanly or start listening — never segfault or lie."""
    proxy_port = _free_port()
    metrics_port = _free_port()
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False) as f:
        f.write(
            "proxy:\n"
            f"  bind_host: 127.0.0.1\n"
            f"  bind_port: {proxy_port}\n"
            f"  backend_host: 127.0.0.1\n"
            f"  backend_port: {_free_port()}\n"
            f"metrics:\n"
            f"  enabled: true\n"
            f"  port: {metrics_port}\n"
            f"  bind_host: 127.0.0.1\n"
            "unknown_key_that_does_not_exist: true\n"
        )
        config_path = f.name

    proc = _start_proxy_with_config(config_path)
    try:
        try:
            proc.wait(timeout=3)
            assert proc.returncode is not None and proc.returncode >= 0 and proc.returncode != 2, (
                f"Proxy crashed or panicked on unknown config keys (rc={proc.returncode})"
            )
        except subprocess.TimeoutExpired:
            assert _wait_for_port("127.0.0.1", proxy_port, timeout=5.0), (
                "Proxy stayed alive on unknown config keys but never started listening"
            )
    finally:
        _stop_proxy(proc, config_path)


def test_go_proxy_blackholed_redis_tls_forwarding_and_circuit_breaker() -> None:
    """Under a blackholed Redis TCP listener, proxy must forward TLS 1.3 intact
    in < 250ms once tripped and expose ja4proxy_redis_circuit_state.
    """
    be_port, stop_be, be_srv = _start_echo_server()
    bh_port, stop_bh, bh_srv = _start_blackhole_server()
    proxy_port = _free_port()
    metrics_port = _free_port()
    cfg_path = _write_temp_config(proxy_port, metrics_port, bh_port, be_port)
    proc = _start_proxy_with_config(cfg_path)
    try:
        _require_started(proc, proxy_port)

        hello = _build_tls13_client_hello()
        app_rec = b"\x17\x03\x03\x00\x05hello"
        wire = hello + app_rec

        # Warm-up calls trip the Redis circuit breaker against the blackhole.
        for _ in range(5):
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=2.0) as sock:
                sock.settimeout(2.0)
                sock.sendall(wire)
                buf = b""
                while len(buf) < len(wire):
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                assert buf == wire, f"TLS payload mismatch during blackhole warm-up: {len(buf)} != {len(wire)}"

        # Measured round-trip after breaker is open MUST finish in < 250ms.
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=1.0) as sock:
            sock.settimeout(1.0)
            sock.sendall(wire)
            buf = b""
            while len(buf) < len(wire):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
        elapsed = time.monotonic() - started
        assert buf == wire, "TLS 1.3 ClientHello + payload corrupted under blackholed Redis"
        assert elapsed < 0.250, (
            f"Blackholed-Redis TLS round-trip took {elapsed:.3f}s (want < 0.250s)"
        )

        with urllib.request.urlopen(
            f"http://127.0.0.1:{metrics_port}/metrics", timeout=3.0
        ) as resp:
            metrics_body = resp.read().decode("utf-8", errors="replace")
        cb_match = re.search(
            r"^ja4proxy_redis_circuit_state(?:\{[^}]*\})?\s+([0-9eE.+-]+)",
            metrics_body,
            re.MULTILINE,
        )
        assert cb_match is not None, (
            "ja4proxy_redis_circuit_state metric missing from /metrics"
        )
        assert float(cb_match.group(1)) >= 1.0, (
            f"expected circuit breaker open/half-open (>=1.0) under blackholed Redis, got {cb_match.group(1)}"
        )
    finally:
        _stop_proxy(proc, cfg_path)
        stop_bh.set()
        bh_srv.close()
        stop_be.set()
        be_srv.close()


def test_go_proxy_malformed_proxy_protocol_header() -> None:
    """Garbage before TLS ClientHello must not crash the Go proxy."""
    be_port, stop_be, be_srv = _start_echo_server()
    proxy_port = _free_port()
    metrics_port = _free_port()
    redis_port = _free_port()
    cfg_path = _write_temp_config(
        proxy_port, metrics_port, redis_port, be_port, proxy_protocol=True
    )
    proc = _start_proxy_with_config(cfg_path)
    try:
        _require_started(proc, proxy_port)
        garbage_payloads = [
            b"PROXY GARBAGE HEADER\r\n",
            b"\xff\xfe\x00\x01" * 20,
            b"GET / HTTP/1.1\r\nHost: evil\r\n\r\n",
            b"\x00" * 256,
            b"PROXY TCP4 999.999.999.999 256.0.0.1 99999 99999\r\n",
        ]
        for payload in garbage_payloads:
            try:
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=2) as sock:
                    sock.sendall(payload)
                    sock.settimeout(0.5)
                    try:
                        sock.recv(4096)
                    except OSError:
                        pass
            except OSError:
                pass
        assert proc.poll() is None, f"Go proxy exited after malformed PROXY header (rc={proc.returncode})"
        assert _check_port("127.0.0.1", proxy_port, timeout=2.0)
    finally:
        _stop_proxy(proc, cfg_path)
        stop_be.set()
        be_srv.close()


def test_go_proxy_sigterm_drain() -> None:
    """SIGTERM must drain and exit cleanly within 15 seconds."""
    be_port, stop_be, be_srv = _start_echo_server()
    proxy_port = _free_port()
    metrics_port = _free_port()
    redis_port = _free_port()
    cfg_path = _write_temp_config(proxy_port, metrics_port, redis_port, be_port)
    proc = _start_proxy_with_config(cfg_path)
    conn = None
    try:
        _require_started(proc, proxy_port)
        conn = socket.create_connection(("127.0.0.1", proxy_port), timeout=2)
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=15)
        assert proc.returncode is not None and (
            proc.returncode in (0, -signal.SIGTERM.value)
            or (proc.returncode > 0 and proc.returncode != 2)
        ), f"Go proxy crashed or panicked on SIGTERM: rc={proc.returncode}"
    finally:
        if conn is not None:
            conn.close()
        _stop_proxy(proc, cfg_path)
        stop_be.set()
        be_srv.close()
