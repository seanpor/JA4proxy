"""Tests for Phase 880b Python tarpit-server.py hardening ([MEM-02], [TEST-04])."""

from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

_TARPIT_PATH = Path("src/tarpit/tarpit-server.py")


_TARPIT_MOD = None


def _load_tarpit_module():
    global _TARPIT_MOD
    if _TARPIT_MOD is None:
        spec = importlib.util.spec_from_file_location("tarpit_server_mod", _TARPIT_PATH)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _TARPIT_MOD = mod
    return _TARPIT_MOD


@pytest.mark.asyncio
async def test_overflow_closes_immediately_without_waiting():
    mod = _load_tarpit_module()
    mod.TARPIT_MAX_CONNECTIONS = 1
    mod._active_connections = 1
    before = mod.TARPIT_OVERFLOW_REJECTED._value.get()

    writer = MagicMock()
    writer.get_extra_info.return_value = ("198.51.100.1", 12345)
    writer.close = MagicMock()

    async def _wait_closed():
        return None

    writer.wait_closed = _wait_closed
    reader = asyncio.StreamReader()

    await asyncio.wait_for(mod.limited_handler(reader, writer), timeout=0.2)
    writer.close.assert_called_once()
    assert mod.TARPIT_OVERFLOW_REJECTED._value.get() == before + 1


def test_metrics_http_auth_and_health_split(monkeypatch):
    mod = _load_tarpit_module()
    monkeypatch.setenv("TARPIT_METRICS_TOKEN", "s3cret-tok")
    status_health, _ = mod.handle_http_request("/health", {})
    assert status_health == 200

    status_unauth, _ = mod.handle_http_request("/metrics", {})
    assert status_unauth == 401

    status_wrong, _ = mod.handle_http_request("/metrics", {"authorization": "Bearer wrong"})
    assert status_wrong == 401

    status_ok, body = mod.handle_http_request("/metrics", {"authorization": "Bearer s3cret-tok"})
    assert status_ok == 200
    assert b"tarpit_connections_total" in body

    # Missing/unreadable token file must fail closed (503), never serve unauthenticated.
    monkeypatch.delenv("TARPIT_METRICS_TOKEN", raising=False)
    monkeypatch.setenv("TARPIT_METRICS_TOKEN_FILE", "/nonexistent/metrics_auth_token")
    status_missing, _ = mod.handle_http_request("/metrics", {})
    assert status_missing == 503

    monkeypatch.delenv("TARPIT_METRICS_TOKEN_FILE", raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    status_noenv, _ = mod.handle_http_request("/metrics", {})
    assert status_noenv == 503


def test_compose_prod_tarpit_nofile_and_pinned_deps():
    compose = yaml.safe_load(Path("deploy/docker/docker-compose.prod.yml").read_text())
    tarpit = compose["services"]["tarpit"]
    assert tarpit["ulimits"]["nofile"]["soft"] >= 65536
    assert tarpit["ulimits"]["nofile"]["hard"] >= 65536
    assert not tarpit.get("ports")

    reqs = Path("src/tarpit/requirements.txt").read_text()
    assert "prometheus-client==" in reqs or "prometheus_client==" in reqs
    dockerfile = Path("src/tarpit/Dockerfile").read_text()
    assert "-r /app/requirements.txt" in dockerfile or "-r requirements.txt" in dockerfile
