"""Regression tests for /api/v1/health zero-KEYS and audit_log LIST reads (Phase 882b/882d)."""

import json

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_health_makes_zero_keys_calls(
    authenticated_client: AsyncClient,
    fake_redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    async def forbid_keys(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("KEYS must not be called by /api/v1/health")

    monkeypatch.setattr(fake_redis, "keys", forbid_keys)
    r = await authenticated_client.get("/api/v1/health")
    assert r.status_code == 200
    assert not called


@pytest.mark.asyncio
async def test_panel5_reads_audit_log_list_without_wrongtype(
    authenticated_client: AsyncClient,
    fake_redis,
) -> None:
    await fake_redis.lpush(
        "management:audit_log",
        json.dumps(
            {
                "timestamp": "2027-01-02T12:00:00+00:00",
                "actor_id": "admin",
                "action_type": "dial.changed",
                "after_value": {"dial": 40},
            }
        ),
    )
    r = await authenticated_client.get("/api/v1/partials/panel5-changes")
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")
