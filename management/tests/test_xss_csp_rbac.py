"""SSE XSS escaping, nonce CSP, auditor RBAC, and canonical list reaping tests (Phase 881c)."""

from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient

from management.api import redis_client as _redis_module
from management.api.auth import _create_access_token
from management.api.main import create_app
from management.api.routes.events import _build_row


def test_sse_build_row_escapes_html_payload() -> None:
    payload = {
        "@timestamp": '<script>alert(1)</script>"\'',
        "source.ip": '<img src=x onerror=alert(1)>"\'',
        "ja4proxy.fingerprint.ja4": '<b>ja4</b>" onclick="x',
        "event.action": '" onclick=alert(1) <svg>',
        "event.risk_score": '<script>99</script>',
    }
    html_out = _build_row(payload, "1-0")
    assert "<img" not in html_out
    assert "<script>" not in html_out
    assert "<b>ja4</b>" not in html_out
    assert "<svg>" not in html_out
    assert "&lt;img" in html_out
    assert "ttl_seconds" not in html_out
    assert "duration_hours" in html_out


@pytest.mark.asyncio
async def test_csp_has_no_unsafe_inline_or_unsafe_eval(
    authenticated_client: AsyncClient,
) -> None:
    r = await authenticated_client.get("/api/v1/health")
    csp = r.headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "'nonce-" in csp
    assert "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0]
    assert "'unsafe-eval'" not in csp


@pytest.mark.asyncio
async def test_auditor_cannot_dismiss_findings(fake_redis) -> None:
    app = create_app()
    await _redis_module.init_redis(override_client=fake_redis)
    await fake_redis.hset("analytics:finding:f1", mapping={"type": "scan", "model_version": "1"})
    token = _create_access_token("auditor-user", role="auditor")
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        cookies={"token": token},
    ) as client:
        for path in (
            "/api/v1/triage/dismiss/203.0.113.5",
            "/api/v1/intelligence/dismiss/f1",
            "/api/v1/intelligence/mark-fp/f1",
        ):
            r = await client.post(path)
            assert r.status_code == 403, f"{path}: auditor got {r.status_code}"
    await _redis_module.close_redis()


@pytest.mark.asyncio
async def test_canonical_lists_reaps_expired_entries(
    authenticated_client: AsyncClient,
    fake_redis,
) -> None:
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    rid = "expired-entry-1"
    entry = "t13d0000h2_deadbeefdead_deadbeefdead"
    await fake_redis.set("blocklist:migrated", "1")
    await fake_redis.sadd("blocklist:idx", rid)
    await fake_redis.sadd("ja4:blacklist", entry)
    await fake_redis.hset(
        f"blocklist:entry:{rid}",
        mapping={
            "id": rid,
            "entry": entry,
            "list_type": "blocklist",
            "managed_by": "manual",
            "note": "old",
            "created_at": past,
            "created_by": "admin",
            "expires_at": past,
        },
    )
    r = await authenticated_client.get("/api/v1/blocklist")
    assert r.status_code == 200
    assert await fake_redis.sismember("ja4:blacklist", entry) == 0
    assert await fake_redis.sismember("blocklist:idx", rid) == 0
    assert await fake_redis.exists(f"blocklist:entry:{rid}") == 0
