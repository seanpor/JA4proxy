"""GDPR Art. 17 complete DSAR erasure regression tests (Phase 883a, [PRIV-01])."""

import json

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_dsar_erase_scrubs_streams_all_keys_ipv6_and_writes_hmac_tombstone(
    authenticated_client: AsyncClient,
    fake_redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GDPR_ERASURE_PEPPER", "test-pepper-secret")
    ip4 = "203.0.113.5"
    ip6_noncanon = "2001:0db8:0000:0000:0000:0000:0000:0001"
    ip6_canon = "2001:db8::1"

    await fake_redis.xadd(
        "events:connection",
        {"event": json.dumps({"source.ip": ip4, "event.action": "allow"})},
    )
    await fake_redis.xadd(
        "events:connection",
        {"event": json.dumps({"source.ip": f"::ffff:{ip4}", "event.action": "allow"})},
    )
    await fake_redis.xadd(
        "events:connection",
        {"event": json.dumps({"source.ip": ip6_noncanon, "event.action": "allow"})},
    )
    await fake_redis.xadd(
        "events:connection",
        {"event": json.dumps({"source.ip": "198.51.100.99", "event.action": "allow"})},
    )
    for k in (
        f"return_visitor:{ip4}",
        f"return_visitor:{ip6_noncanon}",
        f"lifespan:{ip4}",
        f"concurrent:{ip4}",
        f"tls_alerts:{ip4}",
        f"session:{ip4}",
        f"rdap:ip:{ip4}",
        f"abuseipdb:{ip4}",
        f"fp:os:ip:{ip4}",
        f"dns:fcrdns:{ip4}",
        f"offense:{ip4}",
        f"beacon:{ip4}:t13d",
    ):
        await fake_redis.set(k, "val")
    await fake_redis.zadd("beacon:suspects", {f"{ip4}:t13d": 1700000000})
    await fake_redis.xadd("webhooks:dlq", {"payload": json.dumps({"ip": ip4})})

    r1 = await authenticated_client.request(
        "DELETE",
        f"/api/v1/compliance/dsar/{ip4}",
        json={"ticket": "GDPR-2027-001"},
    )
    assert r1.status_code == 200, r1.text
    r2 = await authenticated_client.request(
        "DELETE",
        f"/api/v1/compliance/dsar/{ip6_canon}",
        json={"ticket": "GDPR-2027-002"},
    )
    assert r2.status_code == 200, r2.text

    # Only the unrelated IP event remains in events:connection.
    remaining = await fake_redis.xrange("events:connection", min="-", max="+", count=100)
    assert len(remaining) == 1
    assert "198.51.100.99" in remaining[0][1]["event"]
    assert await fake_redis.zcard("beacon:suspects") == 0
    assert await fake_redis.xlen("webhooks:dlq") == 0
    assert await fake_redis.exists(f"return_visitor:{ip4}") == 0
    assert await fake_redis.exists(f"return_visitor:{ip6_noncanon}") == 0
    assert await fake_redis.exists(f"fp:os:ip:{ip4}") == 0
    assert await fake_redis.exists(f"beacon:{ip4}:t13d") == 0

    # Peppered HMAC tombstones contain NO plaintext IPs!
    tombstones = await fake_redis.lrange("management:gdpr_erasure_log", 0, -1)
    assert len(tombstones) == 2
    for raw in tombstones:
        assert ip4 not in raw
        assert ip6_canon not in raw
        parsed = json.loads(raw)
        assert len(parsed["hmac"]) == 64
        assert isinstance(parsed["ts"], int)


@pytest.mark.asyncio
async def test_dsar_erase_avoids_prefix_collision_and_fails_closed_without_pepper(
    authenticated_client: AsyncClient,
    fake_redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GDPR_ERASURE_PEPPER", "test-pepper-secret")
    await fake_redis.set("rate:1.2.3.1:60s", "target")
    await fake_redis.set("rate:1.2.3.10:60s", "bystander")
    await fake_redis.set("abuseipdb:1.2.3.100", "bystander")
    await fake_redis.set("offense:21.2.3.1", "bystander")
    await fake_redis.set("offense:subnet:1.2.3.1/24", "bystander")
    await fake_redis.xadd("webhooks:dlq", {"payload": json.dumps({"ip": "1.2.3.1"})})
    await fake_redis.xadd("webhooks:dlq", {"payload": json.dumps({"ip": "1.2.3.10"})})

    r = await authenticated_client.request(
        "DELETE",
        "/api/v1/compliance/dsar/1.2.3.1",
        json={"ticket": "GDPR-2027-COLLIDE"},
    )
    assert r.status_code == 200, r.text
    assert await fake_redis.exists("rate:1.2.3.1:60s") == 0
    assert await fake_redis.exists("rate:1.2.3.10:60s") == 1
    assert await fake_redis.exists("abuseipdb:1.2.3.100") == 1
    assert await fake_redis.exists("offense:21.2.3.1") == 1
    assert await fake_redis.exists("offense:subnet:1.2.3.1/24") == 1
    assert await fake_redis.xlen("webhooks:dlq") == 1

    # Unset ENVIRONMENT without GDPR_ERASURE_PEPPER must fail closed (500).
    # Supply matching CSRF cookie/header because CSRF middleware also fails
    # closed when ENVIRONMENT is unset.
    monkeypatch.delenv("GDPR_ERASURE_PEPPER", raising=False)
    monkeypatch.delenv("GDPR_ERASURE_PEPPER_FILE", raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    from management.api.middleware.csrf import issue_token

    csrf_tok = issue_token("admin")
    authenticated_client.cookies.set("csrf_token", csrf_tok)
    r_fail = await authenticated_client.request(
        "DELETE",
        "/api/v1/compliance/dsar/198.51.100.7",
        json={"ticket": "GDPR-2027-NOPEPPER"},
        headers={"X-CSRF-Token": csrf_tok},
    )
    assert r_fail.status_code == 500


@pytest.mark.asyncio
async def test_dsar_erase_partial_failures_do_not_expose_exception_details(
    authenticated_client: AsyncClient,
    fake_redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression test for CodeQL #114: partial_failures returns category names, not exception text."""
    monkeypatch.setenv("GDPR_ERASURE_PEPPER", "test-pepper-secret")
    orig_zrange = fake_redis.zrange

    async def _fail_beacon_suspects(name, *args, **kwargs):
        if name == "beacon:suspects":
            raise RuntimeError("internal-redis-stack-secret")
        return await orig_zrange(name, *args, **kwargs)

    monkeypatch.setattr(fake_redis, "zrange", _fail_beacon_suspects)

    r = await authenticated_client.request(
        "DELETE",
        "/api/v1/compliance/dsar/198.51.100.44",
        json={"ticket": "GDPR-2027-PARTIAL"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["partial_failures"] == ["beacon:suspects"]
    assert "internal-redis-stack-secret" not in r.text
