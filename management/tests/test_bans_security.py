"""Security regression tests for /api/v1/bans (Phase 881a, [SEC-04])."""

import time

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_ban_ipv6_64_stored_as_single_cidr_entry(
    authenticated_client: AsyncClient,
    fake_redis,
) -> None:
    start = time.monotonic()
    r = await authenticated_client.post(
        "/api/v1/bans",
        json={
            "ip": "2001:db8:abcd::/64",
            "reason": "hostile ipv6 subnet test",
            "duration_hours": 1,
        },
    )
    elapsed = time.monotonic() - start
    assert r.status_code in (200, 201), r.text
    assert elapsed < 1.0, f"IPv6 /64 ban took too long: {elapsed:.3f}s"

    # Single canonical hash entry — zero host expansion into ban:* keys.
    cidrs = await fake_redis.hgetall("ja4proxy:ban_cidrs")
    assert "2001:db8:abcd::/64" in cidrs
    ban_keys = await fake_redis.keys("ban:*")
    assert len(ban_keys) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_target",
    [
        "0.0.0.0/0",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "::/0",
        "2001:db8::/32",
        "198.51.100.0/15",
    ],
)
async def test_ban_rejects_too_broad_and_private_prefixes(
    authenticated_client: AsyncClient,
    bad_target: str,
) -> None:
    r = await authenticated_client.post(
        "/api/v1/bans",
        json={"ip": bad_target, "reason": "broad or private range test", "duration_hours": 1},
    )
    assert r.status_code in (400, 422), f"{bad_target}: expected 400/422, got {r.status_code}: {r.text}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path,payload",
    [
        ("/api/v1/bans/not-an-ip", {"ttl": 3600, "reason": "invalid ip"}),
        ("/api/v1/bans/127.0.0.1", {"ttl": 3600, "reason": "loopback self-ban"}),
        ("/api/v1/bans/10.0.0.5", {"ttl": 3600, "reason": "rfc1918 self-ban"}),
        ("/api/v1/bans/203.0.113.5", {"ttl": 999999999, "reason": "unbounded ttl"}),
    ],
)
async def test_ban_path_validates_ip_private_and_max_ttl(
    authenticated_client: AsyncClient,
    path: str,
    payload: dict,
) -> None:
    r = await authenticated_client.post(path, json=payload)
    assert r.status_code in (400, 422), f"{path}: expected 400/422, got {r.status_code}: {r.text}"
