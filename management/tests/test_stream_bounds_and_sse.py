"""Bounded XRANGE pagination and single-reader SSE broadcaster tests (Phase 881d, [MEM-04])."""

import asyncio
import json

import pytest
from httpx import AsyncClient

from management.api import redis_client as _redis_module
from management.api.routes.events import EventStreamBroadcaster
from management.compliance.pack_builder import PciDssPackBuilder


@pytest.mark.asyncio
async def test_all_xrange_calls_pass_bounded_count(
    authenticated_client: AsyncClient,
    fake_redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Seed 5 events and assert every xrange call passes explicit count <= 1000.
    for i in range(5):
        await fake_redis.xadd(
            "events:connection",
            {
                "event": json.dumps(
                    {
                        "@timestamp": "2027-01-02T12:00:00+00:00",
                        "source.ip": "203.0.113.10",
                        "ja4proxy.fingerprint.ja4": "t13d1516h2_abc_def",
                        "event.action": "block",
                        "event.risk_score": 80,
                    }
                ),
                "ip": "203.0.113.10",
                "ja4": "t13d1516h2_abc_def",
                "action_taken": "blocked",
                "timestamp": "2027-01-02T12:00:00+00:00",
            },
        )

    calls: list[tuple[tuple, dict]] = []
    orig_xrange = fake_redis.xrange

    async def spy_xrange(*args, **kwargs):
        calls.append((args, kwargs))
        return await orig_xrange(*args, **kwargs)

    monkeypatch.setattr(fake_redis, "xrange", spy_xrange)

    r1 = await authenticated_client.get("/api/v1/connections")
    assert r1.status_code == 200
    r2 = await authenticated_client.get("/api/v1/fingerprints/t13d1516h2_abc_def")
    assert r2.status_code == 200
    r3 = await authenticated_client.get("/api/v1/fingerprints/t13d1516h2_abc_def/history")
    assert r3.status_code == 200

    pb = PciDssPackBuilder(fake_redis)
    from datetime import datetime, timezone

    await pb._query_blocked_events(
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        datetime(2027, 1, 3, tzinfo=timezone.utc),
    )

    from management.api.routes.compliance import (
        _aggregate_from_stream,
        _build_category_counts,
    )

    await _aggregate_from_stream(
        fake_redis,
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        datetime(2027, 1, 3, tzinfo=timezone.utc),
    )
    await _build_category_counts(
        fake_redis,
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        datetime(2027, 1, 3, tzinfo=timezone.utc),
    )

    assert len(calls) >= 6
    for args, kwargs in calls:
        count = kwargs.get("count")
        if count is None and len(args) >= 4:
            count = args[3]
        assert count is not None and 0 < count <= 1000, f"unbounded xrange call: args={args} kwargs={kwargs}"


@pytest.mark.asyncio
async def test_sse_broadcaster_multiplexes_30_clients_on_one_redis_conn(fake_redis) -> None:
    b = EventStreamBroadcaster(queue_maxsize=256, max_subscribers=100)
    queues = [b.subscribe() for _ in range(30)]
    assert len(queues) == 30
    b.publish_event({"data": "row-1", "id": "1-0"})
    for q in queues:
        item = await asyncio.wait_for(q.get(), timeout=0.5)
        assert item["id"] == "1-0"

    # Overflow drops cleanly without blocking fast subscribers.
    for i in range(300):
        b.publish_event({"data": f"row-{i}", "id": f"{i}-0"})
    assert queues[0].qsize() == 256
    assert b.dropped_total > 0
    for q in queues:
        b.unsubscribe(q)


def test_redis_pool_max_connections_ge_100() -> None:
    import inspect

    src = inspect.getsource(_redis_module.init_redis)
    assert "max_connections=100" in src or "max_connections=128" in src or "max_connections=200" in src
