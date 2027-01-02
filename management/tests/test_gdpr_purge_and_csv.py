"""GDPRPurge unit-seconds cutoff, return_visitor cleanup, and CSV injection tests (Phase 883c)."""

import io
import time
import zipfile

import pytest

from management.compliance.pack_builder import PciDssPackBuilder, sanitize_csv_cell
from management.compliance.purge import GDPRPurge


@pytest.mark.asyncio
async def test_gdpr_purge_preserves_live_beaconing_seconds_and_cleans_return_visitor(
    fake_redis,
) -> None:
    now_s = int(time.time())
    live_ts = now_s - 60
    old_ts = now_s - 40 * 86400
    await fake_redis.zadd(
        "beacon:203.0.113.5:t13",
        {str(live_ts): live_ts, str(old_ts): old_ts},
    )
    await fake_redis.hset(
        "return_visitor:203.0.113.5",
        mapping={"first_seen": "2020-01-01T00:00:00+00:00"},
    )
    await fake_redis.xadd("webhooks:dlq", id="1000-0", fields={"payload": "old"})

    purge = GDPRPurge(
        fake_redis,
        {"analytics_retention_days": 30, "connection_log_retention_days": 30},
    )
    await purge.run()

    members = await fake_redis.zrange("beacon:203.0.113.5:t13", 0, -1)
    assert str(live_ts) in members, "live Unix-second beaconing entry was wrongly wiped!"
    assert str(old_ts) not in members, "expired beaconing entry should be purged"
    assert await fake_redis.exists("return_visitor:203.0.113.5") == 0
    assert await fake_redis.xlen("webhooks:dlq") == 0


def test_csv_formula_injection_neutralized() -> None:
    for bad in ("=cmd|' /C calc'!A0", "+1+1", "-2+3", "@SUM(A1:A2)"):
        out = sanitize_csv_cell(bad)
        assert out.startswith("'"), f"{bad!r} was not prefixed with single quote: {out!r}"
    assert sanitize_csv_cell("normal_value") == "normal_value"

    pb = PciDssPackBuilder(None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        pb._add_03_attack_classification(
            zf,
            [{"timestamp": "t", "ip": "=HYPERLINK(1)", "ja4": "j", "category": "c", "risk_score": 90}],
        )
    with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zf:
        csv_text = zf.read("03_attack_classification.csv").decode()
        assert "'=HYPERLINK(1)" in csv_text
