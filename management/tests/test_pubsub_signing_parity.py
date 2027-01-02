"""Parity & regression tests for Phase 879b PubSub v2 HMAC, _FILE secrets, and dial_revert."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from unittest.mock import AsyncMock, MagicMock

import pytest

from management.api import pubsub_signing
from management.tasks import dial_revert


def _go_verify_v2(secret: bytes, channel: str, payload: str, *, now: int | None = None) -> bool:
    env = json.loads(payload)
    if not env.get("signature") or not env.get("nonce") or not env.get("ts"):
        return False
    msg_type = env.get("type") or channel
    if msg_type != channel:
        return False
    cur = int(time.time()) if now is None else now
    if abs(cur - int(env["ts"])) > 60:
        return False
    canonical = f"{channel}:{env['ts']}:{env['nonce']}:{env['value']}".encode()
    want = bytes.fromhex(env["signature"])
    mac = hmac.new(secret, canonical, hashlib.sha256)
    return hmac.compare_digest(mac.digest(), want)


def test_expand_env_vars_reads_file_fallback(tmp_path, monkeypatch):
    secret_file = tmp_path / "signing.key"
    secret_file.write_text("file-backed-secret\n", encoding="utf-8")
    monkeypatch.delenv("REDIS_SIGNING_KEY", raising=False)
    monkeypatch.setenv("REDIS_SIGNING_KEY_FILE", str(secret_file))
    assert pubsub_signing._expand_env_vars("${REDIS_SIGNING_KEY}") == "file-backed-secret"


def test_build_envelope_v2_matches_go_verifier(tmp_path, monkeypatch):
    cfg = tmp_path / "proxy.yml"
    cfg.write_text('redis:\n  pubsub_hmac_secret: "shared-secret"\n', encoding="utf-8")
    monkeypatch.setenv("MANAGEMENT_PROXY_CONFIG_PATH", str(cfg))
    pubsub_signing.get_proxy_config.__globals__["_cache"] = None

    payload = pubsub_signing.build_envelope("config:dial:change", "75")
    env = json.loads(payload)
    assert env["nonce"]
    assert isinstance(env["ts"], int)
    assert _go_verify_v2(b"shared-secret", "config:dial:change", payload)
    # Cross-channel replay MUST fail.
    assert not _go_verify_v2(b"shared-secret", "ja4:whitelist:add", payload)
    # Stale replay (>60s) MUST fail.
    assert not _go_verify_v2(b"shared-secret", "config:dial:change", payload, now=env["ts"] + 120)


@pytest.mark.asyncio
async def test_dial_revert_signs_publishes_and_does_not_close_shared_client(tmp_path, monkeypatch):
    key_file = tmp_path / "integrity.key"
    key_file.write_bytes(b"integrity-hmac-secret")
    cfg = tmp_path / "proxy.yml"
    cfg.write_text(
        f'redis:\n  pubsub_hmac_secret: "ps-secret"\nsync:\n  integrity_key_file: "{key_file}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("MANAGEMENT_PROXY_CONFIG_PATH", str(cfg))
    pubsub_signing.get_proxy_config.__globals__["_cache"] = None

    fake_client = MagicMock()
    fake_client.get = AsyncMock(
        return_value=json.dumps({
            "original_value": 25,
            "override_value": 90,
            "expires_at_epoch": int(time.time()) - 10,
        })
    )
    fake_client.set = AsyncMock()
    fake_client.rpush = AsyncMock()
    fake_client.delete = AsyncMock()
    fake_client.publish = AsyncMock()
    fake_client.aclose = AsyncMock()
    fake_client.__aexit__ = AsyncMock()

    await dial_revert.revert_dial_if_due(lambda: fake_client)

    expected_sig = hmac.new(b"integrity-hmac-secret", b"25", hashlib.sha256).hexdigest()
    fake_client.set.assert_any_call("config:dial", "25")
    fake_client.set.assert_any_call("config:dial:sig", expected_sig)
    fake_client.publish.assert_awaited_once()
    chan, published = fake_client.publish.call_args.args
    assert chan == "config:dial:change"
    assert _go_verify_v2(b"ps-secret", "config:dial:change", published)
    fake_client.delete.assert_awaited_once_with("config:dial_override")
    fake_client.aclose.assert_not_awaited()
    fake_client.__aexit__.assert_not_awaited()
