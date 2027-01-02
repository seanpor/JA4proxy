"""Background task: poll config:dial_override and auto-revert the dial when due.

config:dial_override is a persistent (no-TTL) JSON record:
    {"original_value": int, "override_value": int, "expires_at_epoch": int}

Every ~10s we check it; once now >= expires_at_epoch we restore config:dial to
original_value, write an audit entry under a system actor, and delete the record.
Polling (not keyspace-expiry notifications) so a restart at the wrong moment can
never strand the dial at an elevated setting.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import os
from datetime import datetime, timezone

from ..api.proxy_config import get_proxy_config
from ..api.pubsub_signing import build_envelope

logger = logging.getLogger(__name__)

_OVERRIDE_KEY = "config:dial_override"
_DIAL_KEY = "config:dial"
_DIAL_CHANNEL = "config:dial:change"
_POLL_SECONDS = 10


def _sign_dial_value(value: int) -> str | None:
    """Return HMAC-SHA256 hex signature for ``value`` when integrity key exists."""
    cfg = get_proxy_config() or {}
    key_path = (cfg.get("sync") or {}).get("integrity_key_file")
    if not key_path or not os.path.exists(key_path):
        return None
    try:
        with open(key_path, "rb") as fh:
            key = fh.read().strip()
        if not key:
            return None
        return hmac.new(key, str(value).encode(), hashlib.sha256).hexdigest()
    except OSError as exc:
        logger.error("dial_revert | event=sign_failed | error=%s", exc)
        return None


async def _apply_revert(redis) -> None:
    if redis is None:
        return
    raw = await redis.get(_OVERRIDE_KEY)
    if not raw:
        return
    rec = json.loads(raw)
    now = int(datetime.now(timezone.utc).timestamp())
    if now < int(rec["expires_at_epoch"]):
        return
    original = int(rec["original_value"])
    cfg = get_proxy_config() or {}
    key_path = (cfg.get("sync") or {}).get("integrity_key_file")
    sig = _sign_dial_value(original)
    if key_path:
        if sig is None:
            logger.error("dial_revert | event=abort_unsigned_revert | key_path=%s", key_path)
            return
        await redis.set(f"{_DIAL_KEY}:sig", sig)
    else:
        await redis.delete(f"{_DIAL_KEY}:sig")
    await redis.set(_DIAL_KEY, str(original))
    await redis.rpush("management:audit_log", json.dumps({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user": "system:dial_revert",
        "action": "dial_change",
        "detail": {"to": original, "reason": "auto_revert"},
    }))
    await redis.delete(_OVERRIDE_KEY)
    await redis.publish(_DIAL_CHANNEL, build_envelope(_DIAL_CHANNEL, str(original)))
    logger.info("dial_revert | event=reverted | value=%s", original)


async def revert_dial_if_due(redis_factory) -> None:
    """Run one dial-revert poll without closing the shared Redis client."""
    target = redis_factory()
    if target is None:
        return
    # Avoid `async with` on a shared redis.asyncio.Redis singleton, whose
    # __aexit__ calls aclose() and breaks all concurrent API requests.
    if hasattr(target, "__aenter__") and not hasattr(target, "get"):
        async with target as redis:
            await _apply_revert(redis)
    else:
        await _apply_revert(target)


async def run_dial_revert_poller(redis_factory) -> None:
    """Long-running coroutine. Call asyncio.create_task(run_dial_revert_poller(...))."""
    logger.info("dial_revert | event=poller_started | interval_s=%s", _POLL_SECONDS)
    while True:
        try:
            await revert_dial_if_due(redis_factory)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception("dial_revert | event=poll_error")
        await asyncio.sleep(_POLL_SECONDS)
