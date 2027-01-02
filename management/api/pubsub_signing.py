"""Build pub/sub payloads the Go proxy will accept on its control channels.

Phase 309 fix — the Go proxy subscribes to **colon-namespaced** channels
(``config:reload``, ``config:dial:change``, ``ja4:blacklist:add`` …, see
``internal/redis/pubsub.go``). When ``redis.pubsub_hmac_secret`` is configured it
treats those channels as *critical* and **drops any message that is not
HMAC-signed** (JA4PROXY-2026-0019). This module produces the exact
``{type, value, signature}`` envelope ``verifyPubSubHMAC`` expects, signing it
with the same secret the proxy loads from ``config/proxy.yml``.

The signature scheme mirrors the Go verifier byte-for-byte:

    signature = hex( HMAC_SHA256( secret, f"{type}:{value}" ) )

where ``type`` is the channel name (the proxy falls back to the channel name when
the envelope ``type`` is empty). When no secret is configured the proxy performs
no verification, so the (still well-formed) envelope is published unsigned.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from pathlib import Path

from .proxy_config import get_proxy_config

logger = logging.getLogger(__name__)

# Mirrors envVarPattern in internal/config/loader.go: ${VAR} and ${VAR:-default}.
_ENV_VAR_RE = re.compile(r"\$\{([^}:]+)(?::-([^}]*))?\}")


def _expand_env_vars(s: str) -> str:
    """Expand ``${VAR}`` / ``${VAR:-default}`` with ``${VAR}_FILE`` fallback.

    Matches Go's ``internal/config/loader.go::expandEnvVars`` so Docker/K8s
    secret files resolve identically in both Go and Python.
    """

    def repl(m: re.Match[str]) -> str:
        var = m.group(1)
        default = m.group(2) or ""
        val = os.environ.get(var)
        if val:  # set and non-empty
            return val
        file_path = os.environ.get(f"{var}_FILE")
        if file_path:
            try:
                file_val = Path(file_path).read_text(encoding="utf-8").strip()
                if file_val:
                    return file_val
            except OSError as exc:
                logger.error("pubsub_signing: failed reading %s_FILE=%s: %s", var, file_path, exc)
                return ""
        return default

    return _ENV_VAR_RE.sub(repl, s)


def pubsub_hmac_secret() -> bytes | None:
    """Return the proxy's pub/sub HMAC secret, or ``None`` if not configured.

    Reads ``redis.pubsub_hmac_secret`` from ``config/proxy.yml`` and applies the
    same env-var / ``_FILE`` expansion the proxy uses. An unresolved ``${VAR}``
    yields ``None`` — we never sign with a literal placeholder.
    """
    cfg = get_proxy_config() or {}
    raw = ((cfg.get("redis") or {}).get("pubsub_hmac_secret") or "")
    if not isinstance(raw, str):
        return None
    secret = _expand_env_vars(raw).strip()
    if not secret:
        return None
    return secret.encode()


def build_envelope(channel: str, value: str) -> str:
    """Return the canonical v2 JSON payload to ``PUBLISH`` on *channel*.

    Canonical signed input (mirrored byte-for-byte in ``internal/redis/pubsub.go``):

        f"{channel}:{ts}:{nonce}:{value}"
    """
    ts = int(time.time())
    nonce = secrets.token_hex(16)
    env: dict[str, object] = {"type": channel, "value": value, "ts": ts, "nonce": nonce}
    secret = pubsub_hmac_secret()
    if secret is not None:
        canonical = f"{channel}:{ts}:{nonce}:{value}".encode()
        env["signature"] = hmac.new(secret, canonical, hashlib.sha256).hexdigest()
    return json.dumps(env)


async def publish_signed(redis, channel: str, value: str) -> None:
    """Publish a canonical v2 HMAC-signed envelope onto *channel*."""
    await redis.publish(channel, build_envelope(channel, value))
