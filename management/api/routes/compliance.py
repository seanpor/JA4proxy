"""Compliance reporting endpoints — Compliance Reporting.

Routes
------
POST   /api/v1/compliance/pci-dss-pack        — download PCI-DSS evidence pack (ZIP)
POST   /api/v1/compliance/report              — download executive report (PDF or HTML)
GET    /api/v1/compliance/dsar/{ip}           — DSAR: export all data for an IP
DELETE /api/v1/compliance/dsar/{ip}           — DSAR: erase personal data for an IP
POST   /api/v1/compliance/purge-expired       — run GDPR retention purge
GET    /api/v1/compliance/signal-categories   — return configured signal→category mapping

Role requirements
-----------------
Auditor+   : GET DSAR export, POST pci-dss-pack, POST report, GET signal-categories
Admin only : DELETE DSAR erase, POST purge-expired
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field

from management.compliance.classifier import SignalClassifier
from management.compliance.pack_builder import PciDssPackBuilder
from management.compliance.purge import GDPRPurge
from management.compliance.report_renderer import (
    AvailabilityMetric,
    ReportData,
    ReportRenderer,
    TrendMonth,
    WeasyPrintNotAvailable,
)

from ..audit_utils import write_audit
from ..auth import _client_ip, require_role
from ..models import Role
from ..redis_client import get_redis
from .connections import _parse_entry

logger = logging.getLogger(__name__)

router = APIRouter(tags=["compliance"])

_STREAM_KEY = "events:connection"
_AUDIT_KEY = "management:audit_log"

# JA4PROXY-2026-0035 — DSAR export must never pull the entire stream into
# memory. On a busy proxy with millions of events, a single XRANGE with no
# count parameter OOMs the management API. We page through the stream in
# fixed-size batches, advancing the min-id cursor after each batch. 1000 is
# large enough that RTT overhead is negligible but small enough that a
# single batch is bounded in memory regardless of event size.
_DSAR_STREAM_BATCH_SIZE = 1000

# 101a — Redis-backed DSAR metric keys. The management API has no
# Prometheus exposition of its own; the analytics node (which already
# runs a Prometheus client) periodically samples these keys and re-emits
# them as ja4proxy_dsar_xrange_len (gauge) and
# ja4proxy_dsar_export_partial_failures_total (counter).
_DSAR_XRANGE_LEN_KEY = "management:dsar:last_xrange_len"
_DSAR_PARTIAL_FAILURES_TOTAL_KEY = "management:dsar:partial_failures_total"

# Logo validation limits — the base64 payload carries ~33% overhead, so
# 1.4MB of base64 ≈ 1MB of binary.  The field docs say "≤1MB"; enforce it.
_LOGO_MAX_BASE64_BYTES = 1_400_000
_LOGO_MAX_DECODED_BYTES = 1_048_576  # 1 MiB

# Magic byte sniffing — covers the formats the report template can actually
# render (PNG, JPEG, GIF, SVG).  Anything else is rejected.
_LOGO_MIME_SNIFF: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
]


def _validate_logo(raw_base64: Optional[str]) -> str:
    """Validate a base64-encoded logo and return a data URI, or "" on failure.

    Enforces:
      * size cap (≤1MB decoded)
      * proper base64 encoding
      * magic-byte sniffing for PNG / JPEG / GIF / SVG (anything else rejected)
      * correct MIME type in the returned data URI

    Failures are logged with a specific reason so operators can diagnose
    missing logos.  Returns "" (empty string) on any validation failure —
    the route continues without a logo rather than failing the whole report.
    """
    if not raw_base64:
        return ""
    if len(raw_base64) > _LOGO_MAX_BASE64_BYTES:
        logger.warning(
            "compliance | event=logo_rejected | reason=too_large | base64_bytes=%d",
            len(raw_base64),
        )
        return ""
    try:
        decoded = base64.b64decode(raw_base64, validate=True)
    except Exception as exc:
        logger.warning(
            "compliance | event=logo_rejected | reason=invalid_base64 | error=%s",
            exc,
        )
        return ""
    if len(decoded) > _LOGO_MAX_DECODED_BYTES:
        logger.warning(
            "compliance | event=logo_rejected | reason=decoded_too_large | decoded_bytes=%d",
            len(decoded),
        )
        return ""
    mime: Optional[str] = None
    for magic, candidate_mime in _LOGO_MIME_SNIFF:
        if decoded.startswith(magic):
            mime = candidate_mime
            break
    if mime is None:
        # SVG is text — sniff for the opening XML or svg tag.
        head = decoded[:512].lstrip()
        if head.startswith(b"<?xml") or head.lower().startswith(b"<svg"):
            mime = "image/svg+xml"
    if mime is None:
        logger.warning(
            "compliance | event=logo_rejected | reason=unknown_format | head=%r",
            decoded[:16],
        )
        return ""
    return f"data:{mime};base64,{raw_base64}"


# ── Request / response models ─────────────────────────────────────────────────


class PciDssPackRequest(BaseModel):
    from_date: str = Field(
        ..., description="ISO-8601 start of evidence period (e.g. 2026-01-01)"
    )
    to_date: str = Field(
        ..., description="ISO-8601 end of evidence period (e.g. 2026-03-31)"
    )
    format: str = Field(default="pdf+jsonl", description="pdf+jsonl | pdf | jsonl")


class ReportRequest(BaseModel):
    period_label: str = Field(
        default="", description="Human-readable label (e.g. 'Q1 2026')"
    )
    from_date: str = Field(..., description="ISO-8601 start of report period")
    to_date: str = Field(..., description="ISO-8601 end of report period")
    format: str = Field(default="html", description="html | pdf")
    include_shadow_mode: bool = Field(default=False)
    logo_base64: Optional[str] = Field(
        default=None, description="Base64-encoded PNG/SVG logo ≤1MB"
    )
    cost_per_connection_usd: float = Field(default=0.50)


class DSARErase(BaseModel):
    ticket: str = Field(
        ..., min_length=1, description="ITSM ticket reference (mandatory)"
    )


# ── Helpers ───────────────────────────────────────────────────────────────────


def _parse_date(date_str: str, field_name: str) -> datetime:
    """Parse ISO-8601 date string into an aware datetime (UTC).

    Raises HTTPException(422) on invalid input.
    """
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            dt = datetime.strptime(date_str, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    # Try full ISO fromisoformat as last resort
    try:
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        pass
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=f"Invalid date format for '{field_name}': {date_str!r}. "
        "Use ISO-8601 (e.g. '2026-01-01' or '2026-01-01T00:00:00Z').",
    )


def _parse_ts(ts: str) -> Optional[datetime]:
    """Best-effort parse of a stored ISO-8601 timestamp into aware UTC.

    Returns None if *ts* is empty or unparsable.  Accepts ``Z`` suffix, naive
    strings (assumed UTC), and offset-aware strings.  Used for window filters
    — NEVER compare raw ISO strings lexicographically: producers emit
    timestamps in multiple formats (``...Z``, ``...+00:00``, naive) and
    lex-compare silently drops events from the window.
    """
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _ts_in_window(ts: str, from_dt: datetime, to_dt: datetime) -> bool:
    """Return True iff *ts* parses to a datetime within [from_dt, to_dt].

    Unparsable or missing timestamps are included (fail-open for compliance
    — a missing timestamp should not silently drop audit evidence)."""
    dt = _parse_ts(ts)
    if dt is None:
        return True
    return from_dt <= dt <= to_dt


def _count_months_in_range(from_dt: datetime, to_dt: datetime) -> int:
    """Return the number of distinct YYYY-MM buckets covered by [from_dt, to_dt].

    Used to detect "every month missing" when deciding whether to fall back
    from monthly aggregates to live-stream data.
    """
    if to_dt < from_dt:
        return 0
    months = (to_dt.year - from_dt.year) * 12 + (to_dt.month - from_dt.month) + 1
    return max(1, months)


# Module-level classifier cache — avoids rebuilding the default mapping on
# every request.  Refreshed on SIGHUP by the config loader in a later phase.
_classifier_instance: SignalClassifier | None = None


def _get_classifier() -> SignalClassifier:
    """Return a cached SignalClassifier loaded with ``reporting.signal_categories``.

    The classifier is cheap to build but even so, creating one per request is
    wasteful and — more importantly — makes the ``/signal-categories`` route
    lie about overrides because it constructs a bare default classifier.
    Load once from the running config.
    """
    global _classifier_instance
    if _classifier_instance is None:
        cfg = _load_signal_categories_config()
        _classifier_instance = SignalClassifier(cfg)
    return _classifier_instance


def _reset_classifier_cache() -> None:
    """Test-only hook: force the classifier to be rebuilt on next access."""
    global _classifier_instance
    _classifier_instance = None


def _load_signal_categories_config() -> dict[str, Any] | None:
    """Load ``reporting.signal_categories`` from proxy.yml, failing open.

    Returns None if the config file cannot be read or the key is absent —
    SignalClassifier then uses pure defaults.
    """
    try:
        from pathlib import Path

        import yaml  # type: ignore

        # config/proxy.yml relative to repo root
        candidate = Path(__file__).resolve().parents[3] / "config" / "proxy.yml"
        if not candidate.exists():
            return None
        with candidate.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        reporting = data.get("reporting") or {}
        sig_cats = reporting.get("signal_categories")
        if isinstance(sig_cats, dict) and sig_cats:
            return sig_cats
        return None
    except Exception as exc:
        logger.warning(
            "compliance | event=signal_categories_load_failed | error=%s", exc
        )
        return None


# ── Routes ────────────────────────────────────────────────────────────────────


@router.post("/api/v1/compliance/pci-dss-pack")
async def generate_pci_dss_pack(
    body: PciDssPackRequest,
    current_user=Depends(require_role(Role.auditor)),
    redis=Depends(get_redis),
) -> Response:
    """Generate and download the PCI-DSS v4.0 evidence pack as a ZIP file.

    Returns a ZIP containing 8 artefacts (PHASE_84.md §5.2).
    The ZIP is streamed synchronously; timeout is 120 seconds on the client side.
    """
    from_dt = _parse_date(body.from_date, "from_date")
    to_dt = _parse_date(body.to_date, "to_date")

    if to_dt <= from_dt:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="to_date must be after from_date",
        )

    fmt = body.format if body.format in ("pdf+jsonl", "pdf", "jsonl") else "pdf+jsonl"

    builder = PciDssPackBuilder(redis, fmt=fmt)
    try:
        zip_bytes = await builder.build(from_dt, to_dt)
    except Exception as exc:
        logger.error("compliance | event=pack_build_error | error=%s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to build evidence pack: {exc}",
        ) from exc

    from_label = from_dt.strftime("%Y-%m-%d")
    to_label = to_dt.strftime("%Y-%m-%d")
    filename = f"pci-dss-v4-{from_label}-{to_label}.zip"

    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/api/v1/compliance/report")
async def generate_report(
    body: ReportRequest,
    current_user=Depends(require_role(Role.auditor)),
    redis=Depends(get_redis),
) -> Response:
    """Generate and download the executive compliance report (HTML or PDF).

    PDF format requires WeasyPrint and system libraries in the management
    container.  Use ``format=html`` for CI-friendly generation.
    """
    from_dt = _parse_date(body.from_date, "from_date")
    to_dt = _parse_date(body.to_date, "to_date")

    if to_dt <= from_dt:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="to_date must be after from_date",
        )

    fmt = body.format if body.format in ("html", "pdf") else "html"

    # Build report data from Redis
    data = await _build_report_data(redis, from_dt, to_dt, body)

    # Render
    renderer = ReportRenderer()
    try:
        content, content_type = renderer.render(data, fmt=fmt)
    except WeasyPrintNotAvailable as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    from_label = from_dt.strftime("%Y-%m-%d")
    to_label = to_dt.strftime("%Y-%m-%d")
    ext = "pdf" if fmt == "pdf" else "html"
    filename = f"ja4proxy-report-{from_label}-{to_label}.{ext}"

    return Response(
        content=content,
        media_type=content_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/api/v1/compliance/dsar/{ip:path}")
async def dsar_export(
    ip: str,
    current_user=Depends(require_role(Role.auditor)),
    redis=Depends(get_redis),
) -> Response:
    """GDPR Article 15 — Data Subject Access Request export.

    Returns all stored personal data for the given IP address across all Redis
    data categories.  Never returns 404 — returns empty arrays for categories
    with no data.
    """
    exported_at = datetime.now(timezone.utc).isoformat()

    # H1 + JA4PROXY-2026-0035: single batched sweep of the stream builds
    # both connection_history and fingerprint_associations. An unbounded
    # XRANGE here previously OOMed the management API on busy deployments
    # with millions of events.
    partial_failures: list[str] = []
    connection_history: list[dict] = []
    fp_seen: dict[str, dict] = {}
    # 101a-H1: count rows swept so the analytics node can re-export the
    # gauge as ja4proxy_dsar_xrange_len. Written to a Redis string after
    # the sweep so a single value reflects the most recent DSAR.
    xrange_len = 0
    try:
        async for batch in _iter_dsar_stream_batches(redis):
            xrange_len += len(batch)
            for _, fields in batch:
                entry_parsed = _parse_entry(fields)
                if entry_parsed["ip"] != ip:
                    continue
                connection_history.append(
                    {
                        "timestamp": entry_parsed["timestamp"],
                        "action": entry_parsed["action_taken"],
                        "ja4": entry_parsed["ja4"],
                        "risk_score": entry_parsed["risk_score"],
                    }
                )
                ja4 = entry_parsed["ja4"]
                if ja4:
                    ts = entry_parsed["timestamp"]
                    if ja4 not in fp_seen:
                        fp_seen[ja4] = {"ja4": ja4, "first_seen": ts, "last_seen": ts}
                    else:
                        entry = fp_seen[ja4]
                        if ts < entry["first_seen"]:
                            entry["first_seen"] = ts
                        if ts > entry["last_seen"]:
                            entry["last_seen"] = ts
    except Exception:
        partial_failures.append("connection_history")
        partial_failures.append("fingerprint_associations")

    # 101a-H1 metric write — fail-open: a Redis blip on the metric write
    # must never poison the DSAR response itself (Article 15 obligation).
    try:
        await redis.set(_DSAR_XRANGE_LEN_KEY, xrange_len)
    except Exception as exc:
        logger.debug("compliance | event=dsar_xrange_len_metric_failed | err=%s", exc)

    fingerprint_associations = list(fp_seen.values())

    # Remaining categories do not depend on the event stream.
    ban_history = await _dsar_ban_history(redis, ip)
    watchlist_entries = await _dsar_watchlist_entries(redis, ip)
    beaconing_records = await _dsar_beaconing_records(redis, ip)

    config = {}
    try:
        from management.api.proxy_config import get_proxy_config

        config = get_proxy_config()
    except Exception:
        pass

    gdpr_cfg = config.get("gdpr", {})
    conn_retention = gdpr_cfg.get("connection_log_retention_days", 90)
    fp_retention = gdpr_cfg.get("fingerprint_log_retention_days", 90)

    payload: dict[str, Any] = {
        "subject_ip": ip,
        "exported_at": exported_at,
        "legal_basis": "GDPR Article 15 — Right of Access",
        "data_categories": {
            "connection_history": connection_history,
            "ban_history": ban_history,
            "watchlist_entries": watchlist_entries,
            "beaconing_records": beaconing_records,
            "fingerprint_associations": fingerprint_associations,
        },
        "retention_periods": {
            "connection_history": f"{conn_retention} days (legitimate interest — security)",
            "ban_history": "365 days after expiry (legitimate interest)",
            "beaconing_records": "24 hours (legitimate interest)",
            "fingerprint_associations": f"{fp_retention} days (legitimate interest)",
            "audit_trail": "7 years (legal obligation — not exportable, not erasable)",
        },
    }

    # M7 fix: include partial_failures if any category failed
    if partial_failures:
        payload["partial_failures"] = partial_failures
        payload["data_unavailable"] = True
        logger.warning(
            "compliance | event=dsar_partial_failure | failed_categories=%s",
            partial_failures,
        )
        # 101a-M7 metric: one INCRBY per failed category so the analytics
        # node sees a real per-category count, not just per-request.
        try:
            await redis.incrby(_DSAR_PARTIAL_FAILURES_TOTAL_KEY, len(partial_failures))
        except Exception as exc:
            logger.debug(
                "compliance | event=dsar_partial_failures_metric_failed | err=%s",
                exc,
            )

    return Response(
        content=json.dumps(payload, indent=2, default=str),
        media_type="application/json",
    )


@router.delete("/api/v1/compliance/dsar/{ip:path}")
async def dsar_erase(
    ip: str,
    body: DSARErase,
    request: Request,
    current_user=Depends(require_role(Role.admin)),
    redis=Depends(get_redis),
) -> Response:
    """GDPR Article 17 — Right to Erasure (Phase 883a, [PRIV-01]).

    Canonicalizes IPv4/IPv6 (including ``::ffff:`` mapped IPv4), deletes all
    18+ Go/Python per-IP stores, scrubs matching ``events:connection`` entries
    via paginated ``XDEL`` and ``beacon:suspects`` via ``ZREM``, preserves
    active security bans and audit logs under legal basis exemptions, and
    pushes a peppered HMAC-SHA256 tombstone (never plaintext IP) to
    ``management:gdpr_erasure_log``.
    """
    import hashlib
    import hmac as _hmac
    import os
    import time as _time

    from .events import iter_stream_bounded

    identity, role = current_user
    erased_keys: list[str] = []
    skipped: list[dict[str, Any]] = []

    variants: set[str] = {ip}
    canon_ip = ip
    try:
        parsed_ip = ipaddress.ip_address(ip)
        if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped is not None:
            canon_ip = parsed_ip.ipv4_mapped.compressed
        else:
            canon_ip = parsed_ip.compressed
        variants.add(canon_ip)
        variants.add(parsed_ip.exploded)
        if isinstance(ipaddress.ip_address(canon_ip), ipaddress.IPv4Address):
            variants.add(f"::ffff:{canon_ip}")
        target_ip: Any = ipaddress.ip_address(canon_ip)
    except ValueError:
        target_ip = None

    # 1. Exact per-IP keys across Go & Python key families (all variants).
    exact_prefixes = (
        "rv:",
        "return_visitor:",
        "lifespan:",
        "concurrent:",
        "tls_alerts:",
        "session:",
        "rdap:ip:",
        "abuseipdb:",
        "dns:fcrdns:",
        "offense:",
        "ratelimit:ip:",
        "audit:last_score:",
        "fp:os:ip:",
        "fp:ja4t:ip:",
        "fp:ja4q:ip:",
        "fp:ban_intent:ip:",
        "fp:ip:",
        "mgmt:auth:login_failures:",
        "mgmt:auth:login_lockout:",
    )
    for var in variants:
        for prefix in exact_prefixes:
            key = f"{prefix}{var}"
            if await redis.exists(key):
                await redis.delete(key)
                erased_keys.append(key)

    # 2. Wildcard per-IP key families via bounded SCAN (never KEYS), anchored
    #    with delimiter boundaries and strict exact-IP post-filtering so erasing
    #    1.2.3.1 never collides with 1.2.3.10, 21.2.3.1, or CIDR subnets.
    def _key_matches_variant(k: str) -> bool:
        for var in variants:
            # Split only on ':' / '{' / '}' so CIDR '1.2.3.1/24' never matches '1.2.3.1'.
            parts = [p for tok in k.split(":") for sub in tok.split("{") for p in sub.split("}") if p]
            if var in parts:
                return True
        return False

    scan_patterns: list[str] = []
    for var in variants:
        scan_patterns.extend(
            [
                f"beacon:{var}:*",
                f"session:ip:{var}:*",
                f"rate:{var}:*",
                f"ratelimit:ip_ja4:{var}:*",
                f"ratelimit:ip_ja4:{{{var}}}:*",
                f"abuseipdb:{var}:*",
                f"offense:{var}:*",
                f"dns:*:{var}",
                f"fp:*:{var}",
            ]
        )
    seen_scan: set[str] = set()
    for pattern in scan_patterns:
        cursor = 0
        while True:
            cursor, keys = await redis.scan(cursor=cursor, match=pattern, count=200)
            for key in keys or []:
                if key == "beacon:suspects" or key in seen_scan:
                    continue
                if not _key_matches_variant(str(key)):
                    continue
                seen_scan.add(str(key))
                await redis.delete(key)
                erased_keys.append(key)
            if cursor == 0:
                break

    partial_failures: list[str] = []

    # 3. beacon:suspects ZSET member removal ({ip}:{ja4}).
    try:
        members = await redis.zrange("beacon:suspects", 0, -1)
        for mem in members or []:
            if any(str(mem).startswith(f"{var}:") for var in variants):
                await redis.zrem("beacon:suspects", mem)
                erased_keys.append(f"beacon:suspects:{mem}")
    except Exception as exc:  # noqa: BLE001
        logger.warning("compliance | event=dsar_beacon_suspects_error | error=%s", exc)
        partial_failures.append(f"beacon:suspects: {exc}")

    # 4. Paginated XDEL across events:connection and webhooks:dlq.
    xdel_ids: list[str] = []
    async for entry_id, fields in iter_stream_bounded(redis, _STREAM_KEY):
        raw_ev = fields.get("event")
        matched = False
        if raw_ev:
            try:
                ecs = json.loads(raw_ev)
                src = str(ecs.get("source.ip") or "")
                if src in variants:
                    matched = True
            except (ValueError, TypeError):
                pass
        if not matched:
            flat_ip = str(fields.get("client_ip") or fields.get("ip") or "")
            if flat_ip in variants:
                matched = True
        if matched:
            xdel_ids.append(entry_id)
    for i in range(0, len(xdel_ids), 200):
        await redis.xdel(_STREAM_KEY, *xdel_ids[i : i + 200])
    if xdel_ids:
        erased_keys.append(f"{_STREAM_KEY}:xdel:{len(xdel_ids)}")

    def _json_contains_exact_ip(obj: Any) -> bool:
        if isinstance(obj, str):
            return obj in variants
        if isinstance(obj, dict):
            return any(_json_contains_exact_ip(v) for v in obj.values())
        if isinstance(obj, list):
            return any(_json_contains_exact_ip(v) for v in obj)
        return False

    try:
        dlq_del: list[str] = []
        async for entry_id, fields in iter_stream_bounded(redis, "webhooks:dlq"):
            matched_dlq = False
            for fkey in ("client_ip", "ip", "source.ip"):
                if str(fields.get(fkey) or "") in variants:
                    matched_dlq = True
                    break
            if not matched_dlq:
                raw_payload = fields.get("payload")
                if raw_payload:
                    try:
                        matched_dlq = _json_contains_exact_ip(json.loads(str(raw_payload)))
                    except (ValueError, TypeError):
                        matched_dlq = False
            if matched_dlq:
                dlq_del.append(entry_id)
        for i in range(0, len(dlq_del), 200):
            await redis.xdel("webhooks:dlq", *dlq_del[i : i + 200])
        if dlq_del:
            erased_keys.append(f"webhooks:dlq:xdel:{len(dlq_del)}")
    except Exception as exc:  # noqa: BLE001
        logger.warning("compliance | event=dsar_webhooks_dlq_error | error=%s", exc)
        partial_failures.append(f"webhooks:dlq: {exc}")

    # 5. Watchlist entries — exact match erased, CIDR match skipped.
    cursor = 0
    while True:
        cursor, keys = await redis.scan(
            cursor=cursor, match="watchlist:entry:*", count=100
        )
        for key in keys:
            entry_value = await redis.hget(key, "entry")
            if entry_value is None:
                continue
            if entry_value in variants:
                entry_id = key.split(":")[-1]
                await redis.srem("watchlist:idx", entry_id)
                await redis.srem("ja4:watchlist", entry_value)
                await redis.delete(key)
                erased_keys.append(key)
                continue
            if target_ip is None:
                continue
            try:
                network = ipaddress.ip_network(entry_value, strict=False)
            except ValueError:
                continue
            if network.prefixlen == network.max_prefixlen:
                if target_ip in network:
                    entry_id = key.split(":")[-1]
                    await redis.srem("watchlist:idx", entry_id)
                    await redis.srem("ja4:watchlist", entry_value)
                    await redis.delete(key)
                    erased_keys.append(key)
                continue
            if target_ip in network:
                skipped.append(
                    {
                        "key": key,
                        "reason": (
                            f"watchlist entry covers a network ({entry_value}) "
                            f"containing other subjects — legitimate interest "
                            f"override, cannot be erased without affecting them"
                        ),
                    }
                )
        if cursor == 0:
            break

    # 6. Active ban — exempt, record as skipped.
    ban_key = f"ban:{canon_ip}"
    ban_reason: Any = None
    ban_ttl: int = -2
    try:
        pipe = redis.pipeline()
        pipe.get(ban_key)
        pipe.ttl(ban_key)
        result = await pipe.execute()
        ban_reason = result[0]
        ban_ttl = result[1]
    except Exception:
        ban_reason = await redis.get(ban_key)
        if ban_reason is not None:
            ban_ttl = await redis.ttl(ban_key)

    if ban_reason is not None and (ban_ttl > 0 or ban_ttl == -1):
        expires_note = f"TTL {ban_ttl}s" if ban_ttl > 0 else "persistent"
        skipped.append(
            {
                "key": ban_key,
                "reason": "active security ban — legitimate interest override",
                "expires_at": expires_note,
            }
        )

    # 7. Peppered HMAC-SHA256 tombstone in management:gdpr_erasure_log (zero plaintext IP).
    pepper = os.environ.get("GDPR_ERASURE_PEPPER", "").strip()
    if not pepper:
        pepper_file = os.environ.get("GDPR_ERASURE_PEPPER_FILE", "").strip()
        if pepper_file:
            try:
                from pathlib import Path

                pepper = Path(pepper_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                logger.warning("compliance | event=pepper_file_read_error | error=%s", exc)
                pepper = ""
    if not pepper:
        env = os.environ.get("ENVIRONMENT", "").strip().lower()
        if env not in ("dev", "development", "test", "testing", "local", "ci"):
            raise HTTPException(
                status_code=500,
                detail="GDPR_ERASURE_PEPPER must be configured.",
            )
        pepper = "dev-ephemeral-gdpr-pepper"
    tombstone_hmac = _hmac.new(
        pepper.encode("utf-8"), canon_ip.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    await redis.lpush(
        "management:gdpr_erasure_log",
        json.dumps({"hmac": tombstone_hmac, "ts": int(_time.time())}),
    )
    await redis.ltrim("management:gdpr_erasure_log", 0, 9999)

    # 8. Write erasure to audit log (exempt from erasure — legal obligation).
    await write_audit(
        redis,
        actor_id=identity,
        actor_ip=_client_ip(request),
        action_type="compliance.dsar_erasure",
        resource_type="ip",
        resource_id=canon_ip,
        after_value={
            "ticket": body.ticket,
            "erased_keys": erased_keys,
            "skipped": skipped,
        },
        role=role.value,
    )

    resp_payload: dict[str, Any] = {
        "erased_ip": ip,
        "ticket": body.ticket,
        "erased_keys": erased_keys,
        "skipped": skipped,
        "audit_log_note": (
            "Audit entries for this IP are exempt from erasure (legal obligation). "
            "They remain and record this erasure event."
        ),
    }
    if partial_failures:
        resp_payload["partial_failures"] = partial_failures

    return Response(
        content=json.dumps(resp_payload, indent=2, default=str),
        media_type="application/json",
    )


@router.post("/api/v1/compliance/purge-expired")
async def run_purge(
    request: Request,
    current_user=Depends(require_role(Role.admin)),
    redis=Depends(get_redis),
) -> Response:
    """Run the GDPR data retention purge immediately.

    Designed to be called by the GDPR purge scheduler in the Management API
    background task, by ``ja4proxy-cli compliance purge-expired``, or by a
    system cron job.

    Returns a summary of what was purged.  Exit codes for the CLI:
    - errors list empty → success
    - errors list non-empty → partial errors (CLI exits 2)
    """
    identity, role = current_user
    purge = GDPRPurge(redis)

    try:
        summary = await purge.run()
    except Exception as exc:
        logger.error("compliance | event=purge_failed | error=%s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Purge failed: {exc}",
        ) from exc

    started_at = datetime.now(timezone.utc).isoformat()

    payload = {
        "started_at": started_at,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "purged": summary.to_dict(),
    }

    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
    )


@router.get("/api/v1/compliance/signal-categories")
async def get_signal_categories(
    current_user=Depends(require_role(Role.auditor)),
) -> Response:
    """Return the active signal→category mapping used by the classifier.

    Useful for operators to understand what attack categories are produced and
    to verify custom overrides are applied correctly.  Uses the cached
    classifier loaded from ``reporting.signal_categories`` in proxy.yml so
    overrides are reflected (previously this route constructed a bare default
    classifier and silently misreported overrides).
    """
    clf = _get_classifier()
    return Response(
        content=json.dumps(clf.categories, indent=2),
        media_type="application/json",
    )


# ── DSAR data collectors ──────────────────────────────────────────────────────


async def _iter_dsar_stream_batches(redis: Any, batch_size: Optional[int] = None):
    """Async-yield batches of (entry_id, fields) pairs from the event stream.

    JA4PROXY-2026-0035 — advance the XRANGE ``min`` cursor by 1 sequence
    past the last entry in the previous batch. Redis stream IDs are
    ``{ms}-{seq}``; incrementing ``seq`` gives the next position without
    re-reading the last row. A batch smaller than ``batch_size`` means
    we've reached the tail.

    ``batch_size=None`` reads the module-level ``_DSAR_STREAM_BATCH_SIZE``
    constant on every call, so tests can monkey-patch the constant at
    runtime to verify the batching contract.
    """
    if batch_size is None:
        batch_size = _DSAR_STREAM_BATCH_SIZE
    next_id = "-"
    while True:
        try:
            batch = await redis.xrange(
                _STREAM_KEY, min=next_id, max="+", count=batch_size
            )
        except TypeError:
            # Some fakeredis / aioredis builds don't accept named kwargs;
            # fall back to positional.
            batch = await redis.xrange(_STREAM_KEY, next_id, "+", batch_size)
        if not batch:
            return
        yield batch
        if len(batch) < batch_size:
            return
        last_id = batch[-1][0]
        if isinstance(last_id, bytes):
            last_id = last_id.decode()
        try:
            ms_str, seq_str = last_id.split("-")
            next_id = f"{ms_str}-{int(seq_str) + 1}"
        except Exception:
            # Malformed id — stop rather than loop forever.
            return


async def _dsar_connection_history(
    redis: Any, ip: str, stream_data: Optional[list] = None
) -> list[dict]:
    """Read connection events for this IP from the stream.

    JA4PROXY-2026-0035 — when ``stream_data`` is not supplied, the stream
    is walked in bounded-size batches rather than loaded wholesale.

    Args:
        redis: Redis client
        ip: IP address to query
        stream_data: Pre-fetched stream data (for H1 optimization). If None,
            the function pages the stream in ``_DSAR_STREAM_BATCH_SIZE``-sized
            batches to keep memory bounded.
    """
    if stream_data is not None:
        return [
            {
                "timestamp": entry["timestamp"],
                "action": entry["action_taken"],
                "ja4": entry["ja4"],
                "risk_score": entry["risk_score"],
            }
            for _, f in stream_data
            for entry in [_parse_entry(f)]
            if entry["ip"] == ip
        ]
    out: list[dict] = []
    try:
        async for batch in _iter_dsar_stream_batches(redis):
            for _, f in batch:
                entry = _parse_entry(f)
                if entry["ip"] == ip:
                    out.append(
                        {
                            "timestamp": entry["timestamp"],
                            "action": entry["action_taken"],
                            "ja4": entry["ja4"],
                            "risk_score": entry["risk_score"],
                        }
                    )
    except Exception:
        return []
    return out


async def _dsar_ban_history(redis: Any, ip: str) -> list[dict]:
    """Return active ban info for this IP, if any."""
    ban_key = f"ban:{ip}"
    reason = await redis.get(ban_key)
    if reason is None:
        return []
    ttl = await redis.ttl(ban_key)
    active = ttl > 0 or ttl == -1
    erasure_exempt = active
    return [
        {
            "active": active,
            "reason": reason,
            "ttl_remaining": ttl if ttl > 0 else None,
            "erasure_exempt": erasure_exempt,
            "erasure_exempt_reason": (
                "Active security ban — legitimate interest override" if active else None
            ),
        }
    ]


async def _dsar_watchlist_entries(redis: Any, ip: str) -> list[dict]:
    """Return watchlist entries for this IP.

    Includes both exact matches and CIDR block matches (H3 fix).
    """
    entries: list[dict[str, Any]] = []
    try:
        target_ip = ipaddress.ip_address(ip)
    except ValueError:
        return entries

    cursor = 0
    while True:
        cursor, keys = await redis.scan(
            cursor=cursor, match="watchlist:entry:*", count=100
        )
        for key in keys:
            entry_value = await redis.hget(key, "entry")
            if entry_value is None:
                continue
            matched = False
            try:
                network = ipaddress.ip_network(entry_value, strict=False)
                if target_ip in network:
                    matched = True
            except ValueError:
                if entry_value == ip:
                    matched = True
            if matched:
                data = await redis.hgetall(key)
                entries.append(data)
        if cursor == 0:
            break
    return entries


async def _dsar_beaconing_records(redis: Any, ip: str) -> list[dict]:
    """Return beaconing sorted-set entries for this IP."""
    records = []
    cursor = 0
    while True:
        cursor, keys = await redis.scan(
            cursor=cursor, match=f"beacon:{ip}:*", count=100
        )
        for key in keys:
            members = await redis.zrange(key, 0, -1, withscores=True)
            for member, score in members:
                records.append({"key": key, "timestamp_ms": score, "member": member})
        if cursor == 0:
            break
    return records


async def _dsar_fingerprint_associations(
    redis: Any, ip: str, stream_data: Optional[list] = None
) -> list[dict]:
    """Return JA4 fingerprints seen for this IP from the event stream.

    JA4PROXY-2026-0035 — when ``stream_data`` is not supplied, the stream
    is walked in bounded-size batches rather than loaded wholesale.

    Args:
        redis: Redis client
        ip: IP address to query
        stream_data: Pre-fetched stream data (for H1 optimization). If None,
            the function pages the stream in batches.
    """
    seen: dict[str, dict] = {}

    def fold(fields: dict) -> None:
        entry = _parse_entry(fields)
        if entry["ip"] != ip:
            return
        ja4 = entry["ja4"]
        if not ja4:
            return
        ts = entry["timestamp"]
        if ja4 not in seen:
            seen[ja4] = {"ja4": ja4, "first_seen": ts, "last_seen": ts}
        else:
            if ts < seen[ja4]["first_seen"]:
                seen[ja4]["first_seen"] = ts
            if ts > seen[ja4]["last_seen"]:
                seen[ja4]["last_seen"] = ts

    if stream_data is not None:
        for _, fields in stream_data:
            fold(fields)
        return list(seen.values())

    try:
        async for batch in _iter_dsar_stream_batches(redis):
            for _, fields in batch:
                fold(fields)
    except Exception:
        return []
    return list(seen.values())


# ── Report data builder ───────────────────────────────────────────────────────


async def _build_report_data(
    redis: Any,
    from_dt: datetime,
    to_dt: datetime,
    body: ReportRequest,
) -> ReportData:
    """Assemble ReportData from Redis monthly aggregates + live queries."""
    from_iso = from_dt.isoformat()
    to_iso = to_dt.isoformat()

    # Try monthly aggregate first.  Only fall back to live stream when *every*
    # month in the requested range is missing an aggregate — checking
    # `total == 0` would incorrectly fall through on legitimately quiet
    # windows and mix live-stream data with real aggregates elsewhere in the
    # report (see Phase 101 C2).  Counting fallback_months gives us an
    # unambiguous "aggregates completely absent" signal.
    connections_total, connections_blocked, months_using_fallback = (
        await _aggregate_from_monthly_hashes(redis, from_dt, to_dt)
    )

    expected_month_count = _count_months_in_range(from_dt, to_dt)
    if expected_month_count > 0 and len(months_using_fallback) == expected_month_count:
        # No monthly aggregate data at all → use live stream as source of truth.
        connections_total, connections_blocked = await _aggregate_from_stream(
            redis, from_dt, to_dt
        )

    # Audit entry count for the period
    audit_count = await _count_audit_entries(redis, from_dt, to_dt)

    # Category breakdown from the stream
    category_counts = await _build_category_counts(redis, from_dt, to_dt)

    # Dial setting
    dial_val = 0
    try:
        dial_str = await redis.get("config:dial")
        if dial_str:
            dial_val = int(dial_str)
    except Exception:
        pass

    # Logo — validate size, sniff magic bytes to determine MIME type, log
    # failures.  Previous implementation silently swallowed all errors,
    # hardcoded image/png regardless of content, and did not enforce a size
    # cap (allowing a caller to submit a 100MB base64 blob, which would be
    # decoded into memory, dropped, then re-interpolated into the data URI).
    logo_data_uri = _validate_logo(body.logo_base64)

    return ReportData(
        period_label=body.period_label
        or f"{from_dt.strftime('%Y-%m-%d')} to {to_dt.strftime('%Y-%m-%d')}",
        from_iso=from_iso,
        to_iso=to_iso,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ"),
        connections_total=connections_total,
        connections_blocked=connections_blocked,
        cost_per_connection_usd=body.cost_per_connection_usd,
        category_counts=category_counts,
        dial_setting=dial_val,
        audit_entry_count=audit_count,
        months_using_fallback=months_using_fallback,
        logo_data_uri=logo_data_uri,
    )


async def _aggregate_from_monthly_hashes(
    redis: Any, from_dt: datetime, to_dt: datetime
) -> tuple[int, int, list[str]]:
    """Sum monthly aggregate hashes across the requested period."""
    total = 0
    blocked = 0
    fallback_months: list[str] = []

    current = from_dt.replace(day=1)
    while current <= to_dt:
        month_str = current.strftime("%Y-%m")
        key = f"reporting:monthly:{month_str}"
        try:
            data = await redis.hgetall(key)
        except Exception:
            fallback_months.append(month_str)
            data = None
        if data:
            # Tolerate corrupt / non-numeric hash fields: treat as zero and
            # continue rather than abort the whole report.  A raw int() on a
            # stray "" or "n/a" crashes the entire /compliance/report call.
            try:
                total += int(data.get("connections_total", 0) or 0)
            except (TypeError, ValueError):
                logger.warning(
                    "compliance | event=monthly_aggregate_field_bad | key=%s | field=connections_total | value=%r",
                    key,
                    data.get("connections_total"),
                )
            try:
                blocked += int(data.get("connections_blocked", 0) or 0)
            except (TypeError, ValueError):
                logger.warning(
                    "compliance | event=monthly_aggregate_field_bad | key=%s | field=connections_blocked | value=%r",
                    key,
                    data.get("connections_blocked"),
                )
        elif data is not None:
            fallback_months.append(month_str)
        # Move to next month
        if current.month == 12:
            current = current.replace(year=current.year + 1, month=1)
        else:
            current = current.replace(month=current.month + 1)

    return total, blocked, fallback_months


async def _aggregate_from_stream(
    redis: Any, from_dt: datetime, to_dt: datetime
) -> tuple[int, int]:
    """Count total and blocked events from the stream in bounded pages."""
    from .events import iter_stream_bounded

    total = 0
    blocked = 0
    try:
        async for _, fields in iter_stream_bounded(redis, _STREAM_KEY):
            entry = _parse_entry(fields)
            if not _ts_in_window(entry["timestamp"], from_dt, to_dt):
                continue
            total += 1
            if entry["action_taken"] == "block":
                blocked += 1
    except Exception as exc:  # noqa: BLE001
        logger.warning("compliance | event=count_stream_events_error | error=%s", exc)
        return 0, 0
    return total, blocked


async def _count_audit_entries(redis: Any, from_dt: datetime, to_dt: datetime) -> int:
    """Count audit entries within the period."""
    try:
        raw = await redis.lrange(_AUDIT_KEY, 0, -1)
    except Exception as exc:  # noqa: BLE001
        logger.warning("compliance | event=count_audit_entries_error | error=%s", exc)
        return 0

    count = 0
    for item in raw:
        try:
            entry = json.loads(item)
        except Exception:
            continue
        if _ts_in_window(entry.get("timestamp", ""), from_dt, to_dt):
            count += 1
    return count


async def _build_category_counts(
    redis: Any, from_dt: datetime, to_dt: datetime
) -> list[tuple[str, int]]:
    """Build sorted category count list from blocked stream events in bounded pages."""
    from .events import iter_stream_bounded

    clf = _get_classifier()
    counts: dict[str, int] = {}
    try:
        async for _, fields in iter_stream_bounded(redis, _STREAM_KEY):
            entry = _parse_entry(fields)
            if not _ts_in_window(entry["timestamp"], from_dt, to_dt):
                continue
            if entry["action_taken"] != "block":
                continue
            cat = clf.classify(entry["signals"])
            counts[cat] = counts.get(cat, 0) + 1
    except Exception as exc:  # noqa: BLE001
        logger.warning("compliance | event=category_counts_error | error=%s", exc)
        return []

    return sorted(counts.items(), key=lambda x: -x[1])
