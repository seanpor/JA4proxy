"""SSE events endpoint — GET /api/v1/events.

Streams connection events from ``events:connection`` using a single background
``EventStreamBroadcaster`` Redis XREAD loop fanned out to bounded per-client
``asyncio.Queue`` subscribers (Phase 881d, [MEM-04]). All rendered row fields
are HTML-escaped with ``quote=True`` (Phase 881c, [SEC-06]).
"""

import asyncio
import html
import json
import logging
import time
import urllib.parse
from datetime import datetime
from typing import AsyncIterator

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from prometheus_client import Counter
from sse_starlette.sse import EventSourceResponse

from ..auth import require_role
from ..models import Role
from ..redis_client import get_redis

logger = logging.getLogger(__name__)

router = APIRouter(tags=["events"])

_STREAM_KEY = "events:connection"
_BACKFILL_COUNT = 25
_BLOCK_MS = 1000
_HEARTBEAT_INTERVAL = 15

_SSE_DROPPED_TOTAL = Counter(
    "ja4proxy_mgmt_sse_events_dropped_total",
    "Total SSE events dropped due to slow subscriber queues.",
)


async def iter_stream_bounded(
    redis,
    stream: str = _STREAM_KEY,
    min_id: str = "-",
    max_id: str = "+",
    page_size: int = 1000,
    max_items: int = 50_000,
) -> AsyncIterator[tuple[str, dict]]:
    """Iterate Redis stream entries in bounded ``COUNT <= 1000`` XRANGE pages."""
    effective_page = max(1, min(page_size, 1000))
    cursor = min_id
    yielded = 0
    while yielded < max_items:
        batch_limit = min(effective_page, max_items - yielded)
        batch = await redis.xrange(stream, min=cursor, max=max_id, count=batch_limit)
        if not batch:
            break
        for entry_id, fields in batch:
            yield entry_id, fields
            yielded += 1
            if yielded >= max_items:
                break
        if len(batch) < batch_limit:
            break
        last_id = batch[-1][0]
        cursor = f"({last_id}"


class EventStreamBroadcaster:
    """Single-reader Redis XREAD fan-out broadcaster for SSE subscribers."""

    def __init__(self, queue_maxsize: int = 256, max_subscribers: int = 100) -> None:
        self._queue_maxsize = queue_maxsize
        self._max_subscribers = max_subscribers
        self._subscribers: set[asyncio.Queue[dict]] = set()
        self._task: asyncio.Task[None] | None = None
        self.dropped_total = 0
        self._last_drop_log_ts: float = 0.0

    def _record_drop(self) -> None:
        self.dropped_total += 1
        _SSE_DROPPED_TOTAL.inc()
        now = time.monotonic()
        if now - self._last_drop_log_ts >= 60.0:
            self._last_drop_log_ts = now
            logger.warning(
                "events | event=sse_events_dropped | dropped_total=%d",
                self.dropped_total,
            )

    def subscribe(self) -> asyncio.Queue[dict]:
        if len(self._subscribers) >= self._max_subscribers:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Too many concurrent event stream subscribers",
            )
        q: asyncio.Queue[dict] = asyncio.Queue(maxsize=self._queue_maxsize)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict]) -> None:
        self._subscribers.discard(q)

    def publish_event(self, event: dict) -> None:
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                    self._record_drop()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                self._record_drop()

    def ensure_running(self, redis) -> None:
        if self._task is not None and not self._task.done():
            return
        self._task = asyncio.create_task(self._run(redis))

    async def _run(self, redis) -> None:
        last_id = "$"
        while self._subscribers:
            try:
                results = await redis.xread(
                    {_STREAM_KEY: last_id},
                    block=_BLOCK_MS,
                    count=200,
                )
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                logger.warning("events | event=broadcaster_error | error=%s", exc)
                await asyncio.sleep(1)
                continue

            if not results:
                self.publish_event({"comment": "keepalive"})
                continue

            for _stream_entry, messages in results:
                for msg_id, fields in messages:
                    last_id = msg_id
                    raw = fields.get("event", "{}")
                    try:
                        parsed = json.loads(raw)
                    except (json.JSONDecodeError, TypeError):
                        parsed = {}
                    self.publish_event({"data": _build_row(parsed, msg_id), "id": msg_id})


_broadcaster = EventStreamBroadcaster()


def _build_row(parsed: dict, entry_id: str) -> str:
    """Build an HTML-escaped table row with clickable IP and JA4 links."""
    ts_raw = parsed.get("@timestamp", "")
    ts_display = entry_id[:8] if entry_id else ""
    if ts_raw:
        try:
            dt = datetime.fromisoformat(str(ts_raw))
            ts_display = dt.strftime("%H:%M:%S")
        except (ValueError, TypeError):
            ts_display = str(ts_raw)

    ip_raw = str(parsed.get("source.ip", "") or "")
    ja4_raw = str(parsed.get("ja4proxy.fingerprint.ja4", "") or "")
    action_raw = str(parsed.get("event.action", "allow") or "allow")
    score_raw = str(parsed.get("event.risk_score", 0))
    bypass_reason = str(parsed.get("ja4proxy.bypass_reason") or "")
    country = str(parsed.get("client.geo.country_iso") or "")
    asn_org = str(parsed.get("client.as.organization.name") or "")
    origin = " ".join(x for x in (country, asn_org) if x)

    ts_esc = html.escape(ts_display, quote=True)
    ip_esc = html.escape(ip_raw, quote=True)
    ip_url = html.escape(urllib.parse.quote(ip_raw, safe=""), quote=True)
    ja4_esc = html.escape(ja4_raw, quote=True)
    ja4_url = html.escape(urllib.parse.quote(ja4_raw, safe=""), quote=True)
    ja4_short = html.escape(ja4_raw[:20], quote=True)
    action_esc = html.escape(action_raw, quote=True)
    score_esc = html.escape(score_raw, quote=True)
    origin_esc = html.escape(origin, quote=True)
    bypass_esc = html.escape(bypass_reason, quote=True)

    if action_raw in ("block", "ban"):
        action_class = "bg-red-900/50 text-red-300"
    elif action_raw in ("flag", "rate_limit"):
        action_class = "bg-yellow-900/50 text-yellow-300"
    elif action_raw == "allow":
        action_class = "bg-green-900/50 text-green-300"
    elif action_raw == "tarpit":
        action_class = "bg-purple-900/50 text-purple-300"
    else:
        action_class = "bg-slate-700/50 text-slate-300"

    block_btn = ""
    if ja4_raw:
        block_btn += (
            f"<button "
            f"hx-post=\"/api/v1/lists/ja4/blacklist/{ja4_url}\" "
            f"hx-swap=\"outerHTML\" "
            f"hx-confirm=\"Block fingerprint {ja4_short}…?\" "
            f"class=\"px-1.5 py-0.5 rounded text-[10px] font-medium bg-red-900/40 text-red-300 "
            f"hover:bg-red-800/60 transition-colors\" "
            f"title=\"Blacklist this JA4 fingerprint\">Block</button> "
        )
    if ip_raw:
        hx_vals = html.escape(
            json.dumps(
                {
                    "ip": ip_raw,
                    "reason": "Banned from live feed",
                    "duration_hours": 1,
                }
            ),
            quote=True,
        )
        block_btn += (
            f"<button "
            f"hx-post=\"/api/v1/bans\" "
            f"hx-vals=\"{hx_vals}\" "
            f"hx-swap=\"outerHTML\" "
            f"hx-confirm=\"Ban IP {ip_esc} for 1 hour?\" "
            f"class=\"px-1.5 py-0.5 rounded text-[10px] font-medium bg-orange-900/40 text-orange-300 "
            f"hover:bg-orange-800/60 transition-colors\" "
            f"title=\"Ban this IP for 1 hour\">Ban</button>"
        )

    return (
        f"<tr class=\"border-b border-slate-700/50 hover:bg-slate-700/30 transition-colors\">"
        f"<td class=\"py-2 px-3 text-xs text-slate-400\">{ts_esc}</td>"
        f"<td class=\"py-2 px-3\"><a href=\"/ip/{ip_url}\" "
        f"class=\"text-blue-400 hover:underline font-mono text-xs\">{ip_esc}</a></td>"
        f"<td class=\"py-2 px-3 hidden sm:table-cell\"><a href=\"/fingerprint/{ja4_url}\" "
        f"class=\"text-blue-400 hover:underline font-mono text-xs truncate max-w-[200px] inline-block\">{ja4_esc}</a></td>"
        f"<td class=\"py-2 px-3 hidden lg:table-cell text-xs text-slate-400 truncate max-w-[180px]\" "
        f"title=\"{origin_esc}\">{origin_esc or '&mdash;'}</td>"
        f"<td class=\"py-2 px-3\">"
        f"<span class=\"px-1.5 py-0.5 rounded text-xs font-medium {action_class}\">{action_esc}</span>"
        + (
            f"<span class=\"block text-[10px] text-slate-500 font-mono\" "
            f"title=\"Decided by an explicit rule, not by score\">"
            f"{bypass_esc}</span>"
            if bypass_reason
            else ""
        )
        + "</td>"
        f"<td class=\"py-2 px-3 text-xs text-slate-300 text-right\">{score_esc}</td>"
        f"<td class=\"py-2 px-3 text-right whitespace-nowrap\">{block_btn}</td>"
        f"</tr>"
    )


async def _event_generator(request: Request, redis):
    """Yield backfill rows then fan out live events from ``_broadcaster``."""
    try:
        recent = await redis.xrevrange(_STREAM_KEY, "+", "-", count=_BACKFILL_COUNT)
    except Exception as exc:  # noqa: BLE001
        logger.warning("events | event=backfill_failed | error=%s", exc)
        recent = []

    for msg_id, fields in reversed(recent or []):
        raw = fields.get("event", "{}")
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            parsed = {}
        yield {"data": _build_row(parsed, msg_id), "id": msg_id}

    yield {"event": "backfill-complete", "data": str(len(recent or []))}

    sub_q = _broadcaster.subscribe()
    _broadcaster.ensure_running(redis)
    try:
        while True:
            if await request.is_disconnected():
                logger.debug("events | event=client_disconnected")
                break
            try:
                ev = await asyncio.wait_for(sub_q.get(), timeout=_HEARTBEAT_INTERVAL)
                yield ev
            except asyncio.TimeoutError:
                yield {"comment": "keepalive"}
            except asyncio.CancelledError:
                break
    finally:
        _broadcaster.unsubscribe(sub_q)


@router.get("/api/v1/events")
async def stream_events(
    request: Request,
    current_user=Depends(require_role(Role.analyst)),
    redis=Depends(get_redis),
):
    """Stream live connection events as Server-Sent Events."""
    logger.info("events | event=client_connected | user=%s", current_user[0])

    accept = request.headers.get("Accept", "")
    if "text/event-stream" not in accept:
        return JSONResponse(
            content={"stream": "events:connection", "status": "available"},
            status_code=200,
        )

    return EventSourceResponse(
        _event_generator(request, redis),
        media_type="text/event-stream",
    )
