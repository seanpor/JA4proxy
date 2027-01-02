"""Ban management endpoints.

Routes
------
GET    /api/v1/bans          — list all active bans (single-IP and CIDR)
POST   /api/v1/bans          — create a single-IP or CIDR ban (native trie)
POST   /api/v1/bans/{ip}     — create a single-IP ban
DELETE /api/v1/bans/{ip}     — lift a single-IP or CIDR ban
PATCH  /api/v1/bans/{ip}     — extend an active ban's TTL

Redis keys
----------
ban:{ip}            → String (reason), with TTL
ja4proxy:ban_cidrs  → Hash {canonical_cidr: json({reason, actor, created_at, expires_at})}
"""

import ipaddress
import json
import logging
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from ..audit_utils import write_audit
from ..auth import _client_ip, require_role
from ..models import (
    BanCreateRequest,
    BanCreateResponse,
    BanEntry,
    BanExtendRequest,
    BanExtendResponse,
    BanList,
    BanRemoveResponse,
    Role,
)
from ..pubsub_signing import publish_signed
from ..redis_client import get_redis

logger = logging.getLogger(__name__)

router = APIRouter(tags=["bans"])

_BAN_KEY_PREFIX = "ban:"
_BAN_CIDRS_KEY = "ja4proxy:ban_cidrs"
_CIDR_UPDATE_CHANNEL = "geoip:cidr:update"

_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
]

_MIN_IPV4_PREFIX = 16
_MIN_IPV6_PREFIX = 48
_MAX_BAN_TTL_SECONDS = 86400 * 30


class BanRequest(BaseModel):
    ip: str = Field(..., description="IPv4, IPv6, or CIDR range (e.g. 203.0.113.0/24).")
    reason: str = Field(..., min_length=10, description="Reason for the ban (min 10 chars).")
    duration_hours: int = Field(24, ge=1, le=720, description="Ban duration in hours (max 30 days).")
    allow_private: bool = Field(
        False,
        description="Set true to allow banning private/RFC1918 ranges.",
    )


def _check_reserved_or_private(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    target_str: str,
    allow_private: bool,
) -> None:
    if (
        network.is_loopback
        or network.is_unspecified
        or network.is_multicast
        or network.is_link_local
    ):
        raise ValueError(
            f"Target {target_str} is loopback, unspecified, multicast, or link-local."
        )
    if not allow_private:
        for private_net in _PRIVATE_NETWORKS:
            if network.version == private_net.version and network.overlaps(private_net):
                raise ValueError(
                    f"Target {target_str} overlaps private/reserved range {private_net}. "
                    f"If you intend this, pass allow_private=true."
                )


def _validate_target(
    target_str: str,
    allow_private: bool,
    allow_cidr: bool,
) -> tuple[str, bool]:
    """Validate an IP or CIDR target without host-list expansion.

    Returns ``(canonical_target, is_cidr_subnet)``.
    """
    target_str = target_str.strip()
    if not target_str:
        raise ValueError("IP or CIDR must not be empty.")

    if not allow_cidr:
        if "/" in target_str:
            raise ValueError(
                f"Invalid IP address {target_str!r}; use POST /api/v1/bans for CIDRs."
            )
        addr = ipaddress.ip_address(target_str)
        net = ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
        _check_reserved_or_private(net, str(addr), allow_private)
        return str(addr), False

    if "/" not in target_str:
        addr = ipaddress.ip_address(target_str)
        net = ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
        _check_reserved_or_private(net, str(addr), allow_private)
        return str(addr), False

    network = ipaddress.ip_network(target_str, strict=False)
    min_prefix = _MIN_IPV4_PREFIX if network.version == 4 else _MIN_IPV6_PREFIX
    if network.prefixlen < min_prefix:
        raise ValueError(
            f"CIDR /{network.prefixlen} is too broad for IPv{network.version}; "
            f"minimum allowed prefix is /{min_prefix}."
        )
    _check_reserved_or_private(network, str(network), allow_private)

    if network.prefixlen == network.max_prefixlen:
        return str(network.network_address), False
    return str(network), True


@router.post("/api/v1/bans")
async def create_ban_cidr(
    body: BanRequest,
    request: Request,
    current_user=Depends(require_role(Role.operator)),
    redis=Depends(get_redis),
):
    """Ban an IP address or CIDR range using O(1) native storage.

    Individual IPs write ``ban:{ip}`` with TTL; CIDRs write a single canonical
    entry into ``ja4proxy:ban_cidrs`` for Go's ``cidranger`` trie — never
    expanding prefixes into host lists (Phase 881a, [SEC-04]).
    """
    identity, role = current_user
    ttl_seconds = body.duration_hours * 3600

    try:
        canonical, is_cidr = _validate_target(body.ip, body.allow_private, allow_cidr=True)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    now = datetime.now(tz=timezone.utc)
    expires_at = now.timestamp() + ttl_seconds

    try:
        if is_cidr:
            meta = json.dumps(
                {
                    "reason": body.reason,
                    "actor": identity,
                    "created_at": now.isoformat(),
                    "expires_at": expires_at,
                }
            )
            await redis.hset(_BAN_CIDRS_KEY, canonical, meta)
            await publish_signed(redis, _CIDR_UPDATE_CHANNEL, canonical)
        else:
            await redis.set(f"{_BAN_KEY_PREFIX}{canonical}", body.reason, ex=ttl_seconds)
    except Exception as exc:
        logger.warning(
            "bans | event=ban_write_error | target=%s | is_cidr=%s | error=%s",
            canonical,
            is_cidr,
            exc,
        )
        raise HTTPException(status_code=500, detail="Redis write failed.")

    await write_audit(
        redis,
        actor_id=identity,
        actor_ip=_client_ip(request),
        action_type="ban.created",
        resource_type="ban",
        resource_id=canonical,
        before_value=None,
        after_value={
            "ip": canonical,
            "is_cidr": is_cidr,
            "reason": body.reason,
            "duration_hours": body.duration_hours,
        },
        role=role.value,
    )

    logger.info(
        "bans | event=ban_created | user=%s | target=%s | is_cidr=%s | ttl_hours=%s",
        identity,
        canonical,
        is_cidr,
        body.duration_hours,
    )

    return {
        "ok": True,
        "banned_ip": canonical,
        "storage": "cidr_trie" if is_cidr else "ip_key",
        "duration_hours": body.duration_hours,
    }


@router.get("/api/v1/bans", response_model=BanList)
async def list_bans(
    request: Request,
    current_user=Depends(require_role(Role.auditor)),
    redis=Depends(get_redis),
) -> BanList:
    """List all active single-IP and CIDR bans."""
    bans: list[BanEntry] = []

    cursor = 0
    while True:
        cursor, keys = await redis.scan(
            cursor=cursor,
            match=f"{_BAN_KEY_PREFIX}*",
            count=100,
        )
        for key in keys:
            ip = key[len(_BAN_KEY_PREFIX) :]
            reason = await redis.get(key)
            if reason is None:
                continue
            ttl_remaining: Optional[int] = await redis.ttl(key)
            if ttl_remaining == -2:
                continue
            if ttl_remaining == -1:
                ttl_remaining = None
            bans.append(BanEntry(ip=ip, reason=reason, ttl_remaining=ttl_remaining))
        if cursor == 0:
            break

    now_ts = datetime.now(tz=timezone.utc).timestamp()
    cidr_entries = await redis.hgetall(_BAN_CIDRS_KEY)
    for cidr, raw_meta in (cidr_entries or {}).items():
        reason = "manual"
        ttl_remaining = None
        try:
            meta = json.loads(raw_meta)
            reason = str(meta.get("reason", "manual"))
            exp = float(meta.get("expires_at", 0) or 0)
            if exp > 0:
                rem = int(exp - now_ts)
                if rem <= 0:
                    continue
                ttl_remaining = rem
        except (ValueError, TypeError):
            pass
        bans.append(BanEntry(ip=cidr, reason=reason, ttl_remaining=ttl_remaining))

    return BanList(bans=bans, count=len(bans))


@router.post("/api/v1/bans/{ip:path}", response_model=BanCreateResponse)
async def create_ban(
    ip: str,
    request: Request,
    body: Optional[BanCreateRequest] = None,
    current_user=Depends(require_role(Role.operator)),
    redis=Depends(get_redis),
) -> BanCreateResponse:
    """Create a ban for a single validated IP address."""
    identity, role = current_user
    ip = urllib.parse.unquote(ip)

    if body is None:
        body = BanCreateRequest(ttl=3600, reason="Manual ban via management API", allow_private=False)

    if body.ttl > _MAX_BAN_TTL_SECONDS:
        raise HTTPException(
            status_code=422,
            detail=f"TTL exceeds maximum allowed {_MAX_BAN_TTL_SECONDS} seconds (30 days).",
        )

    try:
        canonical, _ = _validate_target(ip, body.allow_private, allow_cidr=False)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    key = f"{_BAN_KEY_PREFIX}{canonical}"
    await redis.set(key, body.reason, ex=body.ttl)

    logger.info(
        "bans | event=ban_created | ip=%s | ttl=%d | reason=%s | user=%s",
        canonical,
        body.ttl,
        body.reason,
        identity,
    )

    await write_audit(
        redis,
        actor_id=identity,
        actor_ip=_client_ip(request),
        action_type="ban.created",
        resource_type="ban",
        resource_id=canonical,
        before_value=None,
        after_value={"ip": canonical, "ttl": body.ttl, "reason": body.reason},
        role=role.value,
    )

    return BanCreateResponse(
        message=f"Ban created for {canonical}",
        ip=canonical,
        ttl=body.ttl,
        reason=body.reason,
    )


@router.delete("/api/v1/bans/{ip:path}", response_model=BanRemoveResponse)
async def lift_ban(
    ip: str,
    request: Request,
    current_user=Depends(require_role(Role.operator)),
    redis=Depends(get_redis),
) -> BanRemoveResponse:
    """Lift (remove) a single-IP or CIDR ban."""
    identity, role = current_user
    ip = urllib.parse.unquote(ip)

    if "/" in ip:
        deleted = await redis.hdel(_BAN_CIDRS_KEY, ip)
        if deleted:
            await publish_signed(redis, _CIDR_UPDATE_CHANNEL, ip)
    else:
        deleted = await redis.delete(f"{_BAN_KEY_PREFIX}{ip}")

    if deleted == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No active ban found for IP: {ip}",
        )

    logger.info("bans | event=ban_lifted | ip=%s | user=%s", ip, identity)

    await write_audit(
        redis,
        actor_id=identity,
        actor_ip=_client_ip(request),
        action_type="ban.deleted",
        resource_type="ban",
        resource_id=ip,
        before_value={"ip": ip},
        after_value=None,
        role=role.value,
    )

    return BanRemoveResponse(message=f"Ban lifted for {ip}", ip=ip)


@router.patch("/api/v1/bans/{ip:path}", response_model=BanExtendResponse)
async def extend_ban(
    ip: str,
    request: Request,
    body: BanExtendRequest,
    current_user=Depends(require_role(Role.operator)),
    redis=Depends(get_redis),
) -> BanExtendResponse:
    """Extend an active ban's TTL by the given number of seconds."""
    identity, role = current_user
    ip = urllib.parse.unquote(ip)
    key = f"{_BAN_KEY_PREFIX}{ip}"

    existing_ttl = await redis.ttl(key)
    if existing_ttl == -2:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No active ban found for IP: {ip}",
        )
    if existing_ttl == -1:
        existing_ttl = 0

    reason = await redis.get(key) or ""
    if isinstance(reason, bytes):
        reason = reason.decode("utf-8", errors="replace")

    new_ttl = existing_ttl + body.extend_ttl_seconds
    await redis.set(key, reason, ex=new_ttl)

    new_expires_at = (
        datetime.now(tz=timezone.utc) + timedelta(seconds=new_ttl)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    logger.info(
        "bans | event=ban_extended | ip=%s | previous_ttl=%d | new_ttl=%d | user=%s",
        ip,
        existing_ttl,
        new_ttl,
        identity,
    )

    await write_audit(
        redis,
        actor_id=identity,
        actor_ip=_client_ip(request),
        action_type="ban.extended",
        resource_type="ban",
        resource_id=ip,
        before_value={"ttl": existing_ttl},
        after_value={"ttl": new_ttl, "extended_by": body.extend_ttl_seconds},
        role=role.value,
    )

    return BanExtendResponse(
        ip=ip,
        new_expires_at=new_expires_at,
        previous_ttl=existing_ttl,
        new_ttl=new_ttl,
    )
