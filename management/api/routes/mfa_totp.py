"""TOTP MFA endpoints — hardened against silent rotation, replay, and brute force (Phase 881b, [SEC-05]).

Routes
------
POST /auth/mfa/totp/setup   — begin TOTP enrollment (stores pending secret until verified)
POST /auth/mfa/totp/verify  — verify a 6-digit TOTP code or a backup code (atomic replay + 5/5m lockout)

Redis keys
----------
mfa:totp:pending:{user_id}         String  Fernet-encrypted pending secret (TTL = 600s)
mfa:totp:pending_backup:{user_id}  LIST    bcrypt-hashed pending backup codes (TTL = 600s)
mgmt:totp:{user_id}                String  Fernet-encrypted active base32 TOTP secret (no TTL)
mgmt:totp:backup:{user_id}         LIST    bcrypt-hashed active backup codes
mgmt:totp:used:{user_id}:{code}    String  atomic NX EX 90 anti-replay marker
mfa:totp:fail:{user_id}            Int     consecutive failed verify counter (TTL = 300s)
mgmt:mfa:session:{token_hash}      String  "verified", TTL = 8h
"""

import base64
import io
import logging
import os
import secrets
from datetime import datetime, timezone
from typing import Optional

import bcrypt as _bcrypt
import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from qrcode.image.pure import PyPNGImage

from ..auth import get_current_user, mfa_session_key
from ..redis_client import get_redis

logger = logging.getLogger(__name__)

router = APIRouter(tags=["mfa"])

_BACKUP_CODE_COUNT = 8
_MFA_SESSION_TTL = 8 * 3600
_PENDING_TTL = 600
_MAX_VERIFY_FAILURES = 5
_LOCKOUT_TTL = 300


def _get_fernet() -> Fernet:
    raw = os.environ.get("MANAGEMENT_MFA_ENCRYPTION_KEY", "")
    if not raw:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="MFA encryption key not configured (MANAGEMENT_MFA_ENCRYPTION_KEY)",
        )
    try:
        return Fernet(raw.encode() if isinstance(raw, str) else raw)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="MFA encryption key is invalid (must be a valid Fernet key)",
        )


async def _set_mfa_verified(redis, jwt_token: str) -> None:
    await redis.set(mfa_session_key(jwt_token), "verified", ex=_MFA_SESSION_TTL)


async def _has_enrolled_mfa(redis, user_id: str) -> bool:
    if await redis.exists(f"mgmt:totp:{user_id}"):
        return True
    if await redis.scard(f"mgmt:webauthn:user:{user_id}:credentials") > 0:
        return True
    return False


async def _record_failure(redis, fail_key: str, user_id: str, event: str) -> None:
    fails = await redis.incr(fail_key)
    await redis.expire(fail_key, _LOCKOUT_TTL)
    logger.warning("mfa | event=%s | user=%s | fails=%d", event, user_id, fails)
    if fails >= _MAX_VERIFY_FAILURES:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed MFA attempts; try again later",
        )


@router.post("/auth/mfa/totp/setup")
async def totp_setup(
    request: Request,
    token: Optional[str] = Cookie(default=None, alias="token"),
    current_user=Depends(get_current_user),
    redis=Depends(get_redis),
) -> JSONResponse:
    """Begin TOTP enrollment for the current user.

    Requires POST (CSRF-protected), blocks rotation of an already-enrolled MFA
    account unless the session is already MFA-verified, and writes to
    ``mfa:totp:pending:{user_id}`` until confirmed via ``/auth/mfa/totp/verify``.
    """
    identity, role = current_user
    if identity.startswith("token:") or request.headers.get("Authorization", "").lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA endpoints require an interactive session",
        )
    user_id = identity.removeprefix("token:")

    if await _has_enrolled_mfa(redis, user_id):
        verified = await redis.get(mfa_session_key(token)) if token else None
        if not verified:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="MFA verification required before rotating TOTP",
            )

    fernet = _get_fernet()
    raw_secret = pyotp.random_base32()
    encrypted_secret = fernet.encrypt(raw_secret.encode()).decode()

    plaintext_codes = [secrets.token_hex(6).upper() for _ in range(_BACKUP_CODE_COUNT)]
    hashed_codes = [
        _bcrypt.hashpw(code.encode(), _bcrypt.gensalt()).decode()
        for code in plaintext_codes
    ]

    pending_secret_key = f"mfa:totp:pending:{user_id}"
    pending_backup_key = f"mfa:totp:pending_backup:{user_id}"
    pipe = redis.pipeline()
    pipe.set(pending_secret_key, encrypted_secret, ex=_PENDING_TTL)
    pipe.delete(pending_backup_key)
    for h in hashed_codes:
        pipe.rpush(pending_backup_key, h)
    pipe.expire(pending_backup_key, _PENDING_TTL)
    await pipe.execute()

    totp_uri = pyotp.TOTP(raw_secret).provisioning_uri(name=user_id, issuer_name="JA4proxy")
    qr_img = qrcode.make(totp_uri, image_factory=PyPNGImage)
    buf = io.BytesIO()
    qr_img.save(buf)
    qr_b64 = base64.b64encode(buf.getvalue()).decode()

    logger.info("mfa | event=totp_pending_enrolled | user=%s | role=%s", user_id, role.value)
    return JSONResponse(
        content={
            "qr_code": qr_b64,
            "backup_codes": plaintext_codes,
            "enrolled_at": datetime.now(timezone.utc).isoformat(),
            "pending": True,
        }
    )


async def _promote_pending(
    redis,
    user_id: str,
    encrypted_secret: str,
    used_backup_hash: Optional[str] = None,
) -> None:
    pending_backup_key = f"mfa:totp:pending_backup:{user_id}"
    backup_key = f"mgmt:totp:backup:{user_id}"
    hashes = await redis.lrange(pending_backup_key, 0, -1)
    if used_backup_hash is not None:
        removed = False
        remaining = []
        for h in hashes:
            if not removed and h == used_backup_hash:
                removed = True
                continue
            remaining.append(h)
        hashes = remaining
    pipe = redis.pipeline()
    pipe.set(f"mgmt:totp:{user_id}", encrypted_secret)
    pipe.delete(backup_key)
    for h in hashes:
        pipe.rpush(backup_key, h)
    pipe.delete(f"mfa:totp:pending:{user_id}")
    pipe.delete(pending_backup_key)
    await pipe.execute()


@router.post("/auth/mfa/totp/verify")
async def totp_verify(
    request: Request,
    token: Optional[str] = Cookie(default=None, alias="token"),
    current_user=Depends(get_current_user),
    redis=Depends(get_redis),
) -> JSONResponse:
    """Verify a 6-digit TOTP code or a backup code with atomic replay and lockout."""
    identity, _role = current_user
    if identity.startswith("token:") or request.headers.get("Authorization", "").lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA endpoints require an interactive session",
        )
    user_id = identity.removeprefix("token:")

    fail_key = f"mfa:totp:fail:{user_id}"
    current_fails = int(await redis.get(fail_key) or 0)
    if current_fails >= _MAX_VERIFY_FAILURES:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed MFA attempts; try again later",
        )

    try:
        body = await request.json()
        code = str(body.get("code", ""))
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Request body must be JSON with a 'code' field",
        )

    pending_enc = await redis.get(f"mfa:totp:pending:{user_id}")
    active_enc = await redis.get(f"mgmt:totp:{user_id}")
    if pending_enc is None and active_enc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="TOTP not enrolled for this user",
        )

    fernet = _get_fernet()
    candidates: list[tuple[bool, str]] = []
    if pending_enc is not None:
        candidates.append((True, pending_enc))
    if active_enc is not None:
        candidates.append((False, active_enc))

    for is_pending, enc_secret in candidates:
        try:
            raw_secret = fernet.decrypt(enc_secret.encode()).decode()
        except InvalidToken:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="TOTP secret could not be decrypted (key rotation?)",
            )

        if pyotp.TOTP(raw_secret).verify(code, valid_window=1):
            used_key = f"mgmt:totp:used:{user_id}:{code}"
            acquired = await redis.set(used_key, "1", ex=90, nx=True)
            if not acquired:
                await _record_failure(redis, fail_key, user_id, "totp_replay_rejected")
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid code",
                )
            if is_pending:
                await _promote_pending(redis, user_id, enc_secret)
            await redis.delete(fail_key)
            if token:
                await _set_mfa_verified(redis, token)
            logger.info("mfa | event=totp_verified | user=%s | pending=%s", user_id, is_pending)
            return JSONResponse(content={"verified": True})

        backup_key = (
            f"mfa:totp:pending_backup:{user_id}"
            if is_pending
            else f"mgmt:totp:backup:{user_id}"
        )
        stored_hashes = await redis.lrange(backup_key, 0, -1)
        for h in stored_hashes:
            try:
                matched = _bcrypt.checkpw(code.encode(), h.encode())
            except Exception:
                continue
            if matched:
                if is_pending:
                    await _promote_pending(redis, user_id, enc_secret, used_backup_hash=h)
                else:
                    await redis.lrem(backup_key, 1, h)
                await redis.delete(fail_key)
                if token:
                    await _set_mfa_verified(redis, token)
                logger.info("mfa | event=backup_code_used | user=%s | pending=%s", user_id, is_pending)
                return JSONResponse(content={"verified": True, "backup_code_used": True})

    await _record_failure(redis, fail_key, user_id, "verify_failed")
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid code",
    )
