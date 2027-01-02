"""MFA bypass and O(1) bearer token regression tests (Phase 881b, [SEC-05])."""

import asyncio
import base64
from unittest.mock import patch

import bcrypt as _bcrypt
import pyotp
import pytest
from cryptography.fernet import Fernet
from httpx import AsyncClient

_TEST_FERNET_KEY = Fernet.generate_key().decode()


@pytest.mark.asyncio
async def test_totp_setup_requires_post_and_does_not_overwrite_active_secret(
    authenticated_client: AsyncClient,
    fake_redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MANAGEMENT_MFA_ENCRYPTION_KEY", _TEST_FERNET_KEY)

    r_get = await authenticated_client.get("/auth/mfa/totp/setup")
    assert r_get.status_code == 405, f"GET must return 405, got {r_get.status_code}"

    # First enrollment writes pending secret only — mgmt:totp:admin remains unset until verified.
    r_post = await authenticated_client.post("/auth/mfa/totp/setup")
    assert r_post.status_code == 200, r_post.text
    assert await fake_redis.get("mgmt:totp:admin") is None
    pending = await fake_redis.get("mfa:totp:pending:admin")
    assert pending is not None

    # Active TOTP enrollment cannot be rotated without a verified MFA session.
    await fake_redis.set("mgmt:totp:admin", pending)
    r_rotate = await authenticated_client.post("/auth/mfa/totp/setup")
    assert r_rotate.status_code == 403, f"expected 403, got {r_rotate.status_code}: {r_rotate.text}"


@pytest.mark.asyncio
async def test_token_mint_requires_mfa_verified(
    authenticated_client: AsyncClient,
    fake_redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MANAGEMENT_MFA_ENCRYPTION_KEY", _TEST_FERNET_KEY)
    enc = Fernet(_TEST_FERNET_KEY.encode()).encrypt(pyotp.random_base32().encode()).decode()
    await fake_redis.set("mgmt:totp:admin", enc)

    r = await authenticated_client.post(
        "/api/v1/tokens",
        json={"name": "pre-mfa-token", "role": "admin"},
    )
    assert r.status_code == 403, f"expected 403 mfa required, got {r.status_code}: {r.text}"


@pytest.mark.asyncio
async def test_require_mfa_verified_recognizes_webauthn(
    authenticated_client: AsyncClient,
    fake_redis,
) -> None:
    await fake_redis.sadd("mgmt:webauthn:user:admin:credentials", "cred-123")
    r = await authenticated_client.post(
        "/api/v1/tokens",
        json={"name": "webauthn-bypass-attempt", "role": "admin"},
    )
    assert r.status_code == 403, f"WebAuthn-enrolled user must be MFA-gated: {r.status_code}"


@pytest.mark.asyncio
async def test_totp_atomic_replay_and_lockout(
    authenticated_client: AsyncClient,
    fake_redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MANAGEMENT_MFA_ENCRYPTION_KEY", _TEST_FERNET_KEY)
    secret = pyotp.random_base32()
    enc = Fernet(_TEST_FERNET_KEY.encode()).encrypt(secret.encode()).decode()
    await fake_redis.set("mgmt:totp:admin", enc)

    # Atomic anti-replay: two concurrent calls with the same valid code allow exactly one.
    code = pyotp.TOTP(secret).now()
    r1, r2 = await asyncio.gather(
        authenticated_client.post("/auth/mfa/totp/verify", json={"code": code}),
        authenticated_client.post("/auth/mfa/totp/verify", json={"code": code}),
    )
    statuses = sorted([r1.status_code, r2.status_code])
    assert statuses == [200, 401], f"expected exactly one 200 and one 401, got {statuses}"

    # Lockout after 5 consecutive failures within 5 minutes -> 429 on 6th attempt.
    for _ in range(5):
        bad = await authenticated_client.post("/auth/mfa/totp/verify", json={"code": "000000"})
        assert bad.status_code in (401, 429)
    locked = await authenticated_client.post("/auth/mfa/totp/verify", json={"code": "000000"})
    assert locked.status_code == 429, f"expected 429 lockout, got {locked.status_code}"


@pytest.mark.asyncio
async def test_bearer_lookup_is_o1_single_bcrypt(
    authenticated_client: AsyncClient,
    fake_redis,
) -> None:
    # Seed 25 indexed tokens in ja4p_<id>_<secret> format.
    last_raw = ""
    for i in range(25):
        tid = f"{i:016x}"
        raw = f"ja4p_{tid}_" + base64.urlsafe_b64encode(f"secret-{i:04d}".encode()).decode().rstrip("=")
        hashed = _bcrypt.hashpw(raw.encode(), _bcrypt.gensalt(rounds=4)).decode()
        await fake_redis.hset(
            f"mgmt:token:{tid}",
            mapping={
                "id": tid,
                "name": f"tok-{i}",
                "role": "auditor",
                "hash": hashed,
                "created_at": "2027-01-01T00:00:00+00:00",
                "expires_at": "",
                "last_used_at": "",
            },
        )
        await fake_redis.sadd("mgmt:token:idx", tid)
        last_raw = raw

    real_checkpw = _bcrypt.checkpw
    call_count = 0

    def spy_checkpw(pw: bytes, hashed: bytes) -> bool:
        nonlocal call_count
        call_count += 1
        return real_checkpw(pw, hashed)

    with patch("management.api.auth._bcrypt.checkpw", side_effect=spy_checkpw):
        r = await authenticated_client.get(
            "/api/v1/dial",
            headers={"Authorization": f"Bearer {last_raw}", "Accept": "application/json"},
            cookies={},
        )
    assert r.status_code == 200, r.text
    assert call_count == 1, f"expected exactly 1 bcrypt check (O(1)), got {call_count}"
