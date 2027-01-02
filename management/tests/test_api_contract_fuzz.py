"""Management API Contract & Schema-Driven Fuzzing Suite (Phase 853, Phase 884a).

Validates:
- No-500 Invariant across datacenter policy, config reload, bans (including CIDR POST),
  canonical lists, and token auth.
- Real Pydantic schema shapes so Hypothesis exercises handler logic rather than only 422s.
- Clean 4xx/422 responses with standard JSON error schema compliance ({"detail": ...}).
"""

import time
import urllib.parse

import pytest
from httpx import AsyncClient
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st


@pytest.mark.asyncio
@given(
    payload=st.one_of(
        st.fixed_dictionaries(
            {
                "action": st.one_of(
                    st.sampled_from(["score", "tarpit", "block", "invalid"]),
                    st.text(max_size=20),
                ),
                "exceptions": st.one_of(
                    st.none(),
                    st.lists(st.integers(min_value=-10, max_value=100_000), max_size=8),
                ),
                "log_actions": st.one_of(st.none(), st.booleans()),
            }
        ),
        st.dictionaries(
            keys=st.text(min_size=1, max_size=20),
            values=st.one_of(
                st.text(max_size=100),
                st.integers(),
                st.booleans(),
                st.lists(st.text(max_size=20), max_size=5),
            ),
            max_size=10,
        ),
    )
)
@settings(max_examples=50, suppress_health_check=[HealthCheck.function_scoped_fixture])
async def test_fuzz_datacenter_policy_endpoint(
    authenticated_client: AsyncClient, payload: dict
) -> None:
    """Fuzz PUT /api/v1/datacenter-policy with valid/near-valid and arbitrary dicts.

    Must never return 500 Internal Server Error.
    """
    response = await authenticated_client.put(
        "/api/v1/datacenter-policy", json=payload
    )
    assert response.status_code != 500
    assert response.status_code in (200, 400, 422)
    if response.status_code in (400, 422):
        data = response.json()
        assert "detail" in data


@pytest.mark.asyncio
@given(
    payload=st.one_of(
        st.text(max_size=200),
        st.binary(max_size=200),
        st.dictionaries(keys=st.text(), values=st.text(), max_size=5),
    )
)
@settings(max_examples=50, suppress_health_check=[HealthCheck.function_scoped_fixture])
async def test_fuzz_config_reload_endpoint(
    authenticated_client: AsyncClient, payload: object
) -> None:
    """Fuzz POST /api/v1/config/reload with arbitrary payloads and headers.

    Must return 200 or 4xx, never 500.
    """
    if isinstance(payload, bytes):
        response = await authenticated_client.post(
            "/api/v1/config/reload", content=payload
        )
    elif isinstance(payload, str):
        response = await authenticated_client.post(
            "/api/v1/config/reload",
            content=payload,
            headers={"Content-Type": "application/json"},
        )
    else:
        response = await authenticated_client.post(
            "/api/v1/config/reload", json=payload
        )
    assert response.status_code != 500
    assert response.status_code in (200, 400, 422)


@pytest.mark.asyncio
@given(
    ip=st.text(min_size=1, max_size=100),
    ttl=st.integers(min_value=-1000, max_value=10_000_000),
    reason=st.text(max_size=200),
)
@settings(max_examples=50, suppress_health_check=[HealthCheck.function_scoped_fixture])
async def test_fuzz_bans_crud_endpoints(
    authenticated_client: AsyncClient, ip: str, ttl: int, reason: str
) -> None:
    """Fuzz POST /api/v1/bans/{ip} with arbitrary IP strings and TTL bounds.

    Must return 200, 400, or 422 without throwing unhandled exceptions.
    """
    quoted_ip = urllib.parse.quote(ip, safe="")
    response = await authenticated_client.post(
        f"/api/v1/bans/{quoted_ip}",
        json={"ttl": ttl, "reason": reason},
    )
    assert response.status_code != 500
    assert response.status_code in (200, 201, 400, 404, 422)
    if response.status_code in (400, 422):
        data = response.json()
        assert "detail" in data


@pytest.mark.asyncio
@given(
    target=st.one_of(
        st.builds(
            lambda ip, prefix: f"{ip}/{prefix}",
            st.ip_addresses(v=4).map(str),
            st.integers(min_value=0, max_value=32),
        ),
        st.builds(
            lambda ip, prefix: f"{ip}/{prefix}",
            st.ip_addresses(v=6).map(str),
            st.integers(min_value=0, max_value=128),
        ),
        st.text(min_size=1, max_size=80),
    ),
    reason=st.text(min_size=10, max_size=120),
    duration_hours=st.integers(min_value=1, max_value=720),
    allow_private=st.booleans(),
)
@settings(
    max_examples=60,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
async def test_fuzz_bans_post_cidr_endpoint(
    authenticated_client: AsyncClient,
    target: str,
    reason: str,
    duration_hours: int,
    allow_private: bool,
) -> None:
    """Fuzz POST /api/v1/bans with IPv4/IPv6 CIDRs and arbitrary strings.

    Asserts status < 500 and per-request latency < 250ms (no ReDoS/CIDR hang).
    """
    started = time.monotonic()
    response = await authenticated_client.post(
        "/api/v1/bans",
        json={
            "ip": target,
            "reason": reason,
            "duration_hours": duration_hours,
            "allow_private": allow_private,
        },
    )
    elapsed = time.monotonic() - started
    assert response.status_code in (200, 201, 400, 422), (
        f"unexpected status {response.status_code} for POST /api/v1/bans target={target!r}"
    )
    assert elapsed < 0.250, f"POST /api/v1/bans took {elapsed:.3f}s for {target!r}"


@pytest.mark.asyncio
@given(
    token=st.text(
        alphabet=st.characters(min_codepoint=32, max_codepoint=126),
        min_size=1,
        max_size=150,
    )
)
@settings(max_examples=50, suppress_health_check=[HealthCheck.function_scoped_fixture])
async def test_fuzz_auth_headers_and_tokens(
    test_client: AsyncClient, token: str
) -> None:
    """Fuzz Authorization header with arbitrary tokens.

    Must reject with 401/403 without 500 exceptions or disclosure.
    """
    response = await test_client.get(
        "/api/v1/bans",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code in (401, 403, 302, 307)
    assert response.status_code != 500


@pytest.mark.asyncio
@given(
    entry=st.one_of(
        st.just("t13d1516h2_8daaf6152771_02713d6af862"),
        st.text(min_size=1, max_size=80),
    ),
    managed_by=st.sampled_from(["operator", "analytics", "feed"]),
    note=st.text(max_size=100),
)
@settings(max_examples=50, suppress_health_check=[HealthCheck.function_scoped_fixture])
async def test_fuzz_canonical_lists_crud(
    authenticated_client: AsyncClient, entry: str, managed_by: str, note: str
) -> None:
    """Fuzz POST /api/v1/allowlist using the real ResourceCreate Pydantic schema.

    Must return 2xx or 4xx, never 500.
    """
    response = await authenticated_client.post(
        "/api/v1/allowlist",
        json={"entry": entry, "managed_by": managed_by, "note": note},
    )
    assert response.status_code != 500
    assert response.status_code in (200, 201, 400, 422)
