"""Regression tests for TI feed SafeResolver and RESTGenericClient SSRF/body caps (Phase 881e, [SEC-07])."""

import pytest

from src.analytics.ti_feeds.safe_resolver import is_publicly_routable_ip


@pytest.mark.parametrize(
    "bad_ip",
    [
        "not-an-ip",
        "",
        "100.64.0.1",
        "100.100.100.200",
        "198.18.0.1",
        "224.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::10.0.0.1",
        "::ffff:100.64.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_safe_resolver_blocks_ip_redirect_cgnat_and_value_error(bad_ip: str) -> None:
    assert is_publicly_routable_ip(bad_ip) is False, f"{bad_ip} must NOT be treated as publicly routable"


def test_safe_resolver_allows_public_ips() -> None:
    assert is_publicly_routable_ip("1.1.1.1") is True
    assert is_publicly_routable_ip("2606:4700:4700::1111") is True


def test_rest_generic_clamps_response_body() -> None:
    import inspect

    from src.analytics.ti_feeds.rest_generic import RESTGenericClient

    src = inspect.getsource(RESTGenericClient._fetch_json)
    assert "allow_redirects=False" in src
    assert "256 * 1024" in src or "_MAX_RESPONSE_BYTES" in src
