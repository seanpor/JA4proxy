"""Static hardening checks for Vector SIEM integration configs (Phase 883c, [PRIV-05])."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _code(text: str) -> str:
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def test_vector_integrations_tls_escaping_and_fallible_vrl() -> None:
    qradar = _code((ROOT / "config/integrations/vector-qradar-leef.yaml").read_text())
    assert "mode: udp" not in qradar
    assert ":6514" in qradar
    assert "enabled: true" in qradar
    assert "parse_json!" not in qradar
    assert "replace(" in qradar

    interlink = _code((ROOT / "config/integrations/vector-interlink.yaml").read_text())
    assert ".cef =" not in interlink
    assert ".message =" in interlink
    assert "parse_json!" not in interlink
    assert "replace(" in interlink

    splunk = _code((ROOT / "config/integrations/vector-splunk-hec.yaml").read_text())
    assert "parse_json!" not in splunk
    assert "parse_timestamp!" not in splunk
