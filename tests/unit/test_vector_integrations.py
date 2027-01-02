"""Static hardening checks for Vector SIEM integration configs (Phase 883c, [PRIV-05])."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def _code(text: str) -> str:
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def _assert_safe_escape_chains(vrl: str, expected_vars: list[str]) -> None:
    for var in expected_vars:
        matching = [ln.strip() for ln in vrl.splitlines() if ln.strip().startswith(var)]
        assert matching, f"missing VRL assignment for {var}"
        line = matching[0]
        bs = line.find(r'"\\", "\\\\"')
        pipe = line.find(r'"|", "\\|"')
        eq = line.find(r'"=", "\\="')
        tab = line.find(r'"\t", " "')
        cr = line.find(r'"\r", " "')
        lf = line.find(r'"\n", " "')
        assert all(i != -1 for i in (bs, pipe, eq, tab, cr, lf)), f"incomplete escape chain: {line}"
        assert bs < pipe and bs < eq, f"backslash must be escaped BEFORE | and =: {line}"


def test_vector_integrations_tls_escaping_and_fallible_vrl() -> None:
    qradar_raw = (ROOT / "config/integrations/vector-qradar-leef.yaml").read_text()
    qradar_doc = yaml.safe_load(qradar_raw)
    qradar_vrl = qradar_doc["transforms"]["build_leef"]["source"]
    qradar = _code(qradar_raw)
    assert "mode: udp" not in qradar
    assert ":6514" in qradar
    assert "enabled: true" in qradar
    assert "parse_json!" not in qradar
    _assert_safe_escape_chains(
        qradar_vrl,
        [
            "event_action", "src_ip", "dst_ip", "tls_ver", "tls_cipher",
            "ja4fp", "ja4x", "ja4t", "sni", "asn_org", "country", "host",
            "svc_version", "ts",
        ],
    )

    interlink_raw = (ROOT / "config/integrations/vector-interlink.yaml").read_text()
    interlink_doc = yaml.safe_load(interlink_raw)
    interlink_vrl = interlink_doc["transforms"]["to_cef"]["source"]
    interlink = _code(interlink_raw)
    assert ".cef =" not in interlink
    assert ".message =" in interlink
    assert "parse_json!" not in interlink
    _assert_safe_escape_chains(
        interlink_vrl,
        ["act_esc", "src_esc", "dst_esc", "ja4_esc", "ver_esc"],
    )

    splunk = _code((ROOT / "config/integrations/vector-splunk-hec.yaml").read_text())
    assert "parse_json!" not in splunk
    assert "parse_timestamp!" not in splunk
