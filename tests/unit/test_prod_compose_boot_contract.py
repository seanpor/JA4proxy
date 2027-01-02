"""Contract test verifying Phase 884c production compose boot gate wiring."""

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_prod_compose_boot_script_and_ci_wiring() -> None:
    """Smoke script, CI job, branch protection context, and dep split must stay aligned."""
    script = REPO_ROOT / "scripts" / "smoke" / "test_prod_compose_boot.sh"
    assert script.is_file()
    content = script.read_text()
    assert "docker-compose.prod.yml" in content
    assert "config/seccomp/proxy.json" in content
    assert "XLEN events:connection" in content
    assert "trap cleanup EXIT" in content

    ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "prod-compose-boot:" in ci_yml
    assert "scripts/smoke/test_prod_compose_boot.sh" in ci_yml
    assert "management/requirements.txt" in ci_yml
    assert "src/tarpit/requirements.txt" in ci_yml

    bp_sh = (REPO_ROOT / "scripts" / "branch_protection.sh").read_text()
    assert "Production Compose boot smoke test (docker-compose.prod.yml)" in bp_sh

    prod_reqs = (REPO_ROOT / "management" / "requirements.txt").read_text()
    assert "pytest" not in prod_reqs
    assert "fakeredis" not in prod_reqs
    dev_reqs = (REPO_ROOT / "management" / "requirements-dev.txt").read_text()
    assert "-r requirements.txt" in dev_reqs
    assert "pytest==" in dev_reqs
    assert "fakeredis[aioredis]==" in dev_reqs

    # Modern runc (1.1.12+, CVE-2024-21626) requires these syscalls during
    # /proc/thread-self/fd cleanup after installing the container seccomp filter.
    seccomp = json.loads((REPO_ROOT / "config" / "seccomp" / "proxy.json").read_text())
    allowed = {
        name
        for grp in seccomp["syscalls"]
        if grp.get("action") == "SCMP_ACT_ALLOW"
        for name in grp.get("names", [])
    }
    for sc in ("fstatfs", "statfs", "openat2", "close_range", "getdents64"):
        assert sc in allowed, f"missing runc-init syscall {sc} in config/seccomp/proxy.json"
