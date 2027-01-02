"""Tests for FINDING_SCHEMA parity and prod infra hardening (Phase 882)."""

import json
from pathlib import Path

from src.analytics.output_writer import FINDING_SCHEMA


def test_finding_schema_includes_ja4_intelligence_and_distributed_client() -> None:
    allowed = FINDING_SCHEMA["type"]["enum"]
    assert "ja4_intelligence" in allowed
    assert "distributed_client" in allowed


def test_prod_infra_hardening_invariants() -> None:
    root = Path(__file__).resolve().parents[2]
    dockerfile = (root / "deploy/docker/Dockerfile.go-proxy").read_text()
    assert ":debug" not in dockerfile
    assert "gcr.io/distroless/static-debian12@sha256:" in dockerfile
    assert "USER 1000:1000" in dockerfile

    seccomp = json.loads((root / "config/seccomp/proxy.json").read_text())
    allowed = set()
    for grp in seccomp["syscalls"]:
        if grp.get("action") == "SCMP_ACT_ALLOW":
            allowed.update(grp["names"])
    for sc in ("execve", "clone3", "rseq", "sched_getaffinity", "newfstatat", "epoll_pwait2", "splice", "faccessat2"):
        assert sc in allowed, f"missing syscall {sc} in config/seccomp/proxy.json"

    acl = (root / "config/redis_acl.conf.template").read_text()
    assert "user management " in acl
    mgmt_line = [ln for ln in acl.splitlines() if ln.startswith("user management ")][0]
    assert "+publish" in mgmt_line and "&*" in mgmt_line and "+info" in mgmt_line
    exp_line = [ln for ln in acl.splitlines() if ln.startswith("user exporter ")][0]
    assert exp_line.index("-@admin") < exp_line.index("+info")
    proxy_line = [ln for ln in acl.splitlines() if ln.startswith("user proxy ")][0]
    assert "~ja4proxy:ban_cidrs" in proxy_line

    compose_prod = (root / "deploy/docker/docker-compose.prod.yml").read_text()
    assert "allkeys-lru" not in compose_prod
    assert "volatile-lru" in compose_prod
    assert "appendonly" in compose_prod
    assert "DAC_OVERRIDE" not in [ln.strip().lstrip("- ") for ln in compose_prod.splitlines() if not ln.strip().startswith("#")]
    assert "--web.enable-lifecycle" not in compose_prod

    compose_poc = (root / "deploy/docker/docker-compose.poc.yml").read_text()
    assert "proxy.yml:/config/proxy.yml:ro" in compose_poc

    compose_mon = (root / "deploy/docker/docker-compose.monitoring.yml").read_text()
    assert "CONTAINERS: 1" not in compose_mon
    assert "--web.enable-lifecycle" not in compose_mon

    values = (root / "deploy/charts/ja4proxy/values.yaml").read_text()
    assert "tag: latest" not in values
    assert "path: /livez" in values
    assert "path: /readyz" in values
