<!--
title: Exceptions
audience: Security Teams, Auditors
last_reviewed: 2026-03-27
phase: 21
-->

# JA4proxy — Approved Security & Testing Exceptions

This document tracks all manual approvals for deviations from the project's Zero-Tolerance policy (skips, warnings, or deferred security fixes). Every entry represents an acknowledged risk with a documented justification.

---

## 📜 Approval Protocol

1.  **Request:** The agent must present a clear technical justification for why a test must be skipped or a warning ignored.
2.  **Manual Approval:** Approval must be granted explicitly by the user in the session history.
3.  **Logging:** Every approved exception is assigned an ID (e.g., `#001`) and logged below.
4.  **Reference:** Code-level suppressions must reference the ID in a comment.
5.  **Audit:** This file is part of the security audit trail.

---

## 🏗️ Active Exceptions

| ID | Type | Target | Justification | Approved By | Expiry Date |
|----|------|--------|---------------|-------------|-------------|
| #001 | Warning suppression | `pyproject.toml`: `ignore::pytest.PytestUnraisableExceptionWarning` | pycares async DNS callbacks arrive after the asyncio loop closes during test teardown. This is a known upstream bug in pycares's interaction with Python 3.10+ asyncio and pytest-asyncio. No actionable fix exists in our code — pycares teardown is entirely outside our control. | User approval 2026-03-21 | 2026-12-31 |
| #002 | Trivy misconfig suppression | `deploy/docker/Dockerfile.redis`: `#trivy:ignore:DS002` | The ja4proxy-redis derivative keeps the upstream redis image's user model (no baked-in USER). The runtime privilege model is a deploy-layer decision: the Phase 813 `redis-entrypoint.sh` must run as root to read 0600 bind-mounted secret files and write the rendered ACL file into the root-owned `/tmp` tmpfs; baking a non-root `USER` into the image breaks that documented flow. Container is otherwise confined (`read_only`, `cap_drop: ALL`, tmpfs, no published ports). | Phase 876 plan (user-approved 2026-12-24) | 2027-12-24 |

---

## 🗃️ Archive (Closed Exceptions)

| ID | Status | Resolution |
|----|--------|------------|
| | | |
