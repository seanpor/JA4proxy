<!--
title: "Container CVE Refresh & Self-Hosted docker-socket-proxy"
audience: developers
last_reviewed: 2026-12-24
phase: 876
-->

# Container CVE Refresh & Self-Hosted docker-socket-proxy

## Goal

Return `make scan-images` to green **without waiver accumulation**: close the 9 fresh
unwaived HIGH findings surfaced by the 2026-12-24 full container scan, eliminate the
digest/tag drift that caused them, and retire the waiver mass hanging off
`tecnativa/docker-socket-proxy:v0.5.0` by building that sidecar ourselves on a patched
base. Net effect: **fewer waivers than we started with**, zero HIGH/CRITICAL
third-party findings, and zero cross-compose version drift.

## Background & Scan Evidence (2026-12-24)

Full sweep executed: Trivy CVE scans (9 third-party + 8 first-party images, the
latter rebuilt `--no-cache`), Trivy Dockerfile misconfig scan (clean),
`make check-image-versions`, waiver audit (`make scan-exceptions`, 58 active
third-party waivers, 0 first-party), upstream sidecar audit (Phase 827), and
`make lint-go-vuln` (govulncheck: no findings in our Go modules; `go.mod` carries
`golang.org/x/net v0.65.0` ≥ all current fixed versions; builder is
`golang:1.27.5-alpine` = fixed line for the stdlib family).

First-party images: **all clean**. The red surface is entirely third-party:

| # | Finding | Carrier(s) | Installed → Fixed | Resolution |
|---|---|---|---|---|
| 1 | `CVE-2026-124747` (busybox) HIGH | redis 7.4.12-alpine **@stale digest** (r20→r24), haproxy 3.5.0-alpine (r9→r12), docker-socket-proxy (r31→r35) | fix exists | re-pin digest / tag bump / self-build |
| 2 | `CVE-2026-38754` (busybox) HIGH | redis 7.4.12-alpine@digest (r20→r22), docker-socket-proxy (r31→r33) | fix exists | same |
| 3 | `CVE-2026-150246` (shadow login/passwd) HIGH | grafana 13.4.0-ubuntu (ubuntu3.2→ubuntu3.4), grafana/alloy v1.23.0 | grafana: 13.4.1 exists; alloy: v1.23.0 is latest, unfixed | bump grafana; dated waiver alloy |
| 4 | `CVE-2026-97050` (Go stdlib) HIGH | prometheus v3.17.0, alertmanager v0.35.1, grafana 1.27.4-embedded (fixed in Go 1.27.5) | vendor has not rebuilt with ≥1.27.5 | dated waiver; verify grafana 13.4.1 |

Latent pressure: **6 waivers expire 2027-01-05 (12 days)** — all `pcre2`/OpenSSL
findings whose carrier is `redis:7.2.4-alpine` (the Alpine-3.19-based image used
only by `docker-compose.test.yml`), plus the standing `check-image-versions` drift
warning for that same image. The Phase 827 audit reports `grafana/grafana
13.4.0-ubuntu → 13.4.1-ubuntu` and `redis 7.4.12-alpine → 8.12.2-alpine` updates
available **with active waivers on those images** — policy says upgrade, not re-waive.

Root cause pattern: digest pins frozen before the December Alpine/Ubuntu base
refreshes (busybox, musl, OpenSSL, glibc, shadow) while the resolver was not run;
one compose file diverged entirely onto an EOL redis branch.

## Scope

1. **Digest re-resolution (all digest-pinned images).** Run `make update-docker`
   (Phase 873d resolver) and review the diff: refreshes `redis:7.4.12-alpine`
   (prod + poc — clears findings #1/#2 for redis by itself, busybox r20→current
   and libcrypto3 3.5.9-r0→≥r2), plus every first-party base-image pin
   (`alpine:3.24.4`, `golang:1.27.5-alpine`, `python:3.15.2-alpine3.24`,
   `python:3.15.2-slim` — note the two different stale digests currently pinned
   for the same slim tag in `Dockerfile.tools` vs `tests/docker/*`), and distroless.
2. **Tag bumps.** `haproxy:3.5.0-alpine → 3.5.1-alpine` (rebuilt 2026-12-20,
   Alpine 3.25) in `docker-compose.poc.yml`, `docker-compose.prod.yml`,
   `docker-compose.scale.yml`. `grafana/grafana:13.4.0-ubuntu → 13.4.1-ubuntu` in
   `docker-compose.monitoring.yml` and `docker-compose.prod.yml`.
3. **Test-stack redis alignment.** `docker-compose.test.yml`
   `redis:7.2.4-alpine → redis:7.4.12-alpine@<same digest as prod>`. Kills the
   drift warning and the 4 expiring `pcre2` waivers + the `CVE-2026-14456`
   carrier. Also pin the unpinned `redis:7-alpine` and verify `alpine/openssl:3.3.3`
   in `docker-compose.redis-tls.yml`.
4. **Self-hosted docker-socket-proxy.** New first-party image
   `ja4proxy-socket-proxy:1.0.0` built from `deploy/docker/Dockerfile.socket-proxy`:
   upstream `tecnativa/docker-socket-proxy` v0.5.0 source vendored under
   `vendor/docker-socket-proxy/` (pinned upstream commit, checksum-verified per the
   Phase 873b vendoring-integrity pattern), `golang:1.27.5-alpine` builder →
   `alpine:3.24.4@<fresh digest>` runtime, matching the first-party Dockerfile
   conventions (non-root, HEALTHCHECK, pinned digest). The binary is unchanged, so
   all `PROXY_*` env allowlist semantics (JA4PROXY-2026-0017) and the Alloy
   `tcp://docker-socket-proxy:2375` wiring stay exactly as-is. Compose service name
   stays `docker-socket-proxy` (only the `image:` line changes) in
   `docker-compose.monitoring.yml`; prod never had it and must keep not having it
   (`test_alloy_migration.py` guard).
5. **Waiver bookkeeping (`security/waivers.yaml`).**
   - Add exactly two dated waivers: `CVE-2026-97050` (carriers
     `prom/prometheus:v3.17.0`, `prom/alertmanager:v0.35.1` only if grafana 13.4.1
     still carries it; recheck_trigger: "vendor rebuilds with Go ≥ 1.27.5") and
     `CVE-2026-150246` (carrier `grafana/alloy:v1.23.0`; recheck_trigger: "alloy
     patch release with shadow ≥ ubuntu3.4").
   - Delete every entry whose carrier disappears from the fleet: all
     `tecnativa/docker-socket-proxy:v0.5.0` carriers (~12 entries incl.
     pcre2/zlib/musl/libcrypto3/musl — self-build on alpine:3.24 patches them),
     the redis-7.2.4 `pcre2` + `CVE-2026-14456` entries, and the busybox/OpenSSL
     entries for redis/haproxy once re-pinned. Keep and re-verify everything else.
   - Re-render via `scripts/render_waivers.py`; run
     `python3 scripts/findings_register.py validate` if findings touched (none
     expected — third-party CVEs are waiver-tracked, not findings).
6. **Wiring & docs.** Add `ja4proxy-socket-proxy:1.0.0` to
   `build-first-party-images` and `FIRST_PARTY_IMAGES` in the Makefile; confirm
   `scripts/check_image_versions.py` classifies it first-party (name prefix) and
   the Phase 827 upstream audit stops tracking `tecnativa/docker-socket-proxy`.
   Update test fixtures that hard-code the upstream image string
   (`tests/unit/test_reachability_checks.py`). News fragment
   `docs/fragments/phase-876-container-cve-refresh.md`.

## Implementation plan

1. `make update-docker` → review digest diff (`git diff`).
2. Compose edits: items 2–3 above; verify no duplicate keys (`rg 'image:' -n`
   per file) and consistent redis/haproxy tags across files.
3. Vendor upstream socket-proxy source + `Dockerfile.socket-proxy`; build;
   smoke-test against the monitoring stack (alloy docker_sd discovery still
   resolves containers through it, `PROXY_*` env unchanged).
4. Compose swap to `ja4proxy-socket-proxy:1.0.0`; Makefile build/scan list
   additions.
5. Waivers edits + `scripts/render_waivers.py` regeneration.
6. Full re-verification (Test strategy), then `make scan-baseline` re-record if
   the baseline drift tool flags the moved pins, `make preflight`, `make lint-phases`.
7. Close-out: fragment, manifest `COMPLETE`, `/close-phase` flow.

## Test strategy

- **Existing gates are the regression net:** `make scan-images` (must pass with
  ≤2 new waivers), `scan-first-party` (now 9 images incl. socket-proxy),
  `scan-dockerfiles` (new Dockerfile must be clean: non-root, HEALTHCHECK),
  `check-image-versions` (zero drift warnings), `check-updates`,
  `scan-exceptions` (Phase 827 audit green: no "UPDATE AVAILABLE with active
  waiver"; no waiver whose carrier is no longer deployed), `lint-go-vuln`,
  `lint-docker` (compose config across overlays).
- **Unit tests:** all of `test_pentest_alloy_socket_proxy_regression.py`,
  `test_monitoring_privileges.py`, `test_alloy_migration.py` stay green with the
  image swap (service name and mounts unchanged); update
  `test_reachability_checks.py` fixtures to the new image ref; new vendor
  integrity check reusing the Phase 873b vendored-artifact pattern.
- **Integration:** `deploy/docker/docker-compose.monitoring.yml` stack `up` —
  alloy discovery via `tcp://docker-socket-proxy:2375` yields container targets
  (`tests/integration/infra-monitoring/check_alloy_log_delivery.sh`);
  `docker-compose.test.yml` stack comes up on the new redis pin.
- **Behavioral parity:** one manual/API check that the self-built proxy enforces
  the same allowlist (non-whitelisted Docker API path rejected) as upstream.

## Acceptance criteria

- `make scan-images` exits 0: all 9 HIGH findings from 2026-12-24 closed; the
  only new waivers are the two dated entries in Scope-5 with `recheck_trigger`s.
- Waiver count strictly decreases (≥12 socket-proxy-carrier entries retired,
  plus 6 near-expiry pcre2/OpenSSL entries; ≤2 added).
- `make scan-first-party` green with `ja4proxy-socket-proxy:1.0.0` in the list;
  `check-image-versions` reports zero drift; Phase 827 audit green.
- No digest-pinned image in any Dockerfile/compose older than the current tag
  head at merge time (resolver diff applied wholesale).
- `make preflight` and `make lint-phases` exit 0; news fragment present; manifest
  updated.

## Out of scope

- **Redis 7 → 8.12 major upgrade** (needs its own compatibility phase: new
  commands/ACL semantics, data-dir format review). The 827 audit's "update
  available" for redis is satisfied for gate purposes by the re-pinned 7.4.12
  digest; the major bump is tracked as a follow-up.
- Playwright `v1.40.0-jammy` test image modernization (2023-era, test-only;
  carry to a tooling phase).
- Trivy 0.71.0 → 0.72+ upgrade (config-scan `rego` min-version WARN is cosmetic).
- Any change to socket-proxy allowlist policy (behavior must be parity-exact).
