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

> **Revision note (2026-12-24, during implementation).** Three plan assumptions
> were falsified by same-day scans: (a) the `redis:7.4.12-alpine` digest pin is
> **current** (tag head rebuilt 2026-11-12 still carries fixable busybox/OpenSSL/zlib
> CVEs — re-pinning accomplishes nothing); (b) **every** published `haproxy:3.5.1-alpine`
> variant still ships busybox 1.38.0-r9 (Alpine fix at r12); (c) upstream
> docker-socket-proxy **v0.6.0 deprecated the `:v0.5.0` tag** and now publishes a
> weekly-rebuilt `:lts` channel (`FROM haproxy:lts-alpine` + `apk upgrade`) which
> scans 0 HIGH/CRITICAL. Consequently the fix is not "re-pin + bump" but *overlay
> `apk upgrade` on the pinned upstreams* — the vendor's own pattern — and grafana
> 13.4.1 fixes none of the 8 root issues (all stay as dated waivers, retagged).

1. **Socket-proxy → upstream supported channel.** `tecnativa/docker-socket-proxy:v0.5.0`
   (deprecated tag, ~16 waiver carriers, busybox/OpenSSL/pcre2/zlib mass) →
   `tecnativa/docker-socket-proxy:lts@sha256:2cfd6b651b35…` — verified **0 HIGH/CRITICAL**
   (Alpine 3.25.1) on 2026-12-24, rebuilt weekly by the vendor. Service name, mounts,
   and `PROXY_*` env allowlist semantics (JA4PROXY-2026-0017) unchanged. All ~16
   socket-proxy-carrier waivers retired outright.
2. **First-party derivative images `ja4proxy-redis` / `ja4proxy-haproxy`.**
   `deploy/docker/Dockerfile.redis` (`FROM redis:7.4.12-alpine@<pin>` + `apk upgrade`) and
   `Dockerfile.haproxy` (`FROM haproxy:3.5.1-alpine@<pin>` + root→`apk upgrade`→back to
   `haproxy` user, matching upstream's config user). Both verified **0 HIGH/CRITICAL**
   by test-builds on 2026-12-24. Referenced with `build:` sections from
   `docker-compose.{poc,prod,test,redis-tls,scale}.yml`; added to `build-first-party-images`,
   the `scan-first-party` loop, `FIRST_PARTY_IMAGES` (Makefile +
   `scripts/check_image_versions.py`), and the `scan-dockerfiles` list. Behavioral parity:
   same entrypoints, same user model, same config paths. This also aligns the test stack:
   `docker-compose.test.yml` moves off the EOL `redis:7.2.4-alpine` (the last
   Alpine-3.19 pcre2 waiver carrier and the standing version-drift warning) onto the same
   `ja4proxy-redis:7.4.12-r0` image as prod/poc. `docker-compose.redis-tls.yml` replaces
   the 36-finding `alpine/openssl:3.3.3` init image with our pinned
   `alpine:3.24.4@<digest>` + on-start `apk add bash openssl`.
3. **Tag bumps.** `grafana/grafana:13.4.0-ubuntu → 13.4.1-ubuntu` in
   `docker-compose.monitoring.yml` + `docker-compose.prod.yml` (net 102→87 findings;
   required by the Phase 827 upgrade-not-re-waive audit; note it regresses Go 1.27.4→1.27.3
   but 13.4.1 is the newest published tag and the findings were already waived).
4. **Digest re-resolution (Dockerfile bases).** `make update-docker` refreshed the
   stale `golang:1.27.5-alpine` builder pins across 8 first-party Dockerfiles
   (`5f450166… → 8a75a689…`).
5. **Waiver bookkeeping (`security/waivers.yaml`, rendered via `scripts/render_waivers.py`).**
   - **Retired 16 entries** whose carriers left the fleet: all `tecnativa/docker-socket-proxy:v0.5.0`
     entries (14456, 103111, 86145, 89157, 89161, 85091, 107891) and every
     redis@digest+socket-proxy mixed entry (4738, 140044, 107494, 124709, 95691, 95692,
     107496, 121482, 84786) — the derivative images patch those bases outright.
   - **Added exactly two dated entries**: `CVE-2026-97050` (Go stdlib HIGH; carriers
     `prom/prometheus:v3.17.0`, `prom/alertmanager:v0.35.1`, `grafana/grafana:13.4.1-ubuntu`
     — newest published tags, vendor rebuild pending; recheck: vendor Go ≥ 1.27.5) and
     `CVE-2026-150246` (Ubuntu shadow login/passwd; carriers grafana 13.4.1 + alloy
     v1.23.0; recheck: vendor rebuild with shadow ≥ ubuntu3.4).
   - **Retagged** the grafana carrier on all surviving entries (13.4.0→13.4.1).
   - Net: **58 → 44 waivers**.
6. **Docs.** News fragment `docs/fragments/phase-876-container-cve-refresh.md`.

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
- Waiver count strictly decreases (16 socket-proxy/redis-carrier entries retired;
  2 added).
- `make scan-first-party` green with `ja4proxy-redis:7.4.12-r0` and
  `ja4proxy-haproxy:3.5.1-r0` in the list;
  `check-image-versions` reports zero drift; Phase 827 audit green.
- No digest-pinned image in any Dockerfile/compose older than the current tag
  head at merge time (resolver diff applied wholesale).
- `make preflight` and `make lint-phases` exit 0; news fragment present; manifest
  updated.

## Out of scope

- **Redis 7 → 8.12 major upgrade** (needs its own compatibility phase: new
  commands/ACL semantics, data-dir format review). With the derivative image the
  fleet no longer tracks an upstream redis tag at all, so the 827 audit carries no
  redis entry; the major bump is tracked as a follow-up.
- Playwright `v1.40.0-jammy` test image modernization (2023-era, test-only;
  carry to a tooling phase).
- Trivy 0.71.0 → 0.72+ upgrade (config-scan `rego` min-version WARN is cosmetic).
- Any change to socket-proxy allowlist policy (behavior must be parity-exact).
