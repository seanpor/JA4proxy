<!--
title: Docker Image Inventory
audience: reference
last_reviewed: 2026-06-14
phase: 317
-->

# Docker Image Inventory

This document serves as the canonical registry of every Docker image used in the JA4Proxy project.

## Third-Party Images

| Image | Pinned Version | Used in | Last Reviewed | Notes |
|-------|----------------|---------|---------------|-------|
| `python:3.14.6-alpine3.24` | `3.14.6-alpine3.24@sha256:26730869004e2b9c4b9ad09cab8625e81d256d1ce97e72df5520e806b1709f92` | `src/analytics/Dockerfile`, `src/tarpit/Dockerfile`, `deploy/docker/Dockerfile.test`, `deploy/docker/Dockerfile.trafficgen`, `deploy/docker/Dockerfile.management` | 2026-07-22 | **Phase 317** hardened, digest-pinned, perl-free alpine base; **Phase 801** added `management` (was Debian `python:3.14-slim`, 41 HIGH/CRITICAL findings, 36 no-fix OS packages). All five scan **0 HIGH/CRITICAL** (`management` carries one dated `.trivyignore` residual, `CVE-2024-23342`/ecdsa, upstream won't-fix) |
| `redis:7.4.11-alpine` | `7.4.11-alpine@sha256:d9436322172a5b482c187bf1f363d3c4fea086fcca6b9c8a94de8f0f39ed3193` | `deploy/docker/docker-compose.prod.yml`, `deploy/docker/docker-compose.poc.yml` | 2026-12-09 | Lightweight official Redis (Phase 837: bumped from 7.4.9-alpine; digest synced 2026-12-09) |

| `haproxy:3.5-alpine` | `3.5.0-alpine` | `deploy/docker/docker-compose.prod.yml`, `deploy/docker/docker-compose.poc.yml`, `deploy/docker/docker-compose.scale.yml` | 2026-12-09 | Edge proxy/Load balancer (bumped from 3.4.7-alpine to clear CVE-2026-107494 and CVE-2026-124709) |

| `redis:7-alpine` | `7.2.4-alpine` | `deploy/docker/docker-compose.test.yml` | 2026-06-13 | Lightweight Redis for tests |
| `mcr.microsoft.com/playwright:v1.40.0-jammy` | `v1.40.0-jammy` | `deploy/docker/docker-compose.test.yml` | 2026-06-13 | E2E testing environment |
| `prom/prometheus` | `v3.17.0` | `deploy/docker/docker-compose.prod.yml`, `deploy/docker/docker-compose.monitoring.yml` | 2026-12-13 | Time-series metrics (bumped v3.15.1→v3.17.0, clearing CVE-2026-116591; scans 0 HIGH/CRITICAL/MEDIUM) |
| `prom/alertmanager` | `v0.35.1` | `deploy/docker/docker-compose.monitoring.yml` | 2026-12-13 | Alerting gateway (bumped v0.34.1→v0.35.1, clearing CVE-2026-116591 and 5 prior stdlib/grpc/x/net waivers) |
| `grafana/grafana` | `13.4.0-ubuntu` | `deploy/docker/docker-compose.prod.yml`, `deploy/docker/docker-compose.monitoring.yml` | 2026-12-09 | Visualisation dashboard (bumped from 13.2.4-ubuntu to clear CVE-2026-137181) |
| `oliver006/redis_exporter` | `v1.100.0` | `deploy/docker/docker-compose.prod.yml`, `deploy/docker/docker-compose.monitoring.yml` | 2026-12-13 | Redis metrics collector (bumped v1.95.0→v1.100.0, clearing CVE-2026-116591; scans 0 HIGH/CRITICAL/MEDIUM) |
| `grafana/alloy` | `v1.22.1@sha256:74a1164f67d9ca7aa08e2d83cbe757bfcc1347376f89b90ac41ab1b668881ee9` | `deploy/docker/docker-compose.prod.yml`, `deploy/docker/docker-compose.monitoring.yml` | 2026-12-13 | Telemetry & host/container metrics collector (bumped v1.21.2→v1.22.1, clearing CVE-2026-116591 and 10 prior waivers) |
| `grafana/loki` | `3.7.9` | `deploy/docker/docker-compose.prod.yml`, `deploy/docker/docker-compose.monitoring.yml` | 2026-12-09 | Log aggregation system |


## First-Party Images

<!-- BEGIN GENERATED: first-party-images -->

_17 first-party images. Generated from the Dockerfiles and compose files by `make sync` — do not edit this table by hand._

| Image | Dockerfile | Base |
|-------|------------|------|
| — | `Dockerfile.bandit` | `python:3.11-slim` |
| — | `Dockerfile.tools` | `python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e` |
| `ja4proxy-attacker:1.0.0` | `deploy/docker/Dockerfile.attacker` | `alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` |
| — | `deploy/docker/Dockerfile.cli` | `gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2` |
| `ja4proxy:2.0.0` | `deploy/docker/Dockerfile.go-proxy` | `gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2` |
| — | `deploy/docker/Dockerfile.go-proxy.foss` | `alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` |
| `ja4proxy-haproxy:3.5.1-r0` | `deploy/docker/Dockerfile.haproxy` | `haproxy:3.5.1-alpine@sha256:41d4b184a81d499ecd2fbb5cd3e268a7c93d7c0a4398c26133e1efada4766cd4` |
| `ja4proxy-tap:1.0.0` | `deploy/docker/Dockerfile.ja4-tap` | `alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` |
| `ja4proxy-logtide:1.0.0` | `deploy/docker/Dockerfile.logtide` | `gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2` |
| `ghcr.io/seanpor/ja4proxy-management:main` | `deploy/docker/Dockerfile.management` | `python:3.15.3-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1` |
| `ja4proxy-mockbackend:1.0.0` | `deploy/docker/Dockerfile.mockbackend` | `alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` |
| — | `deploy/docker/Dockerfile.opengrep` | `alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` |
| `ja4proxy-redis:7.4.12-r0` | `deploy/docker/Dockerfile.redis` | `redis:8.12.2-alpine@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2` |
| `ja4proxy-test:1.0.0` | `deploy/docker/Dockerfile.test` | `python:3.15.3-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1` |
| `ja4proxy-trafficgen:1.0.0` | `deploy/docker/Dockerfile.trafficgen` | `python:3.15.3-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1` |
| `ja4proxy-analytics:1.0.0` | `src/analytics/Dockerfile` | `python:3.15.3-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1` |
| — | `src/tarpit/Dockerfile` | `python:3.15.3-alpine3.24@sha256:8dd93c7c85ffa0a934cdbc771f47a0ed90866abb0a0a06ecc3a158764db1d9f1` |

<!-- END GENERATED: first-party-images -->

## Version Pinning Rules

| Tag style | Acceptable? | Notes |
|-----------|-------------|-------|
| `image:latest` | **No** | Unpredictable; breaks reproducibility |
| `image:7` (major only) | **No** | Too coarse; gets silent minor upgrades |
| `image:7.4` (major.minor) | Acceptable for low-risk monitoring images | Still gets patch upgrades |
| `image:7.4.0` (major.minor.patch) | **Preferred** | Fully deterministic |
| `image:7.4.0@sha256:abc` (digest-pinned) | Best | Recommended for production |
