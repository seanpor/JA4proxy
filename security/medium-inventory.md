# MEDIUM vulnerability inventory (MEDIUM)

Recorded: 2026-12-24 — produced by `scripts/medium_inventory.py`. The numbers below are the script's output, not a hand-written summary.

## Headline

- **34** unwaived MEDIUM finding(s) across **18** surface(s)
- **18** of them have a **published fix** for the same package (16 have none published)
- **0** are on a surface that publishes a host port; **34** are on a surface that does not
- **1** on images this repository builds, **33** on third-party images

The decision this measurement informed, and the reasoning behind it, are recorded in `docs/phases/complete/PHASE_847e.md`.

## By kind — how a fix could arrive

| Kind | Findings | A fix arrives when… |
|------|----------|---------------------|
| Go (standard library or module) | 0 | the upstream project rebuilds its image with a newer Go toolchain |
| Python (a distribution we install) | 0 | we rebuild our own image |
| OS or base-image package | 34 | the upstream project rebuilds its image on a newer base |

## Reachability

- **33** of the 34 findings are inside third-party images, whose binaries and packages have **no static reachability signal available to us** — their source is not ours to analyse, and the operating-system packages in them are not linked against anything we can call.
- **1** are in images this repository builds.
- Nothing here is recorded as *unreachable*. A reachability claim without a check behind it is the one thing this programme is not allowed to make: Phase 847f is what turns a claim into an assertion, and until then the honest answer for every one of these findings is **unknown**.

## Per surface

| Surface | Scope | Exposure | Findings | With a published fix | Top packages |
|---------|-------|----------|----------|----------------------|--------------|
| `image:grafana/alloy` | third-party | no published host port | 16 | 9 | perl-base×6, libgnutls30t64×5, libc-bin×3 |
| `image:grafana/grafana` | third-party | no published host port | 17 | 9 | perl-base×6, libgnutls30t64×5, libc-bin×3 |
| `image:grafana/loki` | third-party | no published host port | 0 | 0 |  |
| `image:ja4proxy` | first-party | no published host port | 0 | 0 |  |
| `image:ja4proxy-analytics` | first-party | no published host port | 0 | 0 |  |
| `image:ja4proxy-haproxy` | first-party | published | 0 | 0 |  |
| `image:ja4proxy-management` | first-party | not deployed in compose | 1 | 0 | pillow×1 |
| `image:ja4proxy-mockbackend` | first-party | not deployed in compose | 0 | 0 |  |
| `image:ja4proxy-redis` | first-party | no published host port | 0 | 0 |  |
| `image:ja4proxy-tap` | first-party | no published host port | 0 | 0 |  |
| `image:ja4proxy-tarpit` | first-party | no published host port | 0 | 0 |  |
| `image:ja4proxy-test` | first-party | not deployed in compose | 0 | 0 |  |
| `image:ja4proxy-trafficgen` | first-party | not deployed in compose | 0 | 0 |  |
| `image:oliver006/redis_exporter` | third-party | no published host port | 0 | 0 |  |
| `image:prom/alertmanager` | third-party | no published host port | 0 | 0 |  |
| `image:prom/prometheus` | third-party | no published host port | 0 | 0 |  |
| `image:tecnativa/docker-socket-proxy` | third-party | no published host port | 0 | 0 |  |
| `pypi` | python | n/a | 0 | 0 |  |

## Notes

- **requirements.txt**: pip-audit reports no severity — its JSON carries id, aliases, fix_versions and description only. The existing gate therefore treats every pip-audit finding as gating (HIGH). There is no MEDIUM band to measure on this surface, and none is invented here.
