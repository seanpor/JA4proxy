# Observability Pipeline, Health Probes, Metric Hygiene & Container Hardening

## Goal

Restore live `events:connection` emission, webhook delivery, and analytics finding ingestion; separate process liveness (`/livez`) from readiness (`/readyz`) while fixing HAProxy/Helm probes and eliminating `SCAN`/`KEYS` storms; make hot-path logging non-blocking with accurate metrics and clean Prometheus labels; align audit-log/snapshot/PCI-DSS schemas with Go's live output; and harden production containers, Go 1.27 seccomp, Redis ACLs/`volatile-lru` persistence, `docker-socket-proxy`, and Helm manifests. This phase directly enforces **Observable, Graceful Degradation** and **Security Boundary Integrity**.

---

## Junior Engineer Workflow & TDD Rules (Read Before Coding)

1. **Claim Lease:** Sync `main`, verify `git ls-remote --heads origin 'phase-882a*'`, push empty lease commit on `phase-882a-<slug>`, then flip `status: IN_PROGRESS` in `docs/phases/manifest.yaml` in your first real commit.
2. **Findings Register:** Register findings via `docker run --rm -v "$PWD":/src -w /src ja4proxy-tools python3 scripts/findings_register.py add ...` **before** editing code; complete the 5-point HIGH/CRITICAL Security-Fix Self-Review Checklist in PR descriptions.
3. **Strict TDD & Container-Strict Tooling:** Red-Green-Refactor; Go via `GOROOT=/snap/go/current /snap/go/current/bin/go`, Python via `make` / `ja4proxy-tools` container (zero host Python). Use `vi` for edits, add `docs/fragments/phase-882x-<slug>.md`, sign commits `Co-Authored-By: Gemini <noreply@google.com>`, and pass `make preflight`.

---

## Sub-Phase Decomposition

```mermaid
flowchart TD
    A["882a: Restore events:connection, Dispatcher.Run & FINDING_SCHEMA"] --> B["882b: Split /livez vs /readyz, Fix Probes & Health SCANs"]
    B --> C["882c: Async Hot-Path Logging & Metric/Label Hygiene"]
    C --> D["882d: Fix Audit Log WRONGTYPE, PackBuilder & SignalClassifier"]
    D --> E["882e: Distroless Nonroot, Seccomp, Redis ACL/LRU & Helm"]
```

---

## Sub-Phase 882a: Decouple `events:connection` Emission from `Dispatcher`, Wire `Dispatcher.Run` & Fix Analytics `FINDING_SCHEMA` (SMALL)

### Findings Closed & Invariant Impact
- **`[OBS-01]` (Critical)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Observable Graceful Degradation (zero silent telemetry blackout).

### Files & Symbols Touch List
- Modify: [events.go](../../../internal/server/events.go#L63) (`EmitConnectionEvent`)
- Modify: [server.go](../../../internal/server/server.go#L161-L189) (start `s.Dispatcher.Run(ctx)`)
- Modify: [delivery.go](../../../internal/webhook/delivery.go#L242-L255), [delivery.go](../../../internal/webhook/delivery.go#L371-L388)
- Modify: [output_writer.py](../../../src/analytics/output_writer.py#L55) (`FINDING_SCHEMA`)
- Modify: [partials.py](../../../management/api/routes/partials.py#L1283-L1340)
- Create: `internal/server/events_emission_test.go`

### Root Cause Walk-Through
1. `EmitConnectionEvent` (`events.go:63`) returns early whenever `s.Dispatcher == nil` — and `webhooks.enabled` defaults to `false`! Result: **0** events are written to Redis `events:connection` in default deployments, blinding Analytics, SSE Live Feed, Connections, and GDPR/PCI-DSS views.
2. Even when `webhooks.enabled: true`, `Dispatcher.Run` is never launched in `server.go`, exits permanently on the very first 200ms `redis.Nil` idle poll (`delivery.go:242-255`), and computes `X-JA4Proxy-Signature` over a different byte sequence than the HTTP body sent!
3. `src/analytics/output_writer.py:55` omits `"ja4_intelligence"` and `"distributed_client"` from `FINDING_SCHEMA`, silently dropping 100% of those findings.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
1. Create `internal/server/events_emission_test.go`:
   - `TestEmitConnectionEvent_WritesStreamWhenDispatcherNil`: configure `s.Dispatcher = nil`, call `EmitConnectionEvent`, assert entry appears in miniredis stream `events:connection` with `MAXLEN` cap.
   - `TestWebhookDispatcher_SurvivesRedisNilAndMatchesBodyHMAC`: run `Dispatcher.Run(ctx)` with empty stream for `500ms` (must **not** exit!), then push an event and verify `X-JA4Proxy-Signature` matches HMAC-SHA256 of the exact received HTTP body bytes.
2. Add pytest in `tests/unit/test_output_writer_schema.py` (or existing `output_writer` test file): assert `"ja4_intelligence"` and `"distributed_client"` pass `FINDING_SCHEMA` validation and render in `partials.py`.

#### Step 2 (GREEN — Code Fix Blueprint)
1. In `events.go:63`: always enqueue to `StreamEventWorker` (`XADD events:connection MAXLEN ~ <cap> ...`) when Redis event streaming is enabled, **regardless** of `s.Dispatcher != nil`. Only guard webhook fan-out on `s.Dispatcher != nil`.
2. In `server.go:161-189`: when `s.Dispatcher != nil`, launch `go s.Dispatcher.Run(ctx)` tied to the server shutdown context.
3. In `delivery.go:242-255`: replace `return` on `errors.Is(err, redis.Nil)` with `continue`. At lines 371–388, marshal payload JSON **once** to `bodyBytes := ...`, compute HMAC over `bodyBytes`, and send `bytes.NewReader(bodyBytes)` as the HTTP request body.
4. In `src/analytics/output_writer.py:55`: add `"ja4_intelligence"` and `"distributed_client"` schemas and confirm field names match `partials.py:1283-1340`.

#### Step 3 (REFACTOR — Fuzz & Docs)
- Run `FuzzComputeHMAC` and `FuzzWebhookEventDelivery` (`10s` each).
- Write `docs/fragments/phase-882a-events-webhooks-findings.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/server/... ./internal/webhook/...
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest tests/unit/ -k output_writer -v
```

### Junior-Engineer Pitfalls
- **JSON key ordering:** Computing HMAC before re-marshaling Go maps produces a different signature on every call because Go map iteration order is randomized. Always marshal **once** into `bodyBytes` and reuse that exact slice for both HMAC and HTTP body.

### Acceptance Criteria
- [ ] `events:connection` receives events with `webhooks.enabled: false` (`s.Dispatcher == nil`).
- [ ] `Dispatcher.Run` is started by `Server.Serve`, loops cleanly across `redis.Nil`, and signs exact HTTP payload bytes.
- [ ] `FINDING_SCHEMA` accepts `"ja4_intelligence"` and `"distributed_client"` findings without drops.

### Out of Scope
- Splitting `/livez` and `/readyz` (`882b`).

---

## Sub-Phase 882b: Liveness/Readiness Probe Split (`/livez` vs `/readyz`), Bounded `/health` & Metrics Middleware Order (SMALL)

### Findings Closed & Invariant Impact
- **`[STATE-06]` (High)**, **`[OBS-02]` (High)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Observable Graceful Degradation (no false `200 OK` when saturated/expired, no Redis-blip pod cascade restarts, no `SCAN`/`KEYS` DoS via health endpoints).

### Files & Symbols Touch List
- Modify: [health.go](../../../internal/server/health.go#L16-L214)
- Modify: [metrics_middleware.go](../../../internal/server/metrics_middleware.go#L16-L129)
- Modify: [server.go](../../../internal/server/server.go#L294-L298)
- Modify: [haproxy.cfg](../../../config/haproxy.cfg#L66-L76)
- Modify: [values.yaml](../../../deploy/charts/ja4proxy/values.yaml#L60-L76)
- Modify: [daemonset.yaml](../../../deploy/charts/ja4proxy/templates/daemonset.yaml)
- Modify: [health.py](../../../management/api/routes/health.py#L36-L55)

### Root Cause Walk-Through
1. `haproxy.cfg:66-76` checks `proxy:9090/health` expecting body `"healthy"`, while `ja4pd` binds `127.0.0.1:9090` (unreachable across containers!) and returns `"ok"` — keeping all backends permanently `DOWN`.
2. Helm `livenessProbe` points at Redis-dependent `/health`, causing Kubernetes to cascade-restart **all** proxy pods on a single transient Redis blip.
3. `/health/deep` runs full-DB `CountKeys("ban:*")` (`SCAN`) plus a **double** Prometheus `Gather()` on every poll and returns `200 OK` even when saturated or TLS cert is expired! Management `/api/v1/health` is unauthenticated and executes blocking `REDIS KEYS`.
4. `MetricsAuthMiddleware` wraps `MetricsRateLimitMiddleware`, letting an unauthenticated client flood exhaust the rate limiter and lock out authenticated Prometheus scrapes.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
1. In `internal/server/health_test.go` (or new `internal/server/probes_test.go`):
   - `TestLivez_IgnoresRedisOutage`: stop/break Redis -> `GET /livez` still returns `200`.
   - `TestReadyz_Returns503OnExpiredCertOrDrain`: simulate expired cert / draining -> `GET /readyz` returns `503`.
   - `TestHealthDeep_NoScanAndCachesResult`: poll `/health/deep` 5 times within 1s -> zero `SCAN` commands, `Gather()` called at most once.
   - `TestMetricsMiddleware_UnauthFloodDoesNotBlockAuthedScrape`: flood with bad bearer tokens -> valid bearer token scrape still returns `200`.
2. In `management/tests/test_health_no_keys.py`: assert `GET /api/v1/health` makes **0** `KEYS` calls.

#### Step 2 (GREEN — Code Fix Blueprint)
1. Add `/livez` (process alive only, zero Redis/external checks, always `200 {"status":"ok"}`) and `/readyz` (returns `200` when listening, not draining, cert valid, and core state initialized; returns `503` when draining or cert expired; reports Redis degraded clearly in JSON without flapping liveness).
2. Make metrics bind address configurable (`metrics.listen_addr`, defaulting to `127.0.0.1:9090` on bare-metal and `0.0.0.0:9090` inside isolated Docker/K8s pod network).
3. Update `config/haproxy.cfg:66-76` to `option httpchk GET /readyz` + `http-check expect status 200`.
4. Update Helm `values.yaml` & `daemonset.yaml`: `livenessProbe` -> `/livez`, `readinessProbe` -> `/readyz`.
5. In `/health/deep`, replace `CountKeys("ban:*")` with `O(1)` atomic counter / local ban map length, call `Gather()` at most once inside a `15s` TTL cache, and return `503` when saturated/expired.
6. In `management/api/routes/health.py`, replace `KEYS` with `INFO keyspace` / `DBSIZE` or `O(1)` counters (keep unauthenticated payload minimal: `{"status": "ok"}`, move detailed counts behind auth).
7. Swap middleware order in `server.go:294-298` so `MetricsRateLimitMiddleware` runs **inside** `MetricsAuthMiddleware` (rate-limit per valid/invalid path cleanly without letting unauth floods starve Prometheus!).

#### Step 3 (REFACTOR — Config Lint & Docs)
- Run `haproxy -c` in Docker and `helm lint` in Docker (`make lint-helm` if available).
- Write `docs/fragments/phase-882b-health-probes-split.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/server/...
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/ -k health -v
docker run --rm -v "$PWD":/src haproxy:2.8-alpine haproxy -c -f /src/config/haproxy.cfg
```

### Junior-Engineer Pitfalls
- **Do not** expose Prometheus `/metrics` unauthenticated when changing `metrics.listen_addr` to `0.0.0.0:9090` in Docker/K8s — confirm bearer token or NetworkPolicy restricts access to Prometheus + HAProxy (`/readyz` only).

### Acceptance Criteria
- [ ] `/livez` returns `200` even when Redis is unreachable; `/readyz` returns `503` on expired cert/drain.
- [ ] `haproxy.cfg` checks `GET /readyz` expecting status `200`; Helm uses `/livez` for liveness and `/readyz` for readiness.
- [ ] `/health/deep` and `/api/v1/health` execute zero `SCAN`/`KEYS` calls.
- [ ] Unauthenticated floods cannot block authenticated `/metrics` scrapes.

### Out of Scope
- Helm `redis.yaml` indentation and `networkpolicy.yaml` fixes (`882e`).

---

## Sub-Phase 882c: Async Hot-Path Logging, Cached Hostname, Parse/Blocklist Metrics & Bounded Prometheus Collectors (SMALL)

### Findings Closed & Invariant Impact
- **`[OBS-03]` (Medium — logging & parse/blocklist metrics)**, **`[OBS-04]` (Medium)**, **`[OBS-06]` (Low)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Accuracy Over Throughput (no hot-path stdout lock stall), Observable Graceful Degradation (no silent drops or dead collectors), Zero Unbounded Resource Growth (TSDB label explosion prevention).

### Files & Symbols Touch List
- Modify: [ecs_formatter.go](../../../internal/logging/ecs_formatter.go#L23-L70) (`severityMap`, cache `os.Hostname()`)
- Modify: [server.go](../../../internal/server/server.go#L572-L614) (async/buffered hot-path logging, parse error metric)
- Modify: [pipeline_helpers.go](../../../internal/server/pipeline_helpers.go#L246-L268) (`ClassifyConnError`)
- Modify: [blocklists.go](../../../internal/security/blocklists.go#L191-L195) (double duration, missing match metric)
- Modify: [agent.go](../../../internal/cluster/sync/agent.go#L177), [agent.go](../../../internal/cluster/sync/agent.go#L425) (whitelist `event.Op`)
- Modify: [metrics.go](../../../internal/metrics/metrics.go#L26-L32), [metrics.go](../../../internal/metrics/metrics.go#L56), [metrics.go](../../../internal/metrics/metrics.go#L108-L112), [metrics.go](../../../internal/metrics/metrics.go#L337-L350), [metrics.go](../../../internal/metrics/metrics.go#L558-L588)

### Root Cause Walk-Through
1. `ecs_formatter.go` calls `os.Hostname()` per log line while `HandleConn` writes synchronous mutex-locked `INFO` logs to `os.Stdout` for every allowed connection — stalling all goroutines if Docker/stdout pipe experiences backpressure.
2. `ParseClientHello` errors emit zero Prometheus metrics; `BlocklistManager.Check` double-counts `PipelineDurationSeconds` and omits `BlocklistMatchesTotal` on hard blocks.
3. `SyncAgent` puts unvalidated `event.Op` strings straight into Prometheus labels (TSDB memory blowup from compromised peer!), 7 registered collectors are never incremented, and `CardinalityGuard` is unused/poisonable.
4. `ClassifyConnError` omits `"client_read_post_proxy_hdr"` and `"backend_proxy_header"`; `severityMap` checks `"rate_limited"` instead of `"rate_limit"`.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
1. `TestECSFormatter_CachesHostnameAndRateLimitSeverity`: assert `severityMap` maps `"rate_limit"` accurately and hostname is fetched once (`sync.Once` / constructor).
2. `TestAsyncLogWriter_NeverBlocksWhenFull`: fill channel with blocked writer, emit 100 logs, assert returns immediately and `ja4proxy_log_dropped_total > 0`.
3. `TestSyncAgent_RejectsUnknownOpLabel`: pass `event.Op = "attacker_random_12345"` -> assert label bucket collapses to `"unknown"` (never creates arbitrary time series!).
4. `TestBlocklistManager_SingleDurationAndHardBlockMetric`: run hard block match -> assert `BlocklistMatchesTotal` increments and `PipelineDurationSeconds` is observed **once**.
5. `TestClassifyConnError_AllSourcesMapped`: verify `"client_read_post_proxy_hdr"` and `"backend_proxy_header"` return specific categories (not `"other"`).

#### Step 2 (GREEN — Code Fix Blueprint)
1. Cache `os.Hostname()` once at `ECSFormatter` init; map `"rate_limit"` (keeping alias `"rate_limited"` if any caller emits it).
2. Wrap `os.Stdout` in a bounded async buffered channel writer (`cap 4096`) whose `select/default` drop increments `metrics.LogDroppedTotal.Inc()`, and downgrade per-connection `allow` logs to `DEBUG` (or sampled).
3. Emit `metrics.TLSParseErrorsTotal.WithLabelValues(reason).Inc()` on `ParseClientHello` failure (using closed enum `reason` values: `"truncated"`, `"bad_version"`, `"bad_record_len"`, `"malformed_ext"`, `"other"`).
4. In `blocklists.go:191-195`: remove duplicate `PipelineDurationSeconds` observe and increment `BlocklistMatchesTotal` on hard blocks.
5. In `agent.go:177, 425`: pass `event.Op` through a closed switch (`"set"`, `"sadd"`, `"srem"`, `"zadd"`, `"del"`, else `"unknown"`).
6. Audit the 7 dead collectors in `metrics.go` — wire those that have natural emission sites or remove obsolete ones (updating `TestOpenMetricsExpositionStandards`!), and bound/cap `CardinalityGuard` entries cleanly.
7. Map `"client_read_post_proxy_hdr"` and `"backend_proxy_header"` in `ClassifyConnError`.

#### Step 3 (REFACTOR — Verification & Docs)
- Run `TestOpenMetricsExpositionStandards` in `./internal/metrics/...` and write `docs/fragments/phase-882c-logging-metrics-hygiene.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/logging/... ./internal/metrics/... ./internal/security/... ./internal/server/... ./internal/cluster/sync/...
```

### Junior-Engineer Pitfalls
- **Never** use raw user/attacker strings (`SNI`, `IP`, `JA4`, unvalidated `Op`, raw `err.Error()`) as Prometheus label values! Always map through a closed switch/enum.

### Acceptance Criteria
- [ ] `os.Hostname()` is cached once; blocked stdout never stalls `HandleConn` (drops increment `ja4proxy_log_dropped_total`).
- [ ] `ja4proxy_tls_parse_errors_total{reason}` and hard-block `BlocklistMatchesTotal` emit cleanly; `PipelineDurationSeconds` is not double-counted.
- [ ] `SyncAgent` collapses unknown `event.Op` values to `"unknown"`.
- [ ] `ClassifyConnError` and `severityMap` cover all missing keys; `TestOpenMetricsExpositionStandards` passes.

### Out of Scope
- `SensitiveFieldRedactor` wiring & IP/SNI pseudonymization (`883c`).

---

## Sub-Phase 882d: Audit-Log List vs Stream Fix, Compliance Pack/Snapshot/SignalClassifier Parity & `PageIterator` Fix (SMALL)

### Findings Closed & Invariant Impact
- **`[OBS-05]` (Medium)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Observable Graceful Degradation (accurate SOC dashboards & audit evidence exports).

### Files & Symbols Touch List
- Modify: [partials.py](../../../management/api/routes/partials.py#L394-L396), [partials.py](../../../management/api/routes/partials.py#L1029)
- Modify: [snapshots.py](../../../management/api/routes/snapshots.py#L94-L97)
- Modify: [pack_builder.py](../../../management/compliance/pack_builder.py#L175-L215), [pack_builder.py](../../../management/compliance/pack_builder.py#L414)
- Modify: [classifier.go](../../../internal/compliance/classifier.go#L20-L33), [classifier.go](../../../internal/compliance/classifier.go#L105)
- Modify: [pagination.go](../../../internal/compliance/pagination.go#L95-L102)

### Root Cause Walk-Through
1. `partials.py:394-396` calls `XREVRANGE` on `management:audit_log`, which is a Redis **LIST** (causing `WRONGTYPE` crashes!).
2. `partials.py:1029`, `snapshots.py:94-97`, and `pack_builder.py:175-215, 414` read legacy Python-proxy event field names (`action` vs `action_taken`, `score` vs `risk_score`, `ip` vs `client_ip`), producing 0 blocked events in PCI-DSS evidence packs, plus an index-0 early `return`/`break` in audit-log scanning.
3. `internal/compliance/classifier.go` lists 9/12 mismatched legacy signal names that never match Go pipeline emissions.
4. `internal/compliance/pagination.go:95-102` (`PageIterator`) truncates or loops infinitely on boundary cursors.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
1. Python pytest (`management/tests/test_obs_schema_parity.py`):
   - Populate `management:audit_log` via `LPUSH` (matching writer), call `partials.py` route -> must NOT raise `WRONGTYPE` and returns ordered entries.
   - Populate `events:connection` with canonical Go field names (`action_taken`, `risk_score`, `client_ip`) -> verify `partials.py`, `snapshots.py`, and `PciDssPackBuilder` return non-zero blocked counts and scan past index 0 of audit logs.
2. Go tests (`internal/compliance/`):
   - `TestSignalClassifier_MatchesRegistryNames`: assert every signal name in `classifier.go` matches live Go pipeline signal constants.
   - `TestPageIterator_TerminatesWithoutTruncation`: iterate across 3 exact-boundary pages and verify every item visited once with termination.

#### Step 2 (GREEN — Code Fix Blueprint)
1. Replace `xrevrange("management:audit_log", ...)` with `lrange("management:audit_log", 0, limit - 1)`.
2. Read canonical Go event fields (`data.get("action_taken") or data.get("action")`, `data.get("risk_score") or data.get("score")`, `data.get("client_ip") or data.get("ip")`) in `partials.py`, `snapshots.py`, and `pack_builder.py`, and fix the index-0 `return`/`break` bug (use `continue` on non-matching entries!).
3. Align all 12 signal names in `classifier.go` to the exact names emitted by `internal/security/*.go`.
4. Fix `PageIterator` cursor progression in `pagination.go:95-102` (stop when returned page is empty or next cursor equals current cursor).

#### Step 3 (REFACTOR — Verification & Docs)
- Run `make check-scores` if signal constants were referenced, and add `docs/fragments/phase-882d-audit-pack-schema-parity.md`.

### Verification Commands
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/ -k 'obs_schema or pack_builder or snapshot' -v
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/compliance/...
```

### Junior-Engineer Pitfalls
- Verify Redis stream field values arrive as `str` or `bytes` depending on `decode_responses=True`; reuse existing repo helper rather than assuming one type.

### Acceptance Criteria
- [ ] `management:audit_log` reads via `LRANGE` with zero `WRONGTYPE` errors.
- [ ] `PciDssPackBuilder`, `snapshots.py`, and `partials.py` handle Go `events:connection` field names and scan all audit-log indices.
- [ ] `SignalClassifier` matches all 12 live Go signal names.
- [ ] `PageIterator` visits every record exactly once and terminates on boundary pages.

### Out of Scope
- CSV formula-injection escaping (`883c`).

---

## Sub-Phase 882e: Production Container, Go 1.27 Seccomp, Redis ACL/`volatile-lru` & Helm Chart Hardening (SMALL)

### Findings Closed & Invariant Impact
- **`[SEC-08]` (High — infra portion)**, **`[STATE-02]` (Critical — ACL/mount/eviction portion)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Security Boundary Integrity (no BusyBox shell, no Docker secret leak, least privilege), State Consistency (never evict `config:dial` or `ja4:blacklist`!).

### Files & Symbols Touch List
- Modify: [Dockerfile.go-proxy](../../../deploy/docker/Dockerfile.go-proxy#L36)
- Modify: [proxy.json](../../../config/seccomp/proxy.json#L1-L115)
- Modify: [redis_acl.conf.template](../../../config/redis_acl.conf.template#L75-L82)
- Modify: [docker-compose.prod.yml](../../../deploy/docker/docker-compose.prod.yml#L108-L193)
- Modify: [docker-compose.monitoring.yml](../../../deploy/docker/docker-compose.monitoring.yml#L245-L355)
- Modify: [values.yaml](../../../deploy/charts/ja4proxy/values.yaml#L8)
- Modify: [redis.yaml](../../../deploy/charts/ja4proxy/templates/redis.yaml#L24)
- Modify: [networkpolicy.yaml](../../../deploy/charts/ja4proxy/templates/networkpolicy.yaml#L87-L94)

### Root Cause Walk-Through
1. `Dockerfile.go-proxy:36` ships `gcr.io/distroless/static:debug` (includes BusyBox shell!).
2. `config/seccomp/proxy.json` blocks syscalls required by Go 1.27 (`execve`, `clone3`, `rseq`, `sched_getaffinity`, `newfstatat`, `epoll_pwait2`, `splice`, `faccessat2`) with `EPERM`, preventing the proxy from starting under its own seccomp profile!
3. `redis_acl.conf.template` denies `management` (`+publish`, `&*`, `+info`) and `exporter` (`-@admin` placed *after* `+info`, wiping `+info`!).
4. `docker-compose.prod.yml` omits `/config/proxy.yml:ro` mount in `management`, runs Redis with **`allkeys-lru`** (allowing memory pressure to evict `config:dial` -> resets to `0`! — and `ja4:blacklist`!), and grants `CAP_DAC_OVERRIDE`.
5. `docker-compose.monitoring.yml` enables `CONTAINERS=1` on `docker-socket-proxy` (leaks all container env secrets!) and Prometheus `--web.enable-lifecycle`.
6. Helm chart has broken `redis.yaml` indentation, `networkpolicy.yaml` blocking external Redis egress, mutable `:latest` tag, and UID `10001` vs `1000` mismatch.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create/extend `tests/unit/test_prod_infra_hardening.py` validating static manifests:
1. Assert `Dockerfile.go-proxy` does not use `:debug` (uses `static-debian12:nonroot`).
2. Assert `config/seccomp/proxy.json` parses cleanly and includes `execve`, `clone3`, `rseq`, `sched_getaffinity`, `newfstatat`, `epoll_pwait2`, `splice`, `faccessat2`.
3. Assert `redis_acl.conf.template` gives `management` `+publish`, `&*`, `+info` and places `-@admin` *before* `+info` for `exporter`.
4. Assert `docker-compose.prod.yml` mounts `proxy.yml:ro` in `management`, uses `volatile-lru` + `appendonly yes` (never `allkeys-lru`), and omits `CAP_DAC_OVERRIDE`.
5. Assert `docker-compose.monitoring.yml` sets `CONTAINERS=0` (or documented read-only minimal need without env leak) and omits `--web.enable-lifecycle`.
6. Assert Helm chart lints cleanly with pinned image tag (no `:latest`), valid `redis.yaml` indentation, external-Redis egress rule in `networkpolicy.yaml`, and consistent nonroot UID (`65532` matching distroless `nonroot` or `1000` matching Dockerfile).

#### Step 2 (GREEN — Code Fix Blueprint)
1. Switch `Dockerfile.go-proxy:36` to pinned `gcr.io/distroless/static-debian12:nonroot@sha256:...` (verify digest in repo or resolve cleanly via `make update-docker` guidance).
2. Add missing Go 1.27 syscalls to `config/seccomp/proxy.json` (retain `SCMP_ACT_ERRNO` default-deny for everything else).
3. Fix `redis_acl.conf.template` ACL ordering and permissions (`management`: `+publish &* +info`; `exporter`: `-@admin +info`).
4. Update `docker-compose.prod.yml`: mount `../../config/proxy.yml:/config/proxy.yml:ro` into `management`, change Redis `--maxmemory-policy allkeys-lru` to `--maxmemory-policy volatile-lru --appendonly yes`, remove `CAP_DAC_OVERRIDE`.
5. Update `docker-compose.monitoring.yml`: set `CONTAINERS=0` on `docker-socket-proxy`, remove `--web.enable-lifecycle` from Prometheus command.
6. Fix Helm `values.yaml` (pinned tag, aligned `runAsUser`), `redis.yaml` indentation, and `networkpolicy.yaml` external-Redis egress CIDR option.

#### Step 3 (REFACTOR — Validation & Docs)
- Check YAML files for duplicate keys after editing (`grep -n 'cap_add\|command\|volumes' deploy/docker/docker-compose.prod.yml`).
- Run `make lint-helm` and `make lint-docker`.
- Write `docs/fragments/phase-882e-container-seccomp-redis-acl.md`.

### Verification Commands
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest tests/unit/test_prod_infra_hardening.py -v
docker run --rm -v "$PWD":/src alpine/helm:3.17.3 lint /src/deploy/charts/ja4proxy/
```

### Junior-Engineer Pitfalls
- **Redis ACL rule evaluation is left-to-right:** `-@admin +info` enables `INFO`, while `+info -@admin` disables it!
- **Never** leave `allkeys-lru` enabled on a Redis holding security policy (`config:dial`, `ja4:blacklist`, `ja4proxy:ban_cidrs`); `volatile-lru` only ever evicts keys with a TTL!
- End-to-end runtime verification of `seccomp/proxy.json` runs in `884c` (`test_prod_compose_boot.sh`).

### Acceptance Criteria
- [ ] `Dockerfile.go-proxy` uses `distroless/static-debian12:nonroot` (zero shell).
- [ ] `config/seccomp/proxy.json` allows Go 1.27 runtime syscalls while keeping default-deny.
- [ ] `redis_acl.conf.template` grants required `management` and `exporter` commands cleanly.
- [ ] Production Redis uses `volatile-lru` + `appendonly yes`; `CAP_DAC_OVERRIDE`, `CONTAINERS=1`, and `--web.enable-lifecycle` are removed.
- [ ] `helm lint deploy/charts/ja4proxy/` exits `0` with pinned tags and aligned UIDs.

### Out of Scope
- Automated Docker Compose production boot test script (`884c`).

---

## Files to Modify

| File | Sub-Phase | Action |
| :--- | :--- | :--- |
| `internal/server/events.go` | `882a` | Emit `events:connection` regardless of `s.Dispatcher` |
| `internal/server/server.go` | `882a`, `882b`, `882c` | Start `Dispatcher.Run`, swap middleware order, async logs, parse metric |
| `internal/webhook/delivery.go` | `882a` | Loop past `redis.Nil`, marshal once for HMAC + HTTP body |
| `src/analytics/output_writer.py` | `882a` | Add `ja4_intelligence` and `distributed_client` to `FINDING_SCHEMA` |
| `management/api/routes/partials.py` | `882a`, `882d` | Align findings schema, `LRANGE` audit log, Go event field names |
| `internal/server/health.go` | `882b` | Split `/livez` & `/readyz`, remove `SCAN`, cache `Gather()` |
| `internal/server/metrics_middleware.go` | `882b` | Auth-outside-ratelimit ordering safety |
| `config/haproxy.cfg` | `882b` | `httpchk GET /readyz` expecting `200` |
| `deploy/charts/ja4proxy/values.yaml` | `882b`, `882e` | `/livez` & `/readyz` probes, pinned tag, UID alignment |
| `deploy/charts/ja4proxy/templates/daemonset.yaml` | `882b` | Wire liveness/readiness paths |
| `management/api/routes/health.py` | `882b` | Eliminate blocking `KEYS` |
| `internal/logging/ecs_formatter.go` | `882c` | Cache `os.Hostname()`, fix `"rate_limit"` severity map |
| `internal/server/pipeline_helpers.go` | `882c` | Map missing `ClassifyConnError` sources |
| `internal/security/blocklists.go` | `882c` | Remove double duration observe; add hard-block match metric |
| `internal/cluster/sync/agent.go` | `882c` | Closed-enum whitelist for `event.Op` label |
| `internal/metrics/metrics.go` | `882c` | Audit/prune dead collectors, bound `CardinalityGuard`, add new counters |
| `management/api/routes/snapshots.py` | `882d` | Canonical Go event field names |
| `management/compliance/pack_builder.py` | `882d` | Go event field names & fix index-0 audit-log exit |
| `internal/compliance/classifier.go` | `882d` | Match all 12 live Go signal names |
| `internal/compliance/pagination.go` | `882d` | Fix `PageIterator` cursor advance |
| `deploy/docker/Dockerfile.go-proxy` | `882e` | Switch to `distroless/static-debian12:nonroot` |
| `config/seccomp/proxy.json` | `882e` | Add Go 1.27 syscalls |
| `config/redis_acl.conf.template` | `882e` | Fix `management` and `exporter` ACL order |
| `deploy/docker/docker-compose.prod.yml` | `882e` | Mount `proxy.yml:ro`, `volatile-lru` + AOF, drop `CAP_DAC_OVERRIDE` |
| `deploy/docker/docker-compose.monitoring.yml` | `882e` | `CONTAINERS=0`, remove `--web.enable-lifecycle` |
| `deploy/charts/ja4proxy/templates/redis.yaml` | `882e` | Fix YAML indentation |
| `deploy/charts/ja4proxy/templates/networkpolicy.yaml` | `882e` | Allow configured external-Redis egress |
