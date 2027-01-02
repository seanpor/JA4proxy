# Go Data-Plane Pipeline Wiring, Config Schema Alignment & Decision-Cache Security

## Goal

Restore the 14+ security subsystems silently disabled by truncated `BuildPipelineConfig` wiring and `config/proxy.yml` schema drift, enforce `cfg.Validate()` at startup, close the default-trusted `10.0.0.0/8` PROXY protocol spoofing bypass, and re-architect `DecisionCache` so 30-minute cached `allow` decisions can never bypass `ban:{ip}`, `BlocklistManager`, `RateLimiter`, `SNIAnalyzer`, or `BeaconingDetector`. This phase directly enforces **Accuracy Over Throughput** and **Observable, Graceful Degradation**.

> **Sequencing Note:** Coordinate `878a` and `878b` after `Phase 875` merges to `main`, because `Phase 875` also edits `internal/server/pipeline_helpers.go`, `internal/config/loader.go`, and `config/proxy.yml`.

---

## Junior Engineer Workflow & TDD Rules (Read Before Coding)

1. **Claim Lease:** Sync `main`, check `git ls-remote --heads origin 'phase-878a*'`, create `phase-878a-<slug>`, push empty lease commit, then mark `IN_PROGRESS` in `docs/phases/manifest.yaml` with your first real commit.
2. **Findings Register:** Log audit findings via `docker run --rm -v "$PWD":/src -w /src ja4proxy-tools python3 scripts/findings_register.py add ...` **before** landing fixes, and complete the 5-point HIGH/CRITICAL Security-Fix Self-Review Checklist in every PR.
3. **Strict TDD & Container-Strict Tooling:** Red-Green-Refactor; use `GOROOT=/snap/go/current /snap/go/current/bin/go` for Go and `make` / `ja4proxy-tools` Docker container for Python (never host Python). Use `vi` for edits, add `docs/fragments/phase-878x-<slug>.md` (never edit `CHANGELOG.md`), sign commits `Co-Authored-By: Gemini <noreply@google.com>`, and pass `make preflight`.

---

## Sub-Phase Decomposition

```mermaid
flowchart TD
    A["878a: Complete BuildPipelineConfig & Reflection Guard"] --> B["878b: Reconcile proxy.yml, GeoIP .mmdb, UnixSocket & Validate()"]
    B --> C["878c: Gate PROXY Protocol Trust & HAProxy send-proxy-v2"]
    C --> D["878d: Re-Architect DecisionCache Ordering & Enrichment Split"]
```

---

## Sub-Phase 878a: Complete `BuildPipelineConfig` Group 4–6 Wiring, `TCPAnalyzer` Hooks & Reflection Guard (SMALL)

### Findings Closed & Invariant Impact
- **`[SEC-01]` (Critical — wiring portion)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **`[TEST-01]` (Critical — reflection guard portion)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Accuracy Over Throughput (configured security modules must actually run), Observable Graceful Degradation.

### Files & Symbols Touch List
- Modify: [pipeline_helpers.go](../../../internal/server/pipeline_helpers.go#L50-L146), [pipeline_helpers.go](../../../internal/server/pipeline_helpers.go#L434-L462) (`BuildPipelineConfig`, `BuildBlocklistFeeds`, `BuildStaticAllowlist`)
- Modify: [server.go](../../../internal/server/server.go) (`HandleConn` hooks for `TCPAnalyzer`)
- Modify: [pipeline.go](../../../internal/security/pipeline.go#L269-L356) (`PipelineConfig`)
- Create: `internal/server/pipeline_wiring_test.go`

### Root Cause Walk-Through
`BuildPipelineConfig` (`pipeline_helpers.go:50-146`) only maps Groups 1–3 of `config.Config`, silently leaving `TLSEnforcer`, `SNIAnalyzer`, `RateLimiter` (`ByIP`/`ByJA4`/`ByIPJA4`), `TCPAnalyzer`, `ASNClassifier`, `DNSEnrichment`, `BlocklistFeeds`, `Beaconing`, `AbuseIPDB`, and `RDAP` at Go zero values. Even `BuildBlocklistFeeds` and `BuildStaticAllowlist` sit unused at lines 434–462! Additionally, `TCPAnalyzer`'s connection open/close/lifespan methods have zero production callers in `Server.HandleConn`.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/server/pipeline_wiring_test.go` with:
1. `TestBuildPipelineConfig_ZeroDroppedFields`: using Go `reflect`, populate **every** field of `config.Config` (recursively across nested structs for booleans=`true`, ints=`7`, strings=`"x"`, slices/maps non-empty) and call `BuildPipelineConfig(cfg)`. Iterate over every exported field of `security.PipelineConfig` and fail if any field remains zero unless explicitly listed in a documented, commented `intentionallyUnmappedFields` map!
2. `TestHandleConn_CallsTCPAnalyzerLifecycle`: attach a test `TCPAnalyzer` / Redis mock, run one TLS connection through `HandleConn`, and assert concurrent-connection open, lifespan recording, and close decrement all fired.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -v ./internal/server -run 'TestBuildPipelineConfig_ZeroDroppedFields|TestHandleConn_CallsTCPAnalyzerLifecycle'
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. In `BuildPipelineConfig` (`pipeline_helpers.go:50-146`):
   - Populate every Group 4–6 field: `TLSEnforcer`, `SNIAnalyzer`, `RateLimiter` (`ByIP`, `ByJA4`, `ByIPJA4`), `TCPAnalyzer`, `ASNClassifier`, `DNSEnrichment`, `BlocklistFeeds` (call `BuildBlocklistFeeds(cfg)`!), `StaticAllowlist` (call `BuildStaticAllowlist(cfg)`!), `Beaconing`, `AbuseIPDB`, and `RDAP`.
   - Keep `TestBuildPipelineConfig_ZeroDroppedFields` green — any field intentionally constructed separately (e.g. live `redis.Client` handle) gets a one-line comment explaining *where* it is wired.
2. In `Server.HandleConn`:
   - On entry (post-PROXY IP resolution): call `s.Pipeline.TCPAnalyzer().RecordOpen(clientIP)` (or equivalent existing method on `TCPAnalyzer`, checking exact signatures in `internal/security/tcp_analyzer.go:55-165`), `defer` `RecordClose(clientIP, time.Since(start))` so panics/early returns never leak concurrent counters!

#### Step 3 (REFACTOR — Verification & Docs)
- Run propagation grep for unused `Build*` helpers in `internal/server/pipeline_helpers.go`.
- Write `docs/fragments/phase-878a-pipeline-wiring.md` listing all 14+ newly active subsystems and warning operators to roll out with `monitor_mode.dial: 0` first to baseline newly active scores before raising the dial.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/server/... ./internal/security/...
```

### Junior-Engineer Pitfalls
- **Careful with live production impact:** Activating `TLSEnforcer`, `SNIAnalyzer`, `RateLimiter`, and `Blocklists` changes live scores immediately on instances with `dial > 0`. Keep `monitor_mode.dial: 0` documented in the SecOps upgrade note.
- Always pair `TCPAnalyzer` open with `defer` close on the exact same `clientIP` variable — do not mutate `clientIP` after calling `RecordOpen`.

### Acceptance Criteria
- [ ] `TestBuildPipelineConfig_ZeroDroppedFields` passes with zero silently dropped config fields.
- [ ] `BuildBlocklistFeeds` and `BuildStaticAllowlist` are called in production startup and reload paths.
- [ ] `TCPAnalyzer` open/close/lifespan hooks execute inside `HandleConn` with `defer` cleanup.
- [ ] `go test -race ./internal/server/... ./internal/security/...` exits `0`.

### Out of Scope
- Editing `config/proxy.yml` keys (handled in `878b`).

---

## Sub-Phase 878b: Reconcile `config/proxy.yml` & `loader.go` Schemas, GeoIP `.mmdb` Validation & Startup `cfg.Validate()` (SMALL)

### Findings Closed & Invariant Impact
- **`[SEC-01]` (Critical — schema & GeoIP portion)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **`[SEC-08]` (High — `UnixSocketPath` portion)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **`[TEST-01]` (Critical — uncalled `cfg.Validate()`)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Observable Graceful Degradation (fail fast on bad config, never silently ignore YAML typos or wrong GeoIP binary formats).

### Files & Symbols Touch List
- Modify: [loader.go](../../../internal/config/loader.go#L222-L508), [loader.go](../../../internal/config/loader.go#L1475), [loader.go](../../../internal/config/loader.go#L1966)
- Modify: [proxy.yml](../../../config/proxy.yml#L105-L156), [proxy.yml](../../../config/proxy.yml#L219), [proxy.yml](../../../config/proxy.yml#L513-L539)
- Modify: `cmd/ja4pd/main.go` (call `cfg.Validate()`)
- Modify: [client.go](../../../internal/redis/client.go) (support `UnixSocketPath`)
- Create: `internal/config/proxy_yml_parity_test.go`

### Root Cause Walk-Through
1. **Schema split-brain:** `config/proxy.yml` contains nested YAML keys and shapes that do not match `loader.go` structs (`rate_limiter`, `tcp_analyzer`, `beaconing_detector`, `rdap_enrichment`, `dns_enrichment`, `webhooks`). Because YAML unmarshaling silently ignores unknown fields by default, operators edit `proxy.yml` and assume controls are active while Go silently uses defaults.
2. **GeoIP format mismatch:** `proxy.yml` points to an IP2Location `.BIN` path, while Go opens it with `maxminddb` (expecting `.mmdb`). Failure leaves GeoIP silently empty.
3. **Uncalled `Config.Validate()`:** `loader.go:1966` defines `Config.Validate()`, yet `cmd/ja4pd/main.go` never invokes it at startup!
4. **Unplumbed `REDIS_UNIX_SOCKET_PATH`:** `RedisConfig` (`loader.go:1475`) lacks `UnixSocketPath`, preventing Unix-socket Redis deployments referenced in container hardening.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/config/proxy_yml_parity_test.go`:
1. `TestProxyYML_StrictKnownFields`: decode `config/proxy.yml` using `dec := yaml.NewDecoder(f); dec.KnownFields(true)` into `config.Config`. Fails immediately on every misspelled/split-brain key!
2. `TestRedisConfig_UnixSocketPath`: load YAML with `redis.unix_socket_path: "/run/redis/redis.sock"` (and env `REDIS_UNIX_SOCKET_PATH`) and verify `cfg.Redis.UnixSocketPath` is populated and `redis.New` configures `Network: "unix"`.
3. `TestGeoIP_RejectsIP2LocationBINMagic`: pass a dummy file lacking the MaxMind `\xab\xcd\xefMaxMind.com` footer/magic into GeoIP loader and assert explicit error + `ja4proxy_geoip_load_errors_total` increment.
4. `TestMainStartup_CallsConfigValidate`: test startup helper rejects an invalid `config.Config` with non-nil error.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -v ./internal/config -run 'TestProxyYML_StrictKnownFields|TestRedisConfig_UnixSocketPath|TestGeoIP_RejectsIP2LocationBINMagic'
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. Reconcile every key reported by `dec.KnownFields(true)` between `internal/config/loader.go` and `config/proxy.yml` (`rate_limiter`, `tcp_analyzer`, `beaconing_detector`, `rdap_enrichment`, `dns_enrichment`, `webhooks`). Prefer updating `loader.go` structs where `proxy.yml` matches documented operator schema; otherwise update `proxy.yml` and document the change in the changelog fragment.
2. Add `UnixSocketPath string` (`yaml:"unix_socket_path"`) to `RedisConfig`, expand `REDIS_UNIX_SOCKET_PATH` in env overrides, and in `internal/redis/client.go` set `opts.Network = "unix"; opts.Addr = cfg.UnixSocketPath` when non-empty.
3. Default `geoip.db_path` in `config/proxy.yml` to MaxMind `.mmdb` path (e.g. `GeoLite2-Country.mmdb`). In Go GeoIP loader, check file suffix & MaxMind marker (`\xab\xcd\xefMaxMind.com`), emit `ERROR` log (naming the exact mismatch: IP2Location `.BIN` is not readable by `maxminddb`), and increment `metrics.GeoIPLoadErrorsTotal.Inc()`.
4. Call `if err := cfg.Validate(); err != nil { log.Fatal(...) }` in `cmd/ja4pd/main.go` and reject invalid configs inside `Server.Reload()` (preserving the previous valid snapshot).

#### Step 3 (REFACTOR — Verification & SecOps Notes)
- Confirm `config/proxy.yml` still parses cleanly via `go test ./internal/config/...`.
- Document the `.mmdb` requirement and strict startup `Validate()` behavior in `docs/fragments/phase-878b-schema-validate.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/config/... ./internal/redis/... ./cmd/ja4pd/...
```

### Junior-Engineer Pitfalls
- Check **every** `config/*.yml` fixture in `tests/` and `internal/config/` after turning on strict validation so CI fixtures don't contain deprecated keys.
- Remember: Go's `expandEnvVars` (`loader.go:205-213`) already supports `${VAR}_FILE` fallback — do **not** break that behavior when adding `UnixSocketPath`.

### Acceptance Criteria
- [ ] `TestProxyYML_StrictKnownFields` exits `0` against shipped `config/proxy.yml`.
- [ ] `cmd/ja4pd/main.go` and `Server.Reload()` both call `cfg.Validate()`.
- [ ] Supplying an IP2Location `.BIN` file logs a clear `ERROR` and increments `ja4proxy_geoip_load_errors_total`.
- [ ] `REDIS_UNIX_SOCKET_PATH` configures `go-redis` with `Network: "unix"`.

### Out of Scope
- Changing `management/api/pubsub_signing.py` `_FILE` support (handled in `879b`).

---

## Sub-Phase 878c: Gate PROXY Protocol Trust on `upstream_trust.enabled` & Align HAProxy `send-proxy-v2` (SMALL)

### Findings Closed & Invariant Impact
- **`[SEC-02]` (Critical)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Accuracy Over Throughput (never attribute attacker-spoofed IPs to innocent victims), Security Boundary Integrity.

### Files & Symbols Touch List
- Modify: [server.go](../../../internal/server/server.go#L199), [server.go](../../../internal/server/server.go#L464-L500) (`HandleConn`)
- Modify: [proxy_protocol.go](../../../internal/proxy/proxy_protocol.go#L93-L109) (`IsTrustedProxySource`)
- Modify: [loader.go](../../../internal/config/loader.go) (`BuildTrustedCIDRs`)
- Modify: [proxy.yml](../../../config/proxy.yml#L36), [proxy.yml](../../../config/proxy.yml#L349-L367)
- Modify: [haproxy.cfg](../../../config/haproxy.cfg#L53-L73)
- Create: `internal/server/proxy_trust_test.go`

### Root Cause Walk-Through
`config/proxy.yml` ships `upstream_trust.enabled: false` alongside `trusted_upstream_sources.static_cidrs: ["10.0.0.0/8"]`. `HandleConn` ignores `upstream_trust.enabled` and unconditionally parses PROXY headers from any peer in `10.0.0.0/8` (never calling `proxy.IsTrustedProxySource`). Meanwhile `config/haproxy.cfg` forwards raw TCP without `send-proxy-v2`! Any pod/client inside `10.0.0.0/8` (e.g., Kubernetes `externalTrafficPolicy: Cluster` SNAT or Docker bridge) can forge `PROXY TCP4 127.0.0.1 ...` to bypass rate limits, bans, and allowlists — or frame arbitrary victim IPs.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/server/proxy_trust_test.go`:
1. `TestHandleConn_RejectsProxyHeaderWhenUpstreamTrustDisabled`: set `upstream_trust.enabled = false` and `trusted_upstream_sources.static_cidrs = ["10.0.0.0/8"]`. Connect from peer `10.1.2.3`, send `PROXY TCP4 127.0.0.1 10.0.0.1 12345 443\r\n` + ClientHello. Assert: (a) observed `ClientIP` is `10.1.2.3` (NOT `127.0.0.1`), and (b) `ja4proxy_proxy_protocol_untrusted_total` incremented (or connection rejected when `enforce_tls_record: true`).
2. `TestHandleConn_AcceptsProxyV2FromExplicitTrustedCIDR`: set `upstream_trust.enabled = true`, `static_cidrs = ["127.0.0.1/32"]`. Send valid PROXY v2 header from `127.0.0.1` carrying `203.0.113.42`. Assert `ClientIP == "203.0.113.42"`.
3. `TestHandleConn_RejectsProxyV2FromUntrustedPeer`: same config, peer `198.51.100.7`. Assert header is **not** trusted and counter increments.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -v ./internal/server -run TestHandleConn_.*Proxy
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. In `internal/config/loader.go`: update `BuildTrustedCIDRs` to return `nil` immediately when `!cfg.UpstreamTrust.Enabled`.
2. In `config/proxy.yml`: change default `trusted_upstream_sources.static_cidrs` to `[]` with a commented example (`# - "172.20.0.10/32"  # HAProxy container IP only`).
3. In `internal/server/server.go:464-500`: replace inline CIDR checks with `proxy.IsTrustedProxySource(remoteAddr, s.TrustedCIDRs)`. When a connection begins with `"PROXY "` (v1) or the 12-byte PROXY v2 magic signature from an **untrusted** peer, increment `metrics.ProxyProtocolUntrustedTotal.Inc()`, log at `WARN` (rate-limited), and do **not** strip/trust the header (treat as malformed non-TLS -> drop under `enforce_tls_record`).
4. In `config/haproxy.cfg:53-73`: append `send-proxy-v2` to backend `server` lines so HAProxy sends authentic client IPs over PROXY v2 (paired with a commented `docker-compose.prod.yml` note instructing operators to pin HAProxy's exact `/32` IP).

#### Step 3 (REFACTOR — Config Lint & Docs)
- Validate `haproxy.cfg` syntax in Docker:
  ```bash
  docker run --rm -v "$PWD":/src haproxy:2.8-alpine haproxy -c -f /src/config/haproxy.cfg
  ```
- Write `docs/fragments/phase-878c-proxy-trust.md` documenting exact zero-trust PROXY v2 cutover steps (enable `upstream_trust.enabled: true` + HAProxy `/32` CIDR before activating `send-proxy-v2`).

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/server/... ./internal/proxy/...
```

### Junior-Engineer Pitfalls
- **Never** trust `10.0.0.0/8` or `0.0.0.0/0` by default — always require explicit `/32` (or narrow LB subnet) opt-in.
- Check `metrics.ProxyProtocolUntrustedTotal` is registered inside `metrics.Collectors()` in `internal/metrics/metrics.go`.

### Acceptance Criteria
- [ ] `upstream_trust.enabled: false` ignores `static_cidrs` and never trusts PROXY v1/v2 headers.
- [ ] Untrusted peers sending PROXY v1/v2 headers increment `ja4proxy_proxy_protocol_untrusted_total`.
- [ ] `config/haproxy.cfg` passes `haproxy -c` with `send-proxy-v2` configured.
- [ ] Default `config/proxy.yml` has `static_cidrs: []`.

### Out of Scope
- HAProxy healthcheck path fixes (handled in `882b`).

---

## Sub-Phase 878d: Re-Architect `DecisionCache` Behind Live Ban/Blocklist & Stateful Per-Connection Evaluators (SMALL)

### Findings Closed & Invariant Impact
- **`[SEC-03]` (Critical)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Accuracy Over Throughput (bans, rate limits, DGA SNIs, and beacons must never be bypassed by stale cache hits).

### Files & Symbols Touch List
- Modify: [pipeline.go](../../../internal/security/pipeline.go#L904-L964), [pipeline.go](../../../internal/security/pipeline.go#L1765-L1776)
- Modify: [cache.go](../../../internal/security/cache.go#L50-L53), [cache.go](../../../internal/security/cache.go#L225-L230)
- Create: `internal/security/cache_ordering_test.go`

### Root Cause Walk-Through
In `Pipeline.process`, `DecisionCache` stores final `allow` verdicts keyed only by `(IP, JA4)` (without `SNI`!) for `defaultAllowTTL = 30 * time.Minute`, and is consulted at **Step 6** — *before* `ban:{ip}` (Step 7), `BlocklistManager`, `RateLimiter`, `SNIAnalyzer`, and `BeaconingDetector`. One benign ClientHello gives an attacker 30 minutes of total immunity: emergency operator bans fail to kick in, DGA/malicious SNIs on the same `(IP, JA4)` are never scored, and short-window C2 beaconing (e.g., 8 hits in 60s) never records hits 2–8!

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/security/cache_ordering_test.go`:
1. `TestDecisionCache_LiveBanOverridesWarmAllow`: send clean conn #1 (`allow`, warms cache), write `ban:{ip}` (or local ban cache entry), send conn #2 with identical `(IP, JA4, SNI)`. Assert conn #2 returns **`block` / `ban`** immediately (`0` lag).
2. `TestDecisionCache_SNIRotationStillScored`: send clean conn #1 with `SNI: "good.example"`, then conn #2 with identical `(IP, JA4)` and malicious `SNI: "evil\x00.example"` (or IP literal / DGA). Assert conn #2 emits the `SNIAnalyzer` signal (`malicious_sni` / `ip_literal_sni`).
3. `TestDecisionCache_BeaconingAndRateLimiterStillRunOnWarmCache`: send 10 identical `(IP, JA4, SNI)` connections within 5 seconds. Assert `RateLimiter` / `BeaconingDetector` observe **all 10** connections (not just #1!).

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -v ./internal/security -run TestDecisionCache_
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. **Reorder `Pipeline.process`:**
   - Move `ban:{ip}` lookup (served from in-memory local ban map once `879a` lands, Redis fallback until then) and `BlocklistManager.Check` **strictly before** any `DecisionCache.Get`.
   - Re-purpose `DecisionCache` to store **only slow external/static enrichment signals** (`ASN`, `DNS/FCrDNS`, `AbuseIPDB`, `RDAP`, and static TLS/JA4 signals) keyed by `(IP, JA4)` (or `(IP, JA4, SNI)` where SNI-dependent signals are cached — better: **never** cache `SNIAnalyzer` results inside `(IP, JA4)`).
   - **Always** execute fast in-memory per-connection evaluators on every connection: `SNIAnalyzer`, `RateLimiter`, `BeaconingDetector.MaybeRecord`, and `RiskScorer` + `ActionDecider(dial)`.
2. Lower default enrichment TTL from `30 * time.Minute` to `5 * time.Minute` (`defaultAllowTTL` renamed or bounded in `cache.go:50-53`), and expose `cache.DeleteByIP(ip string)` so `PubSubHandler` (`879b`) can purge cached state immediately on ban/unban.

#### Step 3 (REFACTOR — Performance Check & Docs)
- Run `BenchmarkPipeline_Score` to verify fast in-memory checks keep overhead well within latency SLOs.
- Document the cache-ordering invariant in `docs/fragments/phase-878d-decision-cache-security.md` and `internal/security/cache.go` doc comment.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/security/...
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzPipelineBypassesAndHardBlocks$' -fuzztime=10s ./internal/security/
```

### Junior-Engineer Pitfalls
- Check `internal/security/pipeline_test.go` for older unit tests expecting a full `DecisionCache` bypass of `RateLimiter` — update them only after confirming they were asserting the old vulnerable shortcut rather than an intended bypass (`allowlist` / `bypass_tls_enforcer`).
- Preserve `JA4` + `epoch` scoping on `SetIfEpoch` (introduced in `Phase 875`) so hot reloads never serve stale-policy signals.

### Acceptance Criteria
- [ ] `ban:{ip}` and `BlocklistManager` execute strictly ahead of `DecisionCache.Get`.
- [ ] `SNIAnalyzer`, `RateLimiter`, and `BeaconingDetector` observe 100% of non-bypassed connections even on warm cache hits.
- [ ] All 3 tests in `cache_ordering_test.go` pass under `-race`.
- [ ] `FuzzPipelineBypassesAndHardBlocks` exits `0`.

### Out of Scope
- Replacing synchronous Redis `ban:` GET with Pub/Sub local mirror (`879a` and `879b`).

---

## Files to Modify

| File | Sub-Phase | Action |
| :--- | :--- | :--- |
| `internal/server/pipeline_helpers.go` | `878a` | Wire all Group 4–6 configs, `BuildBlocklistFeeds`, `BuildStaticAllowlist` |
| `internal/server/server.go` | `878a`, `878c` | `TCPAnalyzer` lifecycle hooks; `IsTrustedProxySource` gating |
| `internal/security/pipeline.go` | `878a`, `878d` | `PipelineConfig` parity; move cache behind ban/blocklist & per-conn evaluators |
| `internal/server/pipeline_wiring_test.go` | `878a` | Create reflection wiring test & `TCPAnalyzer` lifecycle test |
| `internal/config/loader.go` | `878b`, `878c` | Reconcile YAML schema, add `UnixSocketPath`, gate `BuildTrustedCIDRs` |
| `config/proxy.yml` | `878b`, `878c` | Fix schema keys, `.mmdb` default, `static_cidrs: []` |
| `cmd/ja4pd/main.go` | `878b` | Call `cfg.Validate()` at startup |
| `internal/redis/client.go` | `878b` | Support `Network: "unix"` via `UnixSocketPath` |
| `internal/config/proxy_yml_parity_test.go` | `878b` | Create `KnownFields(true)`, Unix socket, and GeoIP magic tests |
| `internal/proxy/proxy_protocol.go` | `878c` | Reuse `IsTrustedProxySource` on untrusted PROXY preambles |
| `config/haproxy.cfg` | `878c` | Add `send-proxy-v2` to backend lines |
| `internal/server/proxy_trust_test.go` | `878c` | Create PROXY trust bypass & v2 acceptance tests |
| `internal/security/cache.go` | `878d` | Enrichment-only cache semantics, shorter TTL, `DeleteByIP` |
| `internal/security/cache_ordering_test.go` | `878d` | Create live-ban, SNI-rotation, and beacon/rate-limit tests |
