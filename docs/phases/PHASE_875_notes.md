# Phase 875 Notes

## 875c — Pipeline Integration (implementation record)

Branch: `phase-875c-pipeline-integration`. Umbrella spec: `PHASE_875.md`
(flow :242–273, lifecycle :276–285, tests :335–338, acceptance :344–349).

### What landed

**`internal/security/cache.go`** — epoch-fenced decision cache:
- `epoch atomic.Uint64`; map keyed by `policyCacheKey{Epoch, Tag, IP, JA4}`.
- `Get`/`Set` take `policyCacheKey`; zero-value guards; **copy-on-read** in
  `Get` (`cp := *e.res`) — the shared-pointer `Dial` stamp race is gone.
- `Epoch()`, `Clear()` (wipe + epoch bump under one write-lock hold, returns
  new epoch), `SetIfEpoch(key, res, epoch)` (atomic fast-reject +
  authoritative re-check under the write lock).
- 2-arg `decisionCacheKey(ip, ja4)` preserved (returns epoch-0/tag-0 key) —
  existing call sites compile unchanged and it stays used in production
  (base key for Step 6/7 and async writes). 3-arg `NewDecisionCache` and
  `evictLocked` untouched. TTL selection still keys off `res.Action=="allow"`
  only (`"default_allow"` never appears as an Action value).

**`internal/security/models.go`** — `PipelineResult` gained `JA4X string`,
`ASN uint32`, `ASNOrg string`: the async path writes provenance to the
result, never to `conn`.

**`internal/security/pipeline.go`**:
- `PipelineSnapshot` carries `cacheEpoch`/`policyEpoch`/`policyHash`/
  `tlsEnforcerHash`; `newSnapshotLocked` captures them (epoch via
  `p.cache.Epoch()`), so `UpdateSets`/`UpdateJA4XSets`/`UpdateDynamicCIDRs`
  never drop the policy engine or the fence.
- `workItem{conn, snap}`; `workChan chan workItem`. Workers score against
  `item.snap` (never a freshly loaded snapshot) via `scoreWorkItem`; cache
  write is `SetIfEpoch(item.snap.cacheEpoch)` guarded by `JA4 != ""`.
- `process()` reordered to spec Steps 5a–9:
  - JA4X extraction moved to the **synchronous** path (before 5a) — the write
    happens-before the channel send and Process's return; the async worker
    and HandleConn only read it. (Resolves the immutability tension: JA4X
    tests asserting `conn.JA4X` after `Process` stay green; the async path
    never mutates conn.)
  - 5a: `checkHardBlocksWithSnapshot` now starts with **unconditional SSLv3**
    (`TLSVersion == 0x0300 || LegacyTLSVersion == 0x0300`, reason `"sslv3"`),
    before policy eval. `bypass_tls_enforcer` gates only 5c.
  - 5b: `Evaluate`; enforced terminal block/tarpit return immediately,
    **bypassing queue AND cache** (no `cacheResult` — 875b's caching of
    terminal verdicts removed per :249).
  - 5c: single-eval `CheckWithInfo`, skipped only on `policyBypassTLSEnforcer`;
    hard block cached via `cacheResultWithSnapshot`; signals stashed on
    `conn.tlsSignals` (worker consumes, never re-evaluates).
  - Step 6: cache `Get` skipped when `policyAction == "allow"` or `JA4 == ""`;
    key `{snap.cacheEpoch, conn.policyMatchTag, ClientIP, JA4}`. Hit: overlay
    fresh 5b/5c telemetry (`overlayFreshTelemetry` strips stale `policy:*` /
    `tls_version`/`tls_12`/`weak_cipher` entries, appends fresh), refresh
    `JA4X` from conn, refresh `Dial` on the private copy.
  - Step 7: ban:{ip} (+ circuit breaker) and the single `blocklists.Check`
    moved AFTER policy/cache; they always beat allow. Hits cached via
    `cacheResultWithSnapshot` (guards `JA4 != "" && policyAction != "allow"`).
  - Step 8: policy-allow fast-path, uncached (`policy:<rule>` /
    `policy:default_allow`).
  - Step 9: `workItem` enqueue / Sync direct call; saturation fail-open /
    fail-closed unchanged.
- `Process()` stamps `Dial` (unchanged) and now `JA4X` on early-return
  results (mirrors the Dial-stamp pattern; full-scoring result sets it
  explicitly).
- `processInternalWithSnapshot`: no conn mutation — ASN/ASNOrg/JA4X go to the
  final `PipelineResult`; hard-block re-check kept for direct
  `processInternal` callers.
- `ReplaceConfig`: content hashes (`configContentHash`, deterministic JSON +
  SHA-256) of `ConnectionPolicy` and built `TLSEnforcerConfig`; cache
  `Clear()` only when a hash changes (unchanged reloads keep warm entries);
  stores `policyEngine`/`policyEpoch`/`policyHash`/`tlsEnforcerHash`;
  compile-failure keeps old engine (fail-open, unchanged).
- `ClearDecisionCache()` exported for Server.Reload's GeoIP swap.
- Feed-swap fence: `BlocklistManager.SetOnFeedSwap` hook invoked after a
  successful `ReplaceFeed`; wired in `NewPipeline` and `ReplaceConfig` to
  `p.cache.Clear()` (PHASE_875.md :284/:308).

**`internal/server/server.go`**:
- `reloadMu sync.Mutex` serialises `Reload`; compile/validate
  (`config.Load` TLS-enforcer validation + `CompilePolicy` + GeoIP open +
  `checkGeoIPForCountryRules`) **before** any mutation — a failed reload
  leaves Pipeline/Cfg/GeoIP untouched (rollback).
- GeoIP swap under `geoIPMu.Lock` before `ReplaceConfig` (new country rules
  never evaluate against the old DB); old reader closed only after the swap;
  swap triggers `ClearDecisionCache`. Non-required open failure keeps the
  previous reader (fail-open, WARN).
- `require_geoip_for_country_rules` fail-closed at cold start
  (`NewWithConfigPath`, check moved before background goroutines so an abort
  leaks nothing; `rc.Close()` on abort) and at reload. Helpers:
  `policyUsesCountry` / `policyMatchUsesCountry` (AST walk incl. all/any/not;
  shadow/disabled rules and shadow mode exempt) / `checkGeoIPForCountryRules`.
- `Serve` starts `Pipeline.StartBackgroundWorkers(ctx)` (nil-guarded for
  minimal test servers) — production previously never started the scoring
  workers.
- `OnScored` wired in `NewWithConfigPath`: reads `s.Cfg` under `Mu.RLock`,
  emits `EventPhaseFinal`.
- `HandleConn`: `EventPhaseProvisional` iff `result.Deferred`, else
  `EventPhaseFinal`.

**`internal/server/events.go`** — `EmitConnectionEvent` reads
`result.ASN/ASNOrg/JA4X` (was `connCtx.*` — the race). Signature unchanged;
nil-guard call sites in server_test.go compile as-is. Policy-label ECS
fields remain 875d scope.

### Tests
- Updated: `cache_test.go` (struct keys), `pipeline_cache_isolation_test.go`
  (tag-aware keys, `waitForCache(policyCacheKey)`),
  `pipeline_saturation_hardblock_test.go` (`workItem` fill),
  `TestPolicyWiringTerminalBlock/TarpitUncached` (terminal verdicts bypass
  cache per :249), `TestPolicyWiringBypassTLSEnforcer` (re-based onto
  TLS 1.0 + BlockTLS10; third case pins SSLv3-at-5a beating the bypass),
  `TestPipeline_ProcessRecordsASNProvenanceOnResult` (asserts result fields).
- New `pipeline_875c_test.go`: stale-worker resurrection fence, Step 6
  overlay (no stale replay across SNIs, Dial copy, cached entry untouched),
  policy-allow + post-allow ban non-bypass, `bypass_tls_enforcer` async
  (allow fast-path / pipeline stash / control hard-block), ReplaceConfig
  hash-gated invalidation, feed-swap epoch bump, concurrent
  Process/UpdateSets/ReplaceConfig/Clear stress (`lockedRedis` double).
- New `geoip_country_rules_test.go`: `policyUsesCountry` table, cold-start
  fail-closed/opt-out/valid-MMDB/shadow, reload fail-closed + rollback +
  GeoIP swap-in/swap-out. Includes `writeTestMMDB` — a hand-built minimal
  valid MaxMind DB (the repo fixture is a 30-byte stub).
- New `server_875c_wiring_test.go`: `NewWithConfigPath` registers `OnScored`
  and the resulting `EventPhaseFinal` carries result provenance (ASN/ASNOrg/
  JA4X, not conn), `Serve` starts background workers so a Deferred Process
  reaches OnScored, and `HandleConn` emits Provisional for Deferred vs Final
  for a policy-terminal verdict (JA4PROXY-2026-0137/0139 regressions).
- `docs/security/findings.yaml`: JA4PROXY-2026-0137, -0138, -0139 set to
  `FIXED` with regression tests (closed_commit populated post-merge);
  `findings_register.py validate` OK.
- Verified green: full `go test ./...`, `go test -race` on security+server,
  `TestOpenMetricsExpositionStandards`, `TestDialZero_NonBlockingInvariantProof`,
  `TestProperty_HardBlockBannedIPInvariant`, `TestPolicyEvaluateZeroAlloc`
  (benchmarks: ~26 ns/op, 0 B/op, 0 allocs/op).

### Decisions / notes
- SSLv3 ordering (locked): spec :243–246 places it at 5a before policy eval;
  :179 confirms allow runs after the 5a drop. Enforcer-level SSLv3 unit
  tests call `e.Check` directly and stay green.
- Spec :255's `conn.tlsShadowEvent`: 875a implemented shadow as metric-only
  inside `CheckWithInfo` (no conn field); the single-eval stash guarantees
  the metric increments exactly once. Observable requirement satisfied.
- `policyHash`/`tlsEnforcerHash` are JSON+SHA-256 content hashes — pointers
  marshal by value, so equal configs hash equal (no address-dependent
  spurious clears). Marshal-error fallback forces a clear (safe direction).
- GeoIP reload with a non-required open failure keeps the old reader
  (fail-open: don't drop working country lookups on a transient file error).
- Manifest stays `IN_PROGRESS` until 875c/d/e complete; CHANGELOG fragment
  deferred to phase-875 close-out. `FuzzConnectionPolicyYAML` subsumed by
  `FuzzPolicyEngineEvaluate` (deliberate; note at close).