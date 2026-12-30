# Phase 875 Notes

## 875c — WIP pause point (2026-12-30)

Paused mid-implementation (GPU needed for other work). State below; resume
from "Next steps".

### Completed and build-verified (committed in the WIP checkpoint)
- `internal/security/cache.go` — epoch-fenced decision cache:
  - `epoch atomic.Uint64` field; map is now `map[policyCacheKey]cacheEntry`.
  - `Get`/`Set` take `policyCacheKey` with zero-value guards + copy-on-read
    (`cp := *e.res` in `Get`).
  - New: `Epoch()`, `Clear()` (wipe + atomic epoch bump under the write
    lock, returns new epoch), `SetIfEpoch()` (atomic fast-reject +
    authoritative epoch re-check under the write lock).
  - `policyCacheKey{Epoch, Tag, IP, JA4 uint64/string}` struct; 2-arg
    `decisionCacheKey(ip, ja4)` preserved (returns `policyCacheKey{IP, JA4}`,
    epoch 0 / tag 0) so existing call sites and the `unused` linter stay
    happy. 3-arg `NewDecisionCache` unchanged; `evictLocked` untouched.
- `internal/security/models.go` — `PipelineResult` gained `JA4X string`,
  `ASN uint32`, `ASNOrg string` (phase-875c immutability: async path writes
  these to the result, never to `conn`).

### Next steps (in order)
1. `internal/security/pipeline.go`:
   - `PipelineSnapshot`: add `cacheEpoch`, `policyEpoch`, `policyHash`,
     `tlsEnforcerHash`; `newSnapshotLocked` captures them (epoch via
     `p.cache.Epoch()`).
   - `workItem{conn, snap}` type; `workChan chan workItem` (construction in
     `NewPipeline`).
   - Reorder `process()` per PHASE_875.md :242–273: 5a hard blocks +
     unconditional SSLv3 (0x0300 on Effective OR LegacyTLSVersion, reason
     `"sslv3"`) → 5b policy Evaluate (terminal block/tarpit return bypassing
     queue & cache) → 5c single-eval CheckWithInfo (skip only if
     `policyBypassTLSEnforcer`) → Step 6 cache Get (skip when
     `policyAction=="allow"`/`"default_allow"` or `JA4==""`; key
     `policyCacheKey{snap.cacheEpoch, conn.policyMatchTag, ClientIP, JA4}`;
     hit = copy + overlay fresh 5b/5c telemetry + update Dial on copy) →
     Step 7 ban:{ip} + single blocklists.Check (hit → `SetIfEpoch` when
     `JA4!="" && policyAction!="allow"` → block) → Step 8 policy-allow
     uncached fast-path → Step 9 enqueue `workItem{conn, snap}`.
   - `processInternalWithSnapshot`: use `item.snap`; never re-call
     TLSEnforcer (consume `conn.tlsSignals`); append `conn.PolicySignals()`;
     move JA4X/ASN/ASNOrg writes off `conn` onto `PipelineResult`; cache via
     `SetIfEpoch(item.snap.cacheEpoch)` only when `JA4!=""`; call `OnScored`.
   - `runAsyncScoringLoop`: item-based, `SetIfEpoch` + `JA4!=""` guard in
     both drain and main loops; `cacheResult` routed through the epoch key.
   - `ReplaceConfig`: compute/preserve `policyEngine`/`policyEpoch`/
     `policyHash`/`tlsEnforcerHash`; `cache.Clear()` on change (feed-swap
     clear decision: do it inside ReplaceConfig, not via a BlocklistManager
     callback — OPEN, verify at resume).
2. `internal/server/server.go`: `reloadMu` serialising Reload with
   compile-before-mutate; `Serve` → `StartBackgroundWorkers(ctx)`; wire
   `OnScored` in `NewWithConfigPath` (reads `s.Cfg` under `s.Mu.RLock`,
   emits `EventPhaseFinal`); `HandleConn` emits `EventPhaseFinal` when
   `!result.Deferred`, `EventPhaseProvisional` when `Deferred`; GeoIP swap
   under `geoIPMu.Lock` + close old + rollback + cache clear;
   `require_geoip_for_country_rules` fail-closed.
3. `internal/server/events.go`: `EmitConnectionEvent` reads
   `result.JA4X/ASN/ASNOrg` instead of `connCtx.*`; keep server_test.go
   call sites (incl. nil connCtx/result) compiling.
4. Tests: update `TestPolicyWiringBypassTLSEnforcer` (re-base onto a
   non-SSLv3 enforcer violation — SSLv3 now blocks at 5a first); write the
   :335–338 test set (stale-worker resurrection, Step 6 shadow overlay,
   policy-allow + post-allow ban non-bypass, `bypass_tls_enforcer` sync+
   async, GeoIP fail-closed, concurrent `-race`); resolve immutability
   tension in `asn_provenance_test.go` / `pipeline_ja4x_*_test.go` (assert
   result fields, or dual-write — UNRESOLVED); verify `cache_test.go` and
   `pipeline_cache_isolation_test.go` compile with struct keys.
5. `make preflight` → commit → push (full hook, 10–20 min) → PR.

### Locked decisions
- SSLv3 is unconditional at Step 5a (before policy eval); `bypass_tls_enforcer`
  gates only Step 5c. Enforcer-level SSLv3 unit tests call `e.Check` directly
  and stay green.
- Cache TTL selection keeps the original `res.Action == "allow"` check only
  (`"default_allow"` never appears as a `res.Action` value).
- No `String()`/`itoa` on `policyCacheKey` (avoids `unused` noise).
- `health.go` needs no edit (already reports geoip `"missing"` under
  `geoIPMu.RLock`).
- Hard-block re-check at `processInternalWithSnapshot` stays (pure read,
  serves direct `processInternal` callers/tests).
- Manifest stays `IN_PROGRESS` until 875c/d/e complete; CHANGELOG fragment
  deferred to phase-875 close-out.