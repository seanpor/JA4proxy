<!--
title: "Declarative Connection Policy Engine & TLS Version Hardening"
audience: developers
last_reviewed: 2026-12-16
phase: 875
-->

# Declarative Connection Policy Engine & TLS Version Hardening

## Goal
1. Enable operators to enforce **"allow only TLS 1.3"** (and block legacy TLS versions, TLS 1.2-only clients, or malformed/non-TLS handshakes) directly via `config/proxy.yml` while fixing six latent ClientHello/reassembly/cache/GeoIP/worker defects discovered in the Go proxy hot path.
2. Introduce a general, lock-free, zero-allocation **Declarative Connection Policy Engine** (`connection_policy:`) so enterprise SecOps engineers can express composable L4/ClientHello `allow`, `block`, `tarpit`, `pipeline`-gate, and `score`/`flag` policies (matching TLS version, offered `supported_versions`, cipher suites, SNI, ALPN, JA4, post-PROXY source CIDR, and GeoIP country) with shadow-mode rollout, strict schema validation, epoch-isolated caching, full async/sync SIEM telemetry, and offline CLI simulation.

---

## Background & Latent Bugs Discovered

Currently, `config/proxy.yml` (`tls_enforcer:` lines 486–500) **cannot** block everything except TLS 1.3:
- `TLSEnforcerConfigYAML` (`internal/config/loader.go:738-743`) only binds `block_tls_10`, `block_tls_11`, `flag_tls_12` (adds `+10` risk score only; no hard-block option for TLS 1.2), and `block_weak_ciphers` (omitting `enabled`, `block_ssl3`, `score`, `weak_cipher_score`, and `weak_ciphers` present in `config/proxy.yml`).
- Furthermore, in `config/proxy.yml:504-555`, `tcp_analyzer:`, `mtls:`, and `asn_classifier:` are accidentally indented 2 spaces under `tls_enforcer:`.
- Inspecting the live codebase also uncovered six latent defects directly affecting TLS version enforcement, connection reassembly, caching, GeoIP, and async telemetry:

1. **RFC 8446 `TLSVersion` vs. `LegacyVersion` Bug (`internal/server/pipeline_helpers.go:349`):**
   - `PopulateTLSFingerprints` assigns `connCtx.TLSVersion = int(hello.LegacyVersion)`.
   - Per RFC 8446, every TLS 1.3 `ClientHello` sets `legacy_version = 0x0303` (TLS 1.2) and advertises `0x0304` (TLS 1.3) in extension `0x002b` (`hello.SupportedVersions`).
   - While `tlsparse.ComputeJA4` (`internal/tls/ja4.go:47-58`) computes `"t13"` from `hello.SupportedVersions`, `connCtx.TLSVersion` remains `0x0303`, causing:
     - `flag_tls_12: true` to falsely penalize legitimate TLS 1.3 browsers.
     - `CheckJA4TLSMismatch` (`internal/security/pipeline.go:914`, `internal/security/tls_enforcer.go:26-50`) to compare JA4 `"t13"` (`0x0304`) against `0x0303` and emit a spurious `+35` `ja4_tls_mismatch` score on non-bypassed TLS 1.3 traffic.
     - A client sending `legacy_version = 0x0303` with `supported_versions = [0x0301]` (TLS 1.0 only) to **bypass `block_tls_10: true`**.

2. **ClientHello Reassembly + PROXY Protocol Buffer Corruption (`internal/server/forward.go:119-130`, `internal/server/server.go:401-424, 493`):**
   - When `proxy_protocol: true`, `server.go:412,421` strips the PROXY v1/v2 header by advancing the slice (`data = data[hdrLen:]`), leaving stripped PROXY bytes in `buf[0:hdrLen]`.
   - If the `ClientHello` requires additional TCP reads in `ReassembleClientHello` (`forward.go:119-130`), `offset := len(data)` reads into `buf[offset:end]` and reassigns `data = buf[:offset+m]`, prepending `buf[0:hdrLen]` (the stripped PROXY header) back onto `data` and corrupting the `ClientHello` slice! Also `forward.go:102` returns early on `< 5`-byte `0x16` reads without waiting for the 5-byte TLS record header.

3. **Unparseable `0x16` `ClientHello` Fail-Open & Extension Anomaly Blind Spots (`internal/server/server.go:495-505`, `internal/tls/parser.go:217-308`, `ja4.go:47-58`):**
   - `parseErr` from `ParseClientHello` is silently ignored (`TLSVersion=0`, `JA4=""`), causing `TLSEnforcer.Check(0, nil)` to fail open.
   - `parseSNI` (`parser.go:252`) ignores `nameType != 0` and extra entries in `server_name_list`; `parseExtensions` does not track duplicate `0x0000`/`0x0010`/`0x002b` extensions; `parseSupportedVersions` does not flag empty/truncated/trailing-byte `0x002b` bodies; `ComputeJA4` uses raw `uint16` comparison (`0x7f1c > 0x0304`) rather than canonical TLS version precedence.

4. **GeoIP Lookup Skipped on Parse Failure (`internal/server/server.go:499-503`), Unpopulated `ClientAddr`, Hardcoded Health Status (`health.go:157`), and Unwired Async Workers (`pipeline.go:141`, `server.go:227-297`):**
   - `s.GeoIP.Country(connCtx.ParsedIP)` only executes inside `if parseErr == nil` (`connCtx.Country == ""` on non-TLS or unparsed `ClientHello`s).
   - `ConnectionContext.ClientAddr` (`netip.Addr`) is never populated in `server.go`.
   - `internal/server/health.go:157` hardcodes `geoIPStatus := "ok"` even when `geoIPPresent == false`.
   - `Pipeline.StartBackgroundWorkers(ctx)` and `Pipeline.OnScored` are never wired in `Server.Serve` / `NewWithConfigPath`, so async `workChan` scoring and `EventPhaseFinal` SIEM telemetry never run in `ja4pd`.

5. **DecisionCache Shared `*PipelineResult.Dial` Data Race & Stale Snapshot/Key Writes (`internal/security/pipeline.go:685-689, 1447-1458`):**
   - `Pipeline.Process` mutates `res.Dial` directly on the shared `*PipelineResult` pointer returned by `DecisionCache.Get`.
   - `runAsyncScoringLoop` reloads `p.snapshot.Load()` instead of the enqueue-time snapshot and calls `p.cache.Set` directly without `conn.JA4 != ""` or epoch guards.

6. **Concurrent `ConnectionContext` Mutation Across `workChan` (`internal/server/server.go:515-543`, `pipeline.go:858, 992`):**
   - `HandleConn` reads `connCtx.JA4X`/`ASN`/`ASNOrg` during logging and event emission after `Process()` enqueues `connCtx` on `workChan`, while the async worker mutates those same fields in `processInternalWithSnapshot`.

All applicable security/reliability bugs MUST be logged in `docs/security/findings.yaml` via `scripts/findings_register.py add` (and populated with `found_against.git_sha`) before fixes land in Sub-Phase `875a`/`875c`.

---

## Scope
1. **Sub-Phase 875a — Register Latent Findings, Fix TLS/PROXY/GeoIP Parsing & Harden `tls_enforcer`:**
   - Unindent `config/proxy.yml:504-555` (`tcp_analyzer`, `mtls`, `asn_classifier`) to column 0 (verifying `DefaultConfig()`/test parity) so strict `tls_enforcer:` key checking does not break `proxy.yml` startup.
   - Fix `PopulateTLSFingerprints` (RFC 8446 effective version, TLS 1.3 cipher verification, LegacyVersion cap, buffer detachment), `ReassembleClientHello` compaction & `<5`-byte read handling, non-breaking anomaly flags in `ParseClientHello` (preserving existing `err == nil` tests + `<= 8` alloc budget), GeoIP placement + `health.go:157`, and `ClientAddr.Unmap()`.
   - Add `min_tls_version`, `min_tls_version_mode` (`enforce` | `shadow`), `min_tls_version_acknowledged`, `version_match_mode` (`highest` | `strict_all`), `block_unparsed_tls`, and `enabled` (`*bool`, default `true`) to `tls_enforcer`.
2. **Sub-Phase 875b — Policy AST, Strict Validator, Compiler & Zero-Alloc Evaluator:**
   - Implement typed predicate AST, custom `UnmarshalYAML(*yaml.Node)` strict unknown-field and duplicate-key rejection, complexity/cardinality bounds, and lock-free `0 allocs/op` `PolicyEngine` in `internal/security/policy_engine.go`.
3. **Sub-Phase 875c — Pipeline Ordering, Cache Isolation, Async Workers/`OnScored`, GeoIP Safety & Atomic Reload:**
   - Wire `workItem{conn, snap}`, epoch-fenced `DecisionCache` (`SetIfEpoch` + immutable copy-on-read `Dial` + fresh shadow telemetry overlay), stateless pre-cache `PolicyEngine` + single-eval `TLSEnforcer`, `StartBackgroundWorkers(ctx)` + `OnScored` + `PipelineResult` `JA4X`/`ASN`/`ASNOrg` race fix, `geoIPMu` lock + cold-start/reload `require_geoip_for_country_rules` enforcement, and `reloadMu`.
4. **Sub-Phase 875d — Bounded Prometheus Metrics, Structured Logs & SIEM/ECS Telemetry:**
   - Add Prometheus collectors registered in `metrics.Collectors()` (passing `TestOpenMetricsExpositionStandards`) and SIEM log/ECS stream fields for sync, cached, and async `OnScored` paths.
5. **Sub-Phase 875e — CLI Validation/Simulation, Redis-Backed Management Visibility, Recipes & SecOps Docs:**
   - Add offline `ja4p conn-policy validate` and `ja4p conn-policy test`, publish active policy metadata under ACL-permitted `proxy:connection_policy:{node_id}` & `/health/deep` for Management API `GET /api/v1/connection-policy/info` (update `docs/reference/REDIS_SCHEMA.md`), add documented recipes to `config/proxy.yml`, and author `docs/security/CONNECTION_POLICY_GUIDE.md` + link from `docs/operations/OPERATIONS_GUIDE.md`.

---

## Architecture & Design Decisions

### 1. TLS Version Semantics, Anti-Bypass Rules & Parser Compatibility

#### Canonical Version Ordering (Draft / Bogus Version Safety)
Raw `uint16` comparison treats TLS 1.3 draft identifiers (`0x7f00`–`0x7fff`, e.g. `0x7f1c`) and bogus values (`0x0400`, `0xffff`) as `> 0x0304`. All TLS version comparisons in `internal/tls`, `internal/security/tls_enforcer.go`, and `internal/security/policy_engine.go` MUST use a closed canonical rank table:
- `0x0300` (`ssl3`) → rank `1`
- `0x0301` (`1.0`) → rank `2`
- `0x0302` (`1.1`) → rank `3`
- `0x0303` (`1.2`) → rank `4`
- `0x0304` (`1.3`) → rank `5`
- Any other value (GREASE `0x?a?a` filtered out, drafts `0x7f00`–`0x7fff`, `0x0000`, unknown `uint16`) → rank `0` (`unrecognized`).
- Unrecognized versions **never** satisfy `>=` checks and **never** pass `strict_all` or `supported_versions_only`.

#### Effective Version, RFC 8446 Cipher Binding & Non-Breaking Parser Anomaly Flags
To preserve 100% compatibility with existing parser/corpus/pentest tests (`adversarial_corpus_test.go`, `parser_test.go`, `pentest_sni_alpn_control_chars_test.go`, and `alloc_budget_test.go` `<= 8` allocs/run for `ParseClientHello` and `<= 5` for `ComputeJA4`) **while** blocking all bypass tricks:
- Keep `ParseClientHello` returning `info, nil` for duplicate extensions, zero-length ALPN entries, and SNI/ALPN containing control bytes/`\x00` (so `SNIAnalyzer`'s `malicious_sni` `+100` score and golden corpus tests never break).
- Track **zero-alloc stack boolean flags** directly on `ClientHelloInfo`:
  - `SupportedVersionsPresent bool`
  - `SupportedVersionsMalformed bool` (extension `0x002b` present with `len < 1`, `listLen < 2`, `listLen%2 != 0`, or `1+listLen != len(data)`)
  - `DuplicateSNI bool`, `DuplicateALPN bool`, `DuplicateSupportedVersions bool` (3 stack booleans in `parseExtensions` — zero map allocations!)
  - `SNIMalformed bool` (`nameType != 0`, `> 1` SNI entry, out-of-list bounds, or `\x00`/control bytes `< 0x20 || == 0x7f`)
  - `ALPNMalformed bool` (`nameLen == 0`, out-of-list bounds, or `\x00`/control bytes)
- `tlsparse.HasTLS13Cipher(ciphers []uint16) bool` checks whether ≥1 non-GREASE cipher suite has `(cs & 0xFF00) == 0x1300`.
- `tlsparse.EffectiveTLSVersion(hello *ClientHelloInfo) uint16`:
  1. `hasSuppVer := hello.SupportedVersionsPresent || len(hello.SupportedVersions) > 0` (supports direct struct callers and `ComputeJA4FromFields`!).
  2. If `hello.SupportedVersionsMalformed || hello.DuplicateSupportedVersions`: return `0` (cannot fall back to `LegacyVersion`; treated as unparsed/invalid TLS by `TLSEnforcer` and `PolicyEngine`!).
  3. If `hasSuppVer`: pick the highest-canonical-rank recognized version in non-GREASE `SupportedVersions`. If that yields `0x0304` (TLS 1.3) **but** `!HasTLS13Cipher(hello.CipherSuites)` (attacker spoofing TLS 1.3 `supported_versions` with TLS 1.2 ciphers so backend falls back to TLS 1.2 per RFC 8446 §4.1.2), cap to the highest non-GREASE `<= 0x0303` version present (or `0` if none). If `0x002b` contains only GREASE/draft/unrecognized versions, return `0`.
  4. If `!hasSuppVer`: fall back to `hello.LegacyVersion`, **capped at `0x0303`** (TLS 1.2) because RFC 8446 §4.2.1 forbids negotiating TLS 1.3 via `legacy_version = 0x0304` without `0x002b`.
- `tlsparse.ComputeJA4(hello)` MUST also use `hasSuppVer`, canonical rank ordering among recognized versions in `SupportedVersions` (falling back to raw `highest` only when zero recognized standard versions exist), and `LegacyVersion` capped at `0x0303` when `!hasSuppVer` — keeping `JA4` prefix and `EffectiveTLSVersion` synchronized on `[0x0304, 0x7f1c]` and `LegacyVersion = 0x0304` spoofs (`0 allocs` added).

#### Strict `strict_all` / `supported_versions_only` Semantics
- **"Allow only TLS 1.3 (browsers + scoring)" (`version_match_mode: "highest"` / `tls_version: ">=1.3"`):** Effective version rank `>= 5` (`0x0304`), no `0x002b` anomaly (`SupportedVersionsMalformed || DuplicateSupportedVersions` == false), AND ≥1 `0x13xx` TLS 1.3 cipher suite offered.
- **"Strict TLS 1.3-only (M2M, reject 1.2 fallback)" (`version_match_mode: "strict_all"` / `supported_versions_only: ["1.3"]`):** Requires `ClientHelloParsed == true`, `SupportedVersionsPresent == true` (or `len(SupportedVersions) > 0`), no `0x002b` anomaly, ≥1 non-GREASE entry in `0x002b`, every non-GREASE entry recognized and `>= 1.3` (`0x0304`), AND `HasTLS13Cipher == true`. When `min_tls_version` is `"1.2"` or lower with `version_match_mode: "strict_all"`, standard RFC 5246 TLS 1.2 clients without `0x002b` fall back to `[min(LegacyVersion, 0x0303)]`.

#### Buffer Lifetime & PROXY Strip Integrity
- Immediately after stripping a PROXY v1/v2 header in `internal/server/server.go:406-425`, compact remaining bytes back to `buf[0]` (`n := copy(buf, data); data = buf[:n]`).
- In `ReassembleClientHello` (`internal/server/forward.go`), preserve `clientConn != nil` guard (`reassemble_gaps_test.go`) and `maxReassemblyBytes` constant (`pentest_reassembly_cap_test.go`). If `len(data) >= 1 && data[0] == 0x16 && len(data) < 5`, read up to 5 bytes within the 200ms deadline; assert/compact `&data[0] == &buf[0]` before appending into `buf`; if fragment `header[0] != 0x16`, fail closed under `ProtocolLockdownEnabled()`. Re-verify `ProtocolLockdownEnabled()` (`data[0] != 0x16`) after post-PROXY reads/reassembly.
- In `PopulateTLSFingerprints`: deep-copy (`strings.Clone` / sanitized display copies + owned `[]uint16` and `[]int` slices) `SNI`, `ALPN`, every element of `ALPNProtocols`, `FilteredSupportedVersions`, `CipherSuites`, and `CipherList` before `BufferPool.Put(bp)` (`server.go:510`). Never store uncloned `hello.Raw`. Set `SNIValid` (`!(hello.SNIMalformed || hello.DuplicateSNI || hasControlOrNonASCIIOrEmptyLabel)`) and `ALPNValid` (`!(hello.ALPNMalformed || hello.DuplicateALPN)`). Notice: IP literals (`"192.0.2.1"`) and underscores remain intact for `SNIAnalyzer` (`ip_literal_sni` / `malicious_sni`); only TLS framing/duplicate/control/non-ASCII/`..` violations fail `PolicyEngine` SNI matching. Set `ClientAddr` from post-PROXY `ParsedIP`/`ClientIP` via `addr.Unmap().WithZone("")`.

#### `CheckJA4TLSMismatch` Contract
- Preserve `(*TLSEnforcer).CheckJA4TLSMismatch(ja4 string, actualTLSVersion uint16) *RiskSignal` and all tests in `internal/security/tls_mismatch_test.go`. Valid TLS 1.3 ClientHellos produce `t13` + `0x0304` (no false mismatch); forged `0x0304` without `0x13xx` cipher produces `t13` + `0x0303` (flagged `+35 ja4_tls_mismatch`).

---

### 2. Layer 1 Schema — `tls_enforcer` Hardening (`config/proxy.yml`)

```yaml
tls_enforcer:
  enabled: true                       # *bool (default: true when omitted)
  block_ssl3: true                    # Unconditionally enforced in Step 5a (no bypass)
  block_tls_10: true
  block_tls_11: true
  flag_tls_12: false
  block_weak_ciphers: false
  # New in Phase 875a:
  min_tls_version: "1.3"              # "", "1.0", "1.1", "1.2", "1.3". Shipped default "1.3" = accept TLS 1.3 only.
                                      # A customer who wants to also accept TLS 1.2 sets min_tls_version: "1.2" (one-line override).
  min_tls_version_mode: "enforce"     # "enforce" | "shadow"
  min_tls_version_acknowledged: true  # required true when min_tls_version in {"1.2","1.3"}, mode="enforce", and monitor_mode.dial==0.
                                      # Shipped default true so the TLS 1.3-only default is effective on first deploy.
                                      # If an operator sets this false with min in {"1.2","1.3"} + enforce + dial==0, the loader
                                      # demotes the mode to "shadow" with a startup WARN (fail-open; no load failure).
  version_match_mode: "highest"       # "highest" | "strict_all"
  block_unparsed_tls: null            # *bool; nil defaults to true when min_tls_version != "" && mode == "enforce", else false
```

- **Default Posture (TLS 1.3-only):** The shipped default accepts **TLS 1.3 only** (`min_tls_version: "1.3"`). Customers who need TLS 1.2 compatibility flip a single line (`min_tls_version: "1.2"`) — no other key changes, and `version_match_mode: "highest"` keeps the standard RFC 5246 no-`0x002b` path working via `[min(LegacyVersion, 0x0303)]`. Customers who want pure observability instead of blocking set `min_tls_version_mode: "shadow"`.

- **Pre-existing `config/proxy.yml:504-555` Fix:** Sub-Phase `875a` unindents `tcp_analyzer`, `mtls`, and `asn_classifier` to column 0 in `config/proxy.yml` (verifying `DefaultConfig()` parity and all config tests) before enabling strict `TLSEnforcerConfigYAML` key checking (`UnmarshalYAML(*yaml.Node)` accepting documented keys `enabled`, `block_ssl3`, `block_tls_10`, `block_tls_11`, `flag_tls_12`, `score`, `block_weak_ciphers`, `weak_cipher_score`, `weak_ciphers`, plus the new Phase 875a keys).
- **Dial=0 Lockout Safety:** Enabling `min_tls_version` (`"1.2"` or `"1.3"`) in `"enforce"` mode while `monitor_mode.dial == 0` requires `min_tls_version_acknowledged: true` at load/reload. The shipped default satisfies this (`acknowledged: true`), so the TLS 1.3-only posture is effective on first deploy. If an operator sets `acknowledged: false` under those conditions, the loader **demotes the mode to `"shadow"` with a startup WARN** (fail-open; never a hard load failure, never a silent lockout). Shadow impact is observable via `ja4proxy_tls_version_policy_events_total{version,mode="shadow",action="block"}`.
- **Single-Pass Evaluation & Weak-Cipher Fix:** Evaluate SSLv3 (`0x0300` in Step 5a), `block_unparsed_tls` (including `SupportedVersionsMalformed || DuplicateSupportedVersions`), `min_tls_version` (`highest` / `strict_all`), AND `block_weak_ciphers` in Step 5c **once** (`TLSEnforcer.CheckWithInfo(conn)`), without TLS 1.0/1.1 early-return skipping `min_tls_version` or `block_weak_ciphers`. Stash non-hard-block signals in `conn.tlsSignals` (just like `conn.blocklistSignals`) so Step 9 never double-evaluates `TLSEnforcer` or double-counts shadow metrics!

---

### 3. Layer 2 Schema — Declarative Connection Policy (`connection_policy:`)

Example — **"Allow only TLS 1.3 (browsers + scoring), drop everything else"**:

```yaml
connection_policy:
  enabled: true
  mode: enforce                       # enforce | shadow (start in shadow before cutover)
  default_action: block               # pipeline (default) | allow | block | tarpit
  default_deny_acknowledged: true     # required true when mode=enforce and default_action in {block,tarpit}
  require_geoip_for_country_rules: true # default true; blocks cold-start & reload if GeoIP DB missing
  rules:
    - name: allow-local-healthcheck
      match:
        cidr: ["127.0.0.1/32", "::1/128"]
      action: allow
      bypass_tls_enforcer: true

    - name: require-tls-13-for-pipeline
      match:
        all:
          - tls_parsed: true
          - tls_version: ">=1.3"
      action: pipeline                # passes TLS 1.3 into normal scoring, JA4/DGA/beaconing, and rate limits
```

*(Operators: prefer `:9090/health` for L7/Docker/K8s healthchecks; if LB probes hit `:8080`, add probe CIDRs, ensure `trusted_upstream_sources.static_cidrs` covers proxy/Docker bridge CIDRs, and note `security.enforce_tls_record: true` drops non-`0x16` packets before `PolicyEngine`.)*

#### Action Semantics, Shadow Mode & Validation Guardrails
- **Terminal Actions (stop rule evaluation on first enforced match):**
  - `block`: Immediate synchronous L4 rejection (`SetLinger(0)` RST), bypasses cache/queue/`dial=0`.
  - `tarpit`: Immediate synchronous tarpit verdict (`s.Tarpit`; docs advise reserving for targeted traffic to protect `tarpit.max_concurrent_connections`).
  - `allow`: Immediate pipeline allow (`Bypassed: true`, `BypassReason: "policy:" + rule.Name`). **Runs AFTER Step 5a incident hard blocks (`ja4_blacklist`, `ja4x_blacklist`, `country_blacklist`, `dynamic_cidr`, `SSLv3`), Step 5c `TLSEnforcer.CheckWithInfo` (unless `bypass_tls_enforcer: true`), AND Step 7 `ban:{ip}` / `blocklists` hard blocks.** `policy allow` **never** writes/reads `DecisionCache` (`Steps 6/8` skip caching for `allow`/`default_allow` so newly issued `ban:{ip}` or refreshed feeds take effect immediately on the very next connection!).
  - `pipeline`: Passes policy gate, propagates `bypass_tls_enforcer` (if true, skips Step 5c completely), and enters Step 6/7/9.
- **Non-Terminal Actions (`flag`, `score`) & Guardrails:**
  - `score` requires non-zero `score` in `[-100, 100]`; `flag` adds `score: 0`. Both record telemetry, append `RiskSignal{Name: "policy:" + rule.Name, Score: ..., Weight: 1.0}` to `conn.policySignals`, and continue to subsequent rules (`dial=0` non-blocking invariant preserved).
  - Cumulative negative `connection_policy` score contribution is clamped at `>= -50`; load/reload emits a `WARN` if a negative `score` rule matches only client-controlled bytes (`alpn`, `sni`, `tls_version`) without `cidr`/`ja4`.
  - `default_action: allow` sets `Bypassed: true, BypassReason: "policy:default_allow"`, emits a startup/reload & CLI `WARN` when `mode: enforce` (distinguishing bypass from `pipeline`), and skips `DecisionCache` so `ban:{ip}` / `blocklists` always apply.
- **Shadow Mode (`mode: shadow`):**
  - **Top-level `connection_policy.mode: shadow`:** Simulates rule evaluation for telemetry only and **short-circuits counterfactual simulation at the first matching terminal rule** (`allow`/`pipeline`/`block`/`tarpit`) so valid traffic never leaks into `default_action: block` shadow noise. `score`/`flag` rules in shadow mode NEVER mutate `conn.policySignals`. Connections flow cleanly to normal `TLSEnforcer` + pipeline.
  - **Per-rule `mode: shadow` (under top-level `mode: enforce`):** Emits shadow telemetry and continues (never mutates `conn.policySignals` or live verdict). Config validation **rejects** per-rule `mode: shadow` on `allow`/`pipeline` rules when `default_action` is `block` or `tarpit`.
- **Config Guardrails:**
  - Validation fails if `enabled: true`, `mode == "enforce"`, `default_action` in `{"block", "tarpit"}`, and `default_deny_acknowledged != true`.
  - Validation fails if `score`/`flag` rules exist under `mode: enforce` + `default_action: block|tarpit` with no terminal `allow`/`pipeline` rule.

#### Strict Typed Predicate Grammar (Bounded, Zero-ReDoS)
Only synchronously populated L4/ClientHello/GeoIP fields are permitted:

| Predicate Key | Type | Exact Semantics & Edge-Case Handling |
|---|---|---|
| `tls_parsed` | `bool` | Matches `conn.ClientHelloParsed` (`true` iff `ParseClientHello` succeeded without `0x002b` corruption) |
| `tls_version` | `string \| []string` | Canonical rank comparison (`<,<=,=,>=,>` + `ssl3,1.0,1.1,1.2,1.3`). `>=1.3` requires `EffectiveTLSVersion == 0x0304`, clean `0x002b`, and `HasTLS13Cipher` |
| `legacy_tls_version` | `string \| []string` | Canonical rank comparison on raw `ClientHello.LegacyVersion` |
| `supported_versions_has` | `[]string` | `true` iff `ClientHelloParsed`, clean `0x002b`, and any recognized non-GREASE version (or `<=0x0303`-capped `LegacyVersion` when `0x002b` absent) matches list |
| `supported_versions_only` | `[]string` | `true` iff `ClientHelloParsed`, `SupportedVersionsPresent`, clean `0x002b`, ≥1 non-GREASE version, every non-GREASE version is recognized and in list (if `"1.3"` only, requires `HasTLS13Cipher`) |
| `has_weak_cipher` | `bool` | Matches whether `conn.CipherSuites` contains any entry in `weakCipherSet` |
| `cipher_suites_has` | `[]string` (hex `0xHHHH`) | `true` iff `ClientHelloParsed` and any non-GREASE cipher in `CipherSuites` matches |
| `cipher_suites_only` | `[]string` (hex `0xHHHH`) | `true` iff `ClientHelloParsed`, ≥1 non-GREASE cipher exists, and every non-GREASE cipher matches |
| `sni_present` | `bool` | Matches `conn.SNIPresent` |
| `sni` | `string \| []string` | Zero-alloc ASCII lowercase exact match when `conn.SNIValid`, after stripping at most one trailing `.` (rejects control bytes/`\x00`/non-ASCII/`..`; config validates DNS/IDNA A-labels) |
| `sni_suffix` | `string \| []string` | Zero-alloc ASCII label-boundary suffix match when `conn.SNIValid` (`".example.com"` or `"example.com"` matches `"api.example.com"` & `"example.com"`, NEVER `"evilexample.com"`) |
| `alpn` | `string \| []string` | Exact match against `conn.ALPNProtocols` when `conn.ALPNValid` (docs warn per `JA4PROXY-2026-0004` against bare `alpn` allow rules) |
| `ja4` / `ja4_prefix` | `string \| []string` | Exact / prefix match on `conn.JA4` |
| `cidr` | `string \| []string` | `netip.Prefix` / single-IP checked against `ClientAddr.Unmap().WithZone("")`; rejects `::ffff:0:0/96` in config |
| `country_known` | `bool` | `true` iff GeoIP resolved a non-empty ISO-3166 alpha-2 code |
| `country` | `[]string` (alpha-2) | Zero-alloc ASCII uppercase match against `conn.Country` (`false` when empty). Validation rejects negated `country` (`not: { country: ... }`) unless `country_known: true` or explicit `allow_unknown_country: true` |
| `all` / `any` / `not` | list / list / object | Boolean combinators; sibling keys in a map are AND-ed |

**Strict Parsing, Bounds & Cardinality:**
- `ConnectionPolicyConfig`, `PolicyRuleConfig`, `PolicyMatchYAML`, and `TLSEnforcerConfigYAML` implement `UnmarshalYAML(value *yaml.Node)` rejecting unknown keys and duplicate YAML keys (checking root near-misses `connection_polcy`, `tls_enforser`).
- `enabled` on `PolicyRuleConfig` and `TLSEnforcerConfigYAML` uses `*bool` (default `true`).
- Bounds: max `256` rules, max AST nesting depth `4`, max `1024` AST nodes total, non-empty predicates/combinators, unique rule names matching `^[a-z0-9][a-z0-9_-]{0,63}$`.
- Full validation runs inside **both** `config.Load()` and `Config.Validate()`, ensuring `ja4pd` startup and `SIGHUP` reload always validate.

---

### 4. Pipeline Evaluation Order, Cache Isolation, Async Workers & Atomic Reload

Exact connection flow (consistent across Sync, Async, Cached, and Saturation paths):

```
TCP Accept
  │
  ▼
[Server Pre-Pipeline — internal/server/server.go & forward.go]
  1. PROXY v1/v2 strip (trusted CIDRs only) + smuggling check -> compact buf[0:]
  2. security.enforce_tls_record (drop non-0x16 immediately if enabled)
  3. ReassembleClientHello (<5B read loop + post-PROXY buf alignment; lockdown recheck)
     -> ParseClientHello (preserves err==nil tests + stack anomaly flags):
     └─ ok:  PopulateTLSFingerprints (ClientHelloParsed, EffectiveTLSVersion,
             HasTLS13Cipher, FilteredSupportedVersions, SNIValid/ALPNValid, deep copies)
     └─ err: ClientHelloParsed=false (TLSVersion=0, JA4="")
  4. Set ClientAddr = Unmap(ParsedIP) + LookupCountry(ParsedIP) ALWAYS under geoIPMu.RLock()
  │
  ▼
[Pipeline.process() — Synchronous Pre-Queue Path]
  5a. Stateless Incident Hard Blocks + Unconditional SSLv3:
      - checkHardBlocksWithSnapshot (ja4_blacklist, ja4x_blacklist, country_blacklist,
        dynamic_cidr reusing conn.ParsedIP)
      - Unconditional SSLv3 (0x0300) drop on Effective OR LegacyTLSVersion
  5b. Stateless Compiled PolicyEngine.Evaluate(conn) [immutable snapshot, 0 allocs/op]:
      - Populates inline PolicyTelemetry on conn (<=16 inline signals/shadows + overflowSignals slice if >16)
      - Enforced terminal `block` / `tarpit` -> return immediately (BYPASSES queue & cache)
      - Enforced `allow` / `pipeline` / `score` / `flag` -> sets policyAction, policyBypassTLSEnforcer,
        policyMatchTag (FNV-1a hash of matched enforced rules + action + bypass bit),
        policyEpoch, conn.policySignals synchronously BEFORE workChan
  5c. Stateless Single-Eval TLSEnforcer.CheckWithInfo(conn):
      - Skipped completely ONLY if Step 5b set policyBypassTLSEnforcer == true
      - Shadow min_tls_version increments metric & records conn.tlsShadowEvent
      - Enforced hard block returns `block` immediately; non-hard-block signals stashed on conn.tlsSignals
  6.  DecisionCache.Get (skipped if policyAction == "allow" / "default_allow" OR conn.JA4 == ""):
      - Key: policyCacheKey{epoch: snap.cacheEpoch, tag: conn.policyMatchTag, ip: ClientIP, ja4: JA4}
      - Hit: copy *PipelineResult, overlay FRESH Step 5b/5c shadow telemetry & policy rule labels
        from conn onto copy, then update Dial on copy (eliminating Dial data race!) -> return
  7.  [Cache Miss or policyAction allow/default_allow] Stateful Incident Hard Blocks (ALWAYS beat allow):
      - Redis ban:{ip} (+ circuit breaker)
      - Single TOCTOU-safe snap.blocklists.Check(conn.ParsedIP)
      - Hit -> SetIfEpoch (when conn.JA4 != "" && policyAction != "allow") -> return `block`
  8.  Enforced Policy `allow` / `default_action: allow` Fast-Path:
      - Returns `allow` (`Bypassed: true`, `BypassReason: "policy:<rule>"` or `"policy:default_allow"`),
        NOT cached so future ban:{ip} / feed updates apply immediately!
  9.  Async workChan enqueue workItem{conn, snap} (or processInternalWithSnapshot in Sync mode):
      - `processInternalWithSnapshot` uses item.snap, does NOT re-call TLSEnforcer (uses conn.tlsSignals),
        appends conn.policySignals, NEVER mutates conn fields (JA4X/ASN/ASNOrg written to PipelineResult!),
        caches stripped result via SetIfEpoch(item.snap.cacheEpoch) only when conn.JA4 != "",
        and calls OnScored(conn, result) for EventPhaseFinal SIEM emission!
```

#### Production Async Lifecycle, `GeoIP` Thread Safety & Hot Reload
- **Production Async Wiring:** `Server.Serve(ctx)` (`internal/server/server.go`) MUST start `s.Pipeline.StartBackgroundWorkers(ctx)` after `NewWithConfigPath` registers `s.Pipeline.OnScored`. Inside `OnScored`, read `s.Cfg` under `s.Mu.RLock()` and emit `EventPhaseFinal`. In `HandleConn`, emit `EventPhaseFinal` when `!result.Deferred` (cache hits, sync hard-blocks, `allow` fast-path) and `EventPhaseProvisional` ONLY when `result.Deferred == true`.
- **GeoIP Thread Safety (`geoIPMu`) & Cold-Start / Reload Fail-Closed:**
  - Guard `s.GeoIP` with `geoIPMu sync.RWMutex` (`LookupCountry` takes `RLock`; `Server.Reload()` takes `Lock` to swap & safely close old reader).
  - Both `server.NewWithConfigPath` (cold start) AND `Server.Reload()` MUST abort with an explicit error if any enabled enforced rule references `country`/`country_known` while `require_geoip_for_country_rules == true` and `s.GeoIP == nil` (failed/missing MMDB). Note prominently in SecOps docs that `config/proxy.yml:210` must point to a valid `.mmdb` mounted in `docker-compose.prod.yml` before enabling `country` rules!
  - Fix `internal/server/health.go:157` so `geoip.status` reports `"missing"` when `s.GeoIP == nil` (preserving `TestHealthDeep_HasGeoIPField_WhenLoaded`).
- **Atomic `Server.Reload()` (`SIGHUP`):**
  - Protected by `reloadMu sync.Mutex`. Compiles & validates `TLSEnforcer`, `ConnectionPolicy`, and `GeoIP` **before** mutating `s.Pipeline` or `s.Cfg`.
  - `Pipeline.ReplaceConfig` stores `policyEngine`, `policyEpoch`, `policyHash`, `tlsEnforcerHash` on `Pipeline` and propagates them inside `newSnapshotLocked` (so `UpdateSets`/`UpdateDynamicCIDRs` never drop `policyEngine`).
  - Whenever `policyHash`, `tlsEnforcerHash`, `s.GeoIP`, or a `FeedDownloader` bypass-block feed swaps, `p.cache.Clear()` wipes stale entries, atomically increments `cache.epoch`, and returns the new `epoch uint64` (captured via `p.cache.Epoch()` inside `newSnapshotLocked`), blocking stale `workChan` `SetIfEpoch` resurrections.
  - Updates `PolicyRulesActive` across all 3 modes (`"enforce"`, `"shadow"`, `"disabled"`) using `.Set(...)` without `.Reset()`, and writes live policy status JSON to ACL-permitted Redis key **`proxy:connection_policy:{node_id}`** (90s TTL, refreshed in heartbeat + reload) and `/health/deep`.

---

## Sub-Phase Implementation Plan

### Sub-Phase `875a` — Register Latent Findings, Fix `proxy.yml` Indentation, TLS/PROXY/GeoIP & Harden `tls_enforcer`
- Register findings in `docs/security/findings.yaml` via `scripts/findings_register.py add` (populate `found_against.git_sha` immediately so `validate` exits 0).
- **Files:**
  - `config/proxy.yml` (fix accidental 2-space indentation of `tcp_analyzer`, `mtls`, `asn_classifier` at lines 504–555; verify `DefaultConfig()` parity).
  - `internal/tls/{hello_info.go,parser.go,ja4.go}` (stack anomaly booleans preserving `err == nil` test compatibility & alloc budget, `EffectiveTLSVersion`, `FilteredSupportedVersions`, `HasTLS13Cipher`, canonical rank in `ComputeJA4` + `ParseTLSVersionName`).
  - `internal/security/{models.go,tls_enforcer.go,pipeline.go}` (add `CipherSuites []uint16`, `ClientHelloParsed`, `LegacyTLSVersion`, `SupportedVersions`, `SNIPresent`, `SNIValid`, `ALPNProtocols`, `ALPNValid`, `tlsSignals`, inline telemetry/policy structs; SSLv3 Step 5a; immutable `Dial` copy-on-read; `min_tls_version`, `min_tls_version_mode`, `min_tls_version_acknowledged`, `version_match_mode`, `block_unparsed_tls`, `Enabled *bool`, `CheckWithInfo`, weak-cipher early-return fix).
  - `internal/server/{server.go,forward.go,pipeline_helpers.go,health.go}` (PROXY strip buffer compaction, `ReassembleClientHello` `<5B` read & non-`0x16` lockdown retaining `clientConn != nil` and `maxReassemblyBytes`, deep-copied `PopulateTLSFingerprints`, `geoIPMu` + `LookupCountry` + `ClientAddr.Unmap()`, fix `health.go:157`).
  - `internal/config/loader.go` (strict `TLSEnforcerConfigYAML` `UnmarshalYAML(*yaml.Node)` + load-time validation).

### Sub-Phase `875b` — Policy AST, Strict Validator, Compiler & Zero-Alloc Evaluator
- **Files:**
  - `internal/config/loader.go` (`ConnectionPolicyConfig`, `PolicyRuleConfig`, `PolicyMatchYAML`, strict `UnmarshalYAML(*yaml.Node)`, near-miss root key warnings, `Config.Validate()` + `Load()` validation, `default_action: allow` `WARN`).
  - `internal/security/policy_engine.go` (`CompilePolicy`, `netip.Prefix` slices, ASCII zero-alloc helpers, inline `[16]` + `overflowSignals` spill safety, `Evaluate(conn *ConnectionContext) PolicyDecision`).

### Sub-Phase `875c` — Pipeline Integration, Epoch-Fenced Cache, `StartBackgroundWorkers`/`OnScored` & Atomic Reload
- **Files:**
  - `internal/security/cache.go` (`Clear()`, `Epoch()`, `SetIfEpoch()`, zero-alloc `policyCacheKey` struct alongside preserved 2-arg `decisionCacheKey(ip, ja4)`).
  - `internal/security/pipeline.go` (`workItem{conn, snap}`, `newSnapshotLocked` preservation, `cacheResultWithSnapshot` in `runAsyncScoringLoop`, Step 5a–9 flow, `PipelineResult` `JA4X`/`ASN`/`ASNOrg` immutability fix, single-eval `tlsSignals` stash, `FeedDownloader.ReplaceFeed` cache clear).
  - `internal/server/server.go` (`reloadMu`, `Serve` calling `StartBackgroundWorkers(ctx)`, `OnScored` wiring, cold-start & reload `require_geoip_for_country_rules` + `geoIPMu` + cache clear).

### Sub-Phase `875d` — Prometheus Metrics, Structured Logs & SIEM/ECS Telemetry
- **Files:**
  - `internal/metrics/metrics.go` (`PolicyRuleMatchesTotal` `ja4proxy_policy_rule_matches_total{rule,action,mode}`, `PolicyEvalDurationSeconds` `ja4proxy_policy_eval_duration_seconds`, `PolicyRulesActive` `ja4proxy_policy_rules_active{mode}`, `TLSVersPolicyEventsTotal` `ja4proxy_tls_version_policy_events_total{version,mode,action}`; all registered in `Collectors()`).
  - `internal/server/{server.go,events.go}` (emit `policy_rule`, `policy_action`, `policy_mode`, `policy_shadow_rule`, `policy_shadow_action`, `policy_shadow_rules`, and `EventPhaseProvisional` vs `EventPhaseFinal`).

### Sub-Phase `875e` — CLI Tooling, Redis-Backed Management API, `config/proxy.yml` Recipes & SecOps Docs
- **Files:**
  - `cmd/ja4p/main.go`, `internal/cli/commands/conn_policy.go` (`ja4p conn-policy validate [--allow-unset-env]` + `ja4p conn-policy test` simulating Layer 1 + Layer 2 + `--ignore-disabled`; existing `ja4p management policy` untouched).
  - `config/proxy.yml` (add documented `min_tls_version` fields under `tls_enforcer:` + root-column-0 commented `connection_policy:` TLS 1.3 recipes) and `docs/reference/REDIS_SCHEMA.md` (`proxy:connection_policy:{node_id}`).
  - `internal/server/{server.go,health.go}` + `management/api/routes/connection_policy.py` (publish live node metadata to ACL-permitted `proxy:connection_policy:{node_id}` + `/health/deep`; add `GET /api/v1/connection-policy/info` reading Redis node keys under `Role.auditor`).
  - `docs/security/CONNECTION_POLICY_GUIDE.md` + link from `docs/operations/OPERATIONS_GUIDE.md` (TLS 1.3 `highest` vs `strict_all`, shadow rollout, GeoIP `.mmdb` / prod mount caveat, healthcheck CIDRs, RiskScore drift alerts, and lockout recovery).

---

## Test Strategy (TDD)

1. **Regression, Protocol & Parser Tests (`875a`):**
   - Existing tests verified green: `adversarial_corpus_test.go`, `parser_test.go`, `pentest_sni_alpn_control_chars_test.go`, `ja4_fp_corpus_test.go` (`TestJA4_FPCorpus_NoRegression`), `fixture_replay_test.go` (`TestFixtureReplay_StableDecisions`), `alloc_budget_test.go`, `reassemble_gaps_test.go`, `pentest_reassembly_cap_test.go`, `health_test.go`.
   - New regressions: RFC 8446 ClientHello sets `TLSVersion == 0x0304` (0 `ja4_tls_mismatch`, 0 `flag_tls_12`), `legacy_version=0x0304` without `0x002b`, `[0x7f1c]` draft version, `[0x0304]` with zero `0x13xx` TLS 1.3 ciphers, duplicate `0x002b`/SNI/ALPN anomaly flags, `legacy_version=0x0303` + `[0x0301]` downgrade, fragmented `ClientHello` behind `PROXY` v1/v2 + `<5B` read, `ClientAddr` `::ffff:10.0.0.1` unmap, weak-cipher enforcement on TLS 1.0/1.1.
2. **Unit, Fuzz & Performance Tests (`875b`–`875d`):**
   - Schema validation: unknown keys, duplicate YAML keys, depth > 4, > 256 rules, bare `not: { country: [...] }`, `mode: shadow` `allow` under `default_action: block`, unacknowledged `min_tls_version` at `dial=0`, `default_action: allow` warning.
   - `BenchmarkPolicyEngineEvaluate`: **`< 500 ns/op`, `0 B/op`, `0 allocs/op`** (<= 16 signals) + overflow test asserting rule #17+ is never dropped.
   - `TestPopulateTLSFingerprints_DetachesAllSlices` (overwriting pooled `buf` must not mutate `SNI`, `ALPNProtocols[1:]`, `SupportedVersions`, `CipherSuites`).
   - `FuzzPolicyEngineEvaluate` & `FuzzConnectionPolicyYAML`.
3. **Concurrency, Cache Epoch, Saturation & Async Telemetry Tests (`875c`–`875d`):**
   - `go test -race ./...`: concurrent async `Process`, `UpdateSets`, `Server.Reload()` (including `GeoIP` swap + rollback), `DecisionCache` (`Dial == 0`), and `HandleConn` + `StartBackgroundWorkers(ctx)` + `OnScored`.
   - `workItem` stale-worker resurrection test (`SetIfEpoch` rejects post-`Clear()` stale `ALLOW`), Step 6 shadow telemetry overlay test (no stale replay across SNIs), `policy allow` + post-allow `ban:{ip}` non-bypass test, `bypass_tls_enforcer: true` in both Sync and Async modes, cold-start/reload `require_geoip_for_country_rules` fail-closed tests.
   - Verify `TestOpenMetricsExpositionStandards`, `TestDialZero_NonBlockingInvariantProof`, and `TestProperty_HardBlockBannedIPInvariant`.
4. **CLI, Management API & Preflight (`875e`):**
   - `ja4p conn-policy validate` & `ja4p conn-policy test` CLI tests; Python `management` tests in `ja4proxy-tools` (`make test-unit`); `make lint-phases` and `make preflight`.

---

## Acceptance Criteria
- Setting `tls_enforcer.min_tls_version: "1.3"` (with `min_tls_version_acknowledged: true` if `dial == 0`) or the `connection_policy` recipe cleanly allows genuine TLS 1.3 browsers and blocks TLS 1.2-only, 1.1, 1.0, SSLv3, cipherless TLS 1.3 spoofs, draft/bogus versions, and malformed `0x16` handshakes, with zero false `ja4_tls_mismatch` or `flag_tls_12` signals.
- Strict `strict_all` / `supported_versions_only: ["1.3"]` mode rejects TLS 1.2 fallback handshakes.
- `PolicyEngine.Evaluate` runs in **0 allocs/op** (<=16 matches, exact overflow beyond 16), lock-free, immune to `workChan` saturation, cache poisoning, stale worker resurrection, `Dial` data races, and GeoIP lockouts.
- All discovered findings logged in `docs/security/findings.yaml` (`found_against.git_sha` set, `status: FIXED` with `regression_test` pre-merge, `CLOSED` + `closed_commit` post-merge; `python3 scripts/findings_register.py validate` exits 0).
- `make preflight` and `make lint-phases` exit 0.

---

## Out of Scope
- TLS termination, backend ServerHello inspection, or active client certificate decryption (L4 passthrough only).
- Predicates on fields not synchronously available pre-pipeline in `server.go` (`has_valid_client_cert`, `ja4x`, TAP `ja4t`, async `asn`/AbuseIPDB/RDAP enrichment).
- Regex (`~`) or Turing-complete scripting predicates.
- Live HTTP `PUT` mutation of `connection_policy` via Management API (GitOps / config file + CLI + `SIGHUP` only).

---

## Critical Review Audit Trail

This plan underwent three iterative **"try harder" parallel review rounds** across four independent specialist reviewers (TLS Protocol Security, Go Concurrency/Caching/Performance, Enterprise SecOps/Operability, and Codebase Integration) until all four reached `VERDICT: APPROVE` with zero remaining critical, high, or architectural medium issues:

| Round | Outcome | Key Serious Issues Caught & Resolved in Spec |
|---|---|---|
| **Round 1** | 4 × `REQUEST_CHANGES` | • `legacy_version = 0x0304` + absent/empty `0x002b` TLS 1.3 bypass; draft `0x7f1c` vs `ComputeJA4` mismatch; cipherless TLS 1.3 downgrade (`HasTLS13Cipher`); `action: allow` bypassing `TLSEnforcer`; SSLv3 missing from Step 5a.<br>• `ReassembleClientHello` overwriting `data` with stripped PROXY header; `< 5`-byte TLS read bypass; pooled buffer aliasing across `ALPNProtocols`/`SupportedVersions`.<br>• Shared cached `*PipelineResult.Dial` data race; `workChan` snapshot skew & `SetIfEpoch` stale cache resurrection; concurrent `connCtx` mutation (`JA4X`/`ASN`/`ASNOrg`); `newSnapshotLocked` preservation.<br>• Missing GeoIP DB + `not: { country: ... }` 100% lockout trap (`require_geoip_for_country_rules` + `country_known`); unwired `OnScored` blinding async SIEM telemetry; per-rule shadow `allow` outage under `default_action: block`; `min_tls_version` missing `dial=0` guardrail; Management API container split-brain; `docs/for-operators/` path & `findings_register.py` `found_against` compliance. |
| **Round 2** | 4 × `REQUEST_CHANGES` | • Strict `ParseClientHello` errors breaking 5 existing corpus/adversarial/pentest tests and `malicious_sni` scoring → replaced with zero-alloc stack boolean anomaly flags; `hasSuppVer` preserving `ComputeJA4FromFields`.<br>• `policy allow` cached at Step 8 bypassing subsequent `ban:{ip}`/`blocklists` for 30m → excluded `allow`/`default_allow` from cache; Step 6 cache hit replaying/dropping fresh Step 5b/5c shadow telemetry → strip on write + overlay on read.<br>• `Server.Serve(ctx)` missing `StartBackgroundWorkers(ctx)`; `s.GeoIP` reload data race/use-after-close (`geoIPMu`) & cold-start check in `NewWithConfigPath`.<br>• `mgmt:connection_policy:{node_id}` denied by `user proxy` `~proxy:*` Redis ACL → changed to `proxy:connection_policy:{node_id}`; `config/proxy.yml:504-555` indentation fix moved to `875a`; single-eval `TLSEnforcer` via `conn.tlsSignals`; inline `[16]` overflow spill. |
| **Round 3** | **4 × `APPROVE`** | Zero CRITICAL, HIGH, or architectural MEDIUM issues remaining across all four reviewers. |

