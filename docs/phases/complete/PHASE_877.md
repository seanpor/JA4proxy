# TLS Framing, Reassembly, Parser Parity & Policy Engine Correctness

## Goal

Eliminate TLS stream-reassembly byte loss, multi-record parser bypasses, `PolicyEngine` sibling-predicate dropping and De Morgan negation bugs, `ja4-tap`/`SNIAnalyzer` cross-parser differentials, broken RFC 9001 QUIC Initial decryption, and `Server.Reload()` data races on `s.Cfg` and `s.StreamHMACSecret`. Together, these fixes restore the core invariant **Accuracy Over Throughput** across every TLS, QUIC, and policy evaluation path.

> **Sequencing Note:** `Phase 875` (`IN_PROGRESS`) modifies `internal/server/forward.go`, `internal/tls/parser.go`, and `internal/security/policy_engine.go`. Wait until `Phase 875` merges to `main` (or rebase immediately after it lands) before claiming `877a`–`877c`. Sub-phases `877d` and `877e` touch disjoint packages (`internal/tap/`, `internal/security/sni_analyzer.go`, `internal/quic/`).

---

## Junior Engineer Workflow & TDD Rules (Read Before Coding)

1. **Claim a Remote Branch Lease (Atomic Lock):**
   ```bash
   git checkout main && git pull origin main --rebase
   git ls-remote --heads origin 'phase-877a*'
   git checkout -b phase-877a-reassemble-walker
   git commit --allow-empty -m "chore(phase-877a): claim lease"
   git push -u origin phase-877a-reassemble-walker
   ```
   Set `status: IN_PROGRESS` for the sub-phase in `docs/phases/manifest.yaml` in your first real commit (do **not** open a separate status-only PR).
2. **Register Findings Before Fixing (Required for CRITICAL/HIGH Audit Items):**
   ```bash
   docker run --rm -v "$PWD":/src -w /src ja4proxy-tools \
     python3 scripts/findings_register.py add --title "<title>" --severity CRITICAL ...
   ```
   Complete the 5-point Security-Fix Self-Review Checklist in your PR description: (1) propagation sweep `grep`, (2) regression test fails if fix is reverted, (3) `closed_commit` updated after merge, (4) `findings_register.py validate` exits `0`, (5) CWE cross-reference checked.
3. **Strict Red-Green-Refactor TDD:** Always write the failing regression test first, run it to confirm RED, write the minimal fix to reach GREEN, then add telemetry/docs and refactor.
4. **Tooling & Environment Rules:**
   - **Go (native, Snap path required):** Always prefix with `GOROOT=/snap/go/current /snap/go/current/bin/go`.
   - **Python (container-strict, zero host venvs):** Always run via `make` or `docker run --rm -v "$PWD":/src -w /src ja4proxy-tools ...`.
   - **Editor:** Use `vi` for terminal file edits.
   - **Changelog:** Add `docs/fragments/phase-877a-<slug>.md` — **never** edit `CHANGELOG.md` directly.
   - **Commit Metadata:** Include `Co-Authored-By: Gemini <noreply@google.com>` in commits.
   - **Pre-PR Gate:** Run `make preflight` (must exit `0`), then `bash scripts/close-phase.sh`.

---

## Sub-Phase Decomposition

```mermaid
flowchart TD
    A["877a: Lossless ReassembleClientHello & Reload Snapshot Safety"] --> B["877b: ParseClientHello Multi-Record Bounds & Safe Strings"]
    B --> C["877c: PolicyEngine Sibling Predicates & Negated Country"]
    C --> D["877d: ja4-tap Framing Parity & SNIAnalyzer Normalization"]
    D --> E["877e: RFC 9001 QUIC Decryption & Canonical JA4Q"]
```

---

## Sub-Phase 877a: Lossless Multi-Record `ReassembleClientHello` Walker & Reload Snapshot Safety (SMALL)

### Findings Closed & Invariant Impact
- **`[TLS-01]` (Critical)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **`[MEM-06]` (Medium)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Accuracy Over Throughput (zero dropped bytes, zero JA4 evasion), Memory/Concurrency Stability (race-free hot reload).

### Files & Symbols Touch List
- Modify: [forward.go](../../../internal/server/forward.go#L105-L235) (`Server.ReassembleClientHello`)
- Modify: [events.go](../../../internal/server/events.go#L154) (`Server.StreamEventWorker`)
- Modify: [server.go](../../../internal/server/server.go#L548-L580) and `Server.Reload()` (`s.Cfg`, `s.StreamHMACSecret`)
- Create: `internal/server/reassemble_multirecord_test.go`

### Root Cause Walk-Through
1. **`[TLS-01]` Coalesced partial 2nd record & byte loss:** `ReassembleClientHello` assumes each TCP read aligns on a TLS record boundary. When TCP coalesces record 1 + the first 3 bytes of record 2 into one read, `len(data)-5` counts the partial 2nd record header as record 1's payload. Then `io.ReadFull(clientConn, header)` reads *inside* record 2's payload and overwrites framing. If any validation check executes `break`, bytes already read into local `header`/`body` slices are discarded instead of being forwarded via `buf[:totalLen]`.
2. **`[TLS-01]` 1–3 byte first record evasion:** At `forward.go:174`, `len(data) < 9` returns early without entering multi-record reassembly. An attacker splits a ClientHello into a 2-byte TLS record followed by the rest, causing `ParseClientHello` to miss SNI/JA4 entirely while the upstream TLS stack reassembles and accepts it.
3. **`[MEM-06]` Data races on reload:** `ReassembleClientHello` reads `s.Cfg` and `StreamEventWorker` reads `s.StreamHMACSecret` without taking `s.reloadMu.RLock()` or loading an `atomic.Pointer`, racing `Server.Reload()`.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/server/reassemble_multirecord_test.go` with four tests using `net.Pipe()` and a goroutine writer:
1. `TestReassembleClientHello_CoalescedPartialSecondRecord`: send a valid TLS 1.3 ClientHello split into 2 TLS `0x16` records where TCP chunk 1 delivers all of record 1 **plus 3 bytes of record 2** and chunk 2 delivers the rest. Assert: (a) returned bytes equal the exact concatenated wire stream byte-for-byte, and (b) `tlsparse.ParseClientHello` extracts the identical JA4 and SNI as single-record delivery.
2. `TestReassembleClientHello_TwoByteFirstRecord`: send a ClientHello whose first TLS `0x16` record contains only 2 handshake bytes (`0x01 0x00`), followed by record 2 containing the remaining length byte + body. Assert JA4 and SNI match single-write delivery.
3. `TestReassembleClientHello_NonHandshakeSecondRecordNoByteDrop`: send a valid partial `0x16` ClientHello followed by an `0x17` (application data) record. Assert `ReassembleClientHello` returns **all** bytes read from the socket (no local-slice loss) so forwarding or lockdown decision is clean.
4. `TestServerReload_ZeroConfigAndHMACRaces`: spawn concurrent `HandleConn`, `StreamEventWorker`, and `Server.Reload()` goroutines under `-race`. Assert zero race reports.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -v ./internal/server -run 'TestReassembleClientHello_|TestServerReload_ZeroConfigAndHMACRaces'
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. **Iterative single-buffer TLS record cursor in `ReassembleClientHello`:**
   - Snapshot `cfg := s.loadConfig()` once at the top of `ReassembleClientHello` (via `atomic.Pointer[config.Config]` or `s.reloadMu.RLock()`/`RUnlock()`).
   - Maintain **one** buffer `buf` (`totalLen := len(data)`), ensuring `&data[0] == &buf[0]`. **Never** allocate detached `header := make([]byte, 5)` or `body := make([]byte, recLen)` slices that can be dropped on early exit.
   - Maintain cursor `offset := 0` and handshake accumulator state: `hsHeader := [4]byte{}`, `hsHeaderLen := 0`, `hsPayloadNeed := 0`, `hsPayloadHave := 0`.
   - Loop while `totalLen < maxReassemblyBytes` (65536):
     - Helper `ensure(n)` reads directly into `buf[totalLen:maxReassemblyBytes]` until `totalLen >= n` or timeout/EOF.
     - Ensure at least 5 bytes exist at `buf[offset:]`. Parse `recType := buf[offset]`, `recLen := int(binary.BigEndian.Uint16(buf[offset+3 : offset+5]))`.
     - If `recType != 0x16 || recLen == 0 || recLen > 16384`: stop reassembling and return `buf[:totalLen]` (all buffered bytes preserved!).
     - Ensure `offset + 5 + recLen` bytes exist in `buf`. Copy the first `min(4 - hsHeaderLen, recLen)` bytes into `hsHeader` (handles 1–3 byte fragmented handshake headers cleanly!).
     - Once `hsHeaderLen == 4`: if `hsHeader[0] != 0x01`, stop and return `buf[:totalLen]`. Otherwise compute `hsPayloadNeed = int(hsHeader[1])<<16 | int(hsHeader[2])<<8 | int(hsHeader[3])` and reject if `4 + hsPayloadNeed > maxReassemblyBytes`.
     - Advance `hsPayloadHave += recLen`, `offset += 5 + recLen`. If `hsHeaderLen == 4 && hsPayloadHave >= 4+hsPayloadNeed`, break and return `buf[:totalLen]`.
2. **Eliminate `[MEM-06]` races:** Store `StreamHMACSecret` in an `atomic.Pointer[[]byte]` (or read under `s.reloadMu.RLock()`) in `StreamEventWorker` (`events.go:154`) and `Server.Reload()`.

#### Step 3 (REFACTOR — Telemetry, Propagation Sweep & SecOps Docs)
- Increment `metrics.TLSReassemblyTruncatedTotal.Inc()` (register in `metrics.Collectors()` if new) when reassembly stops due to `maxReassemblyBytes` or deadline expiry.
- Propagation sweep:
  ```bash
  grep -rn 's\.Cfg\b\|s\.StreamHMACSecret' internal/server/
  ```
  Verify every read goes through the atomic snapshot helper or `s.reloadMu.RLock()`.
- Document post-quantum multi-record ClientHello reassembly limits (64 KiB cap) in `docs/fragments/phase-877a-reassemble-walker.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/server/...
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzFragmentation$' -fuzztime=10s ./cmd/ja4pd/
```

### Junior-Engineer Pitfalls
- **Never** advance `data = data[n:]` without compacting back to `buf[0]` before appending into `buf[totalLen:]`.
- Keep the `clientConn != nil` guard (`reassemble_gaps_test.go`) and `maxReassemblyBytes` constant (`pentest_reassembly_cap_test.go`).
- Do **not** hold `s.reloadMu.RLock()` across network `Read()` calls — copy the config pointer/struct value first, unlock immediately, then read from the socket.

### Acceptance Criteria
- [ ] All 4 new tests in `internal/server/reassemble_multirecord_test.go` fail before the fix and pass under `-race` after.
- [ ] Zero dropped bytes on partial/coalesced 2nd TLS record or non-`0x16` trailing record.
- [ ] 2-byte first record followed by ClientHello body produces identical JA4 and SNI as single-record delivery.
- [ ] `grep -rn 's\.Cfg\b\|s\.StreamHMACSecret' internal/server/` shows zero unlocked concurrent reads.
- [ ] `make preflight` exits `0` and `docs/fragments/phase-877a-reassemble-walker.md` is added.

### Out of Scope
- Changing `ParseClientHello` internals (covered in `877b`).
- Changing `ja4-tap` framing (covered in `877d`).

---

## Sub-Phase 877b: `ParseClientHello` Multi-Record 16 KiB Bounds & Zero-Alias String Detachment (SMALL)

### Findings Closed & Invariant Impact
- **`[TLS-02]` (High)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Accuracy Over Throughput (RFC 8446 §5.1 framing parity), Memory Stability (zero dangling slice aliasing into pooled buffers).

### Files & Symbols Touch List
- Modify: [parser.go](../../../internal/tls/parser.go#L43-L98), [parser.go](../../../internal/tls/parser.go#L297), [parser.go](../../../internal/tls/parser.go#L349), [parser.go](../../../internal/tls/parser.go#L419-L421)
- Modify: `internal/tls/parser_test.go`

### Root Cause Walk-Through
In the multi-record coalescing loop (`parser.go:43-98`), `ParseClientHello` does not reject `recLen == 0` or `recLen > 16384` (violating RFC 8446 §5.1, where record plaintext cannot exceed `2^14 = 16384` bytes). In addition, the single-record path returns `SNI` and `ALPN` strings constructed via `unsafe.String` (`parser.go:297, 349, 419-421`), aliasing the caller's `data` byte slice. When a caller reuses a pooled buffer, `info.SNI` silently mutates into another client's bytes! The multi-record path already calls `strings.Clone`.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Add tests in `internal/tls/parser_test.go`:
1. `TestParseClientHello_MultiRecordRejectsZeroAndOversized`: build (a) a 2-record input where record 2 has `recLen == 0`, and (b) a 2-record input where record 2 has `recLen == 16385`. Assert `ParseClientHello` returns a non-nil error in both cases.
2. `TestParseClientHello_NoCallerBufferAliasing`: parse a valid single-record ClientHello from a mutable `buf`, overwrite `buf` with `'X'` immediately after `ParseClientHello` returns, and assert `info.SNI`, `info.ALPN`, and every element of `info.ALPNProtocols` retain their original values.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -v ./internal/tls -run 'TestParseClientHello_(MultiRecordRejectsZeroAndOversized|NoCallerBufferAliasing)'
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. In `internal/tls/parser.go:43-98` inside the multi-record loop, immediately after reading `recLen`:
   ```go
   if recLen == 0 || recLen > 16384 {
       return nil, errInvalidRecordLength
   }
   ```
2. Replace `unsafe.String(...)` calls at `parser.go:297, 349, 419-421` with safe `string(slice)` (or `strings.Clone`) so Go allocates an immutable copy detached from `data`. Remove the `"unsafe"` import if no longer used.

#### Step 3 (REFACTOR — Allocation Budget Check & Sweep)
- Verify allocation budget passes: `GOROOT=/snap/go/current /snap/go/current/bin/go test -v ./internal/tls -run TestAllocBudget`.
- Propagation sweep:
  ```bash
  grep -rn 'unsafe\.String\|unsafe\.Slice' internal/tls/ internal/tap/ internal/quic/
  ```
- Note the fix in `docs/fragments/phase-877b-parser-bounds-aliasing.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/tls/...
GOROOT=/snap/go/current /snap/go/current/bin/go test -bench=BenchmarkParseClientHello -benchmem ./internal/tls/
```

### Junior-Engineer Pitfalls
- If `TestAllocBudget` asserts `<= 8` allocs/op on `ParseClientHello`, measure carefully: a typical ClientHello has 1 SNI + 1–2 ALPN strings; if copying exceeds the cap by 1 alloc, verify the exact current budget in `internal/tls/alloc_budget_test.go` and flag in PR review if the cap needs updating (never reintroduce `unsafe.String` over caller-owned buffers!).

### Acceptance Criteria
- [ ] `recLen == 0` and `recLen > 16384` return errors in multi-record coalescing.
- [ ] Overwriting the input `buf` after `ParseClientHello` never mutates `SNI`, `ALPN`, or `ALPNProtocols`.
- [ ] Zero `unsafe.String` usages remain over caller-owned buffers in `internal/tls/`.
- [ ] `go test -race ./internal/tls/...` and `TestAllocBudget` pass.

### Out of Scope
- Changing `ReassembleClientHello` socket reading (`877a`).

---

## Sub-Phase 877c: `PolicyEngine` Sibling-Predicate Evaluation & Negated-Country Validation (SMALL)

### Findings Closed & Invariant Impact
- **`[TLS-03]` (Critical)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Accuracy Over Throughput (policy rules must evaluate every written field), Fail-Safe Validation (prevent accidental 100% outage).

### Files & Symbols Touch List
- Modify: [policy_engine.go](../../../internal/security/policy_engine.go#L263-L294) (`compilePolicyMatch`), [policy_engine.go](../../../internal/security/policy_engine.go#L726-L762) (`matchPolicyNode`)
- Modify: [loader.go](../../../internal/config/loader.go#L1080-L1241) (`validatePolicyMatch`)
- Modify: `internal/security/policy_engine_test.go` and `internal/config/loader_test.go`

### Root Cause Walk-Through
1. **Dropped sibling predicates:** Suppose an operator writes:
   ```yaml
   match:
     cidr: ["10.0.0.0/8"]
     any:
       - alpn: ["h2"]
       - sni_suffix: [".corp.internal"]
   ```
   `compilePolicyMatch` compiles `cidr` into `node.preds`, then enters `if len(m.All) > 0 ... else if len(m.Any) > 0 ... else if m.Not != nil` — overwriting `node.kind = nodeAny` and dropping any sibling `all:`/`not:`. Worse, `matchPolicyNode` only evaluates `n.preds` when `n.kind == nodeLeaf`. So `cidr: ["10.0.0.0/8"]` is **silently ignored**, exposing the internal rule to the entire internet!
2. **De Morgan negation bug:** `validatePolicyMatch:1234` accepts (or demands) `country_known: true` *inside* `not:`:
   ```yaml
   not:
     country: ["CN"]
     country_known: true
   ```
   By De Morgan's Law, `NOT (country == "CN" AND country_known == true)` equals `(country != "CN" OR country_known == false)` — so **100% of unknown-country traffic matches**! The safe check must require `country_known: true` as an **outer `AND` sibling** of `not:`.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
1. In `internal/security/policy_engine_test.go`: add `TestPolicyEngine_SiblingPredicatesAndMultipleCombinators` testing:
   - `cidr: ["10.0.0.0/8"]` + `any: [sni: "a.example", sni: "b.example"]` -> IP `203.0.113.5` with `sni: "a.example"` MUST return `false` (currently returns `true`!).
   - `all: [...]` + `not: {...}` on the same map -> BOTH combinators MUST be evaluated with logical `AND`.
2. In `internal/config/loader_test.go`: add `TestValidatePolicyMatch_DeMorganCountryNegation` verifying:
   - `not: { country: ["CN"], country_known: true }` returns a validation error mentioning De Morgan / outer sibling.
   - `country_known: true` + `not: { country: ["CN"] }` (outer sibling) **passes** validation.
   - `all: [{ country_known: true }, { not: { country: ["CN"] } }]` **passes** validation.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -v ./internal/security -run TestPolicyEngine_SiblingPredicatesAndMultipleCombinators
GOROOT=/snap/go/current /snap/go/current/bin/go test -v ./internal/config -run TestValidatePolicyMatch_DeMorganCountryNegation
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. In `compilePolicyMatch` (`policy_engine.go:263-294`):
   - Build a slice `var children []compiledNode`.
   - If `len(preds) > 0`: append `&compiledNode{kind: nodeLeaf, preds: preds}`.
   - Use three independent `if` statements (NOT `else if`!):
     - `if len(m.All) > 0` -> compile each into `children` (or flatten into `nodeAll`).
     - `if len(m.Any) > 0` -> append `&compiledNode{kind: nodeAny, children: anyChildren}`.
     - `if m.Not != nil` -> append `&compiledNode{kind: nodeNot, child: notChild}`.
   - If `len(children) == 1`, return `children[0]`; otherwise return `compiledNode{kind: nodeAll, children: children}`.
   - Notice: `matchPolicyNode` stays simple, fast, and zero-allocation because `preds` only ever live on `nodeLeaf`!
2. In `validatePolicyMatch` (`loader.go:1080-1241`):
   - Track `hasCountryKnownTrueAtThisLevel := m.CountryKnown != nil && *m.CountryKnown` (and propagate downward through `all:` / outer `AND` siblings — **never** across `any:` or into `not:`!).
   - When validating `m.Not != nil`, recurse with `negated=true` and `outerCountryKnown=hasCountryKnownTrueAtThisLevel` (or `m.AllowUnknownCountry`). If a `country` predicate is seen while `negated && !outerCountryKnown`, return an error: `"policy rule uses negated country without outer sibling 'country_known: true' (putting country_known inside 'not:' matches all unknown-country traffic by De Morgan's Law); move 'country_known: true' outside 'not:' or set 'allow_unknown_country: true'"`.

#### Step 3 (REFACTOR — Fuzz Check & Docs)
- Run `FuzzPolicyEngineEvaluate` to verify zero panics on arbitrarily nested match trees.
- Add a brief De Morgan warning example to `docs/security/CONNECTION_POLICY_GUIDE.md` (if present; verify path first) and `docs/fragments/phase-877c-policy-engine-fixes.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/security -run TestPolicyEngine
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/config -run TestValidatePolicy
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzPolicyEngineEvaluate$' -fuzztime=10s ./internal/security/
```

### Junior-Engineer Pitfalls
- Do **not** let `country_known: true` inside an `any:` branch satisfy a negated `country` inside a sibling `not:`; only `AND` siblings (`same map` or parent `all:`) guarantee `country_known` holds when `not:` is evaluated.

### Acceptance Criteria
- [ ] Sibling leaf predicates (`cidr`, `sni`, `alpn`, etc.) and multiple combinators (`all` + `any` + `not`) are all evaluated with logical `AND`.
- [ ] `not: { country: ["CN"], country_known: true }` fails config validation with a clear message.
- [ ] Outer-sibling `country_known: true` + `not: { country: ["CN"] }` passes validation and returns `false` for unknown-country traffic.
- [ ] `go test -race` and `FuzzPolicyEngineEvaluate` pass.

### Out of Scope
- Adding new predicate types to `PolicyEngine`.

---

## Sub-Phase 877d: `ja4-tap` TLS Framing Parity & `SNIAnalyzer` RFC/IPv6/Case Normalization (SMALL)

### Findings Closed & Invariant Impact
- **`[TLS-04]` (High)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Accuracy Over Throughput (eliminate passive-vs-inline fingerprinting split-brain and false `+100` bans).

### Files & Symbols Touch List
- Modify: [tlsparse.go](../../../internal/tap/tlsparse.go#L13), [tlsparse.go](../../../internal/tap/tlsparse.go#L88-L132)
- Modify: [sni_analyzer.go](../../../internal/security/sni_analyzer.go#L58-L95), [sni_analyzer.go](../../../internal/security/sni_analyzer.go#L152)
- Modify: [pipeline_helpers.go](../../../internal/server/pipeline_helpers.go#L65)
- Create: `internal/tap/tlsparse_parity_test.go`
- Modify: `internal/security/sni_analyzer_test.go`

### Root Cause Walk-Through
1. **`ja4-tap` differential:** `internal/tap/tlsparse.go` rejects TLS record version `0x0304`, caps ClientHello reassembly at 16 KiB (blinding `ja4-tap` to post-quantum X25519MLKEM768 ClientHellos), and skips leading non-ClientHello (`!= 0x01`) handshake messages that `ja4pd` treats as unparsed/fail-closed.
2. **`SNIAnalyzer` false positives:** `sni_analyzer.go` runs `maliciousSNIRegex` *before* `netip.ParseAddr`, causing valid IPv6 literals (`[2001:db8::1]`), trailing-dot FQDNs (`example.com.`), and `_`-prefixed DNS-SD/SRV hostnames to receive `+100 malicious_sni` instead of `+25 ip_literal_sni` (or `0`). Also `ExpectedHostnames` is not lowercased on init, causing uppercase `ClientHello` SNIs (`API.EXAMPLE.COM`) to miss expected-host allowchecks.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
1. Create `internal/tap/tlsparse_parity_test.go`: assert `internal/tap` produces identical JA4 (or identical error) as `internal/tls.ParseClientHello` for: (a) record version `0x0304`, (b) a 20 KiB PQ ClientHello split across two `0x16` records, and (c) a leading non-`0x01` handshake message (`0x02` ServerHello or `0x0b` Certificate).
2. In `internal/security/sni_analyzer_test.go`: test `[2001:db8::1]` -> expects `ip_literal_sni` (`+25`, **not** `malicious_sni` `+100`), `api.example.com.` -> expects `0` (not `+100`), `_sip._tls.example.com` -> expects `0` (not `+100`), and mixed-case `API.Example.COM` against `ExpectedHostnames: []string{"API.Example.COM"}` -> matches expected hostname.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -v ./internal/tap -run TestTLSParseParity
GOROOT=/snap/go/current /snap/go/current/bin/go test -v ./internal/security -run TestSNIAnalyzer
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. In `internal/tap/tlsparse.go`:
   - Raise max ClientHello buffer constant from `16384` to `65536`.
   - Accept record legacy versions `0x0300..0x0304` (matching `internal/tls/parser.go`).
   - Fail immediately when the first handshake message type is not `0x01` (ClientHello) rather than skipping forward.
2. In `internal/security/sni_analyzer.go`:
   - On construction, lowercase every entry in `ExpectedHostnames` (and strip a single trailing `.` if present).
   - In `Analyze(sni string)`:
     1. Reject control chars / null bytes / empty labels (`..`) / non-ASCII as `malicious_sni` (`+100`).
     2. Trim optional surrounding `[...]` and check `netip.ParseAddr` *before* `maliciousSNIRegex` -> emit `ip_literal_sni` (`+25`) and return.
     3. Strip at most one trailing `.`, lowercase, and allow RFC 2782 `_` prefixes on DNS labels when running hostname validation regex.
3. Verify `internal/server/pipeline_helpers.go:65` passes `ExpectedHostnames` cleanly (normalized on init).

#### Step 3 (REFACTOR — Fuzz & Fragment)
- Run `FuzzSNIAnalyzer` (`10s`) to ensure zero panics on malformed SNI inputs.
- Write `docs/fragments/phase-877d-tap-sni-parity.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/tap/... ./internal/security -run TestSNIAnalyzer
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzSNIAnalyzer$' -fuzztime=10s ./internal/security/
```

### Junior-Engineer Pitfalls
- **Keep** control-byte / `\x00` / CRLF / header-injection detection scoring `+100 malicious_sni`! Do not weaken security regexes for genuinely malformed hostnames — only order `netip.ParseAddr` ahead of regex and permit standard RFC trailing `.` and leading `_` label characters.

### Acceptance Criteria
- [ ] `internal/tap` and `internal/tls` agree on `0x0304`, 20 KiB PQ handshakes, and leading non-ClientHello records.
- [ ] IPv6 literals score `+25 ip_literal_sni`, never `+100 malicious_sni`.
- [ ] Trailing-dot FQDN and `_`-prefixed SRV hostnames do not trigger false `+100` bans; `ExpectedHostnames` matching is case-insensitive.
- [ ] `FuzzSNIAnalyzer` passes with zero crashes.

### Out of Scope
- Changing `SNIAnalyzer` DGA entropy thresholds.

---

## Sub-Phase 877e: RFC 9001 QUIC Initial Decryption, Canonical GREASE-Filtered `JA4Q` & UDP Spoof Eviction (SMALL)

### Findings Closed & Invariant Impact
- **`[TLS-05]` (High)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Accuracy Over Throughput (100% RFC 9001 decryption & deterministic `q13...` JA4), Zero Unbounded Resource Growth (prevent UDP table lockup).

### Files & Symbols Touch List
- Modify: [decoder.go](../../../internal/quic/decoder.go#L79-L87), [decoder.go](../../../internal/quic/decoder.go#L180-L279)
- Modify: [keylog.go](../../../internal/quic/keylog.go#L147-L189)
- Modify: [clienthello.go](../../../internal/quic/clienthello.go#L39-L48)
- Modify: [ja4q.go](../../../internal/quic/ja4q.go#L37-L113)
- Create: `internal/quic/rfc9001_vectors_test.go`

### Root Cause Walk-Through
1. **Broken crypto:** `decoder.go` / `keylog.go` use a custom `"HKDF-Expand-Label:"` prefix, demand `QUIC_SECRET_LOG` instead of deriving Initial keys from the public Cleartext DCID (RFC 9001 §5.2), skip AES-ECB header-protection removal (§5.4), and pass empty `AD` to AES-128-GCM Open. Result: **100%** of real QUIC v1/v2 Initial packets fail decryption.
2. **Broken fingerprint:** `clienthello.go` skips cipher suites, `ja4q.go` fails to filter GREASE or sort extensions, and embeds raw SNI (PII + non-canonical!) into the fingerprint hash.
3. **UDP spoof DoS:** `Reassembler` stops accepting new flows once `MaxActive` (`4096`) entries exist; 4,096 spoofed 1-packet UDP datagrams blackhole QUIC fingerprinting.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/quic/rfc9001_vectors_test.go` containing:
1. `TestQUICInitialDecrypt_RFC9001AppendixA1`: verbatim Client Initial packet bytes and DCID `0x8394c8f03e515708` from **RFC 9001 Appendix A.1/A.2**. Decrypt **without** `QUIC_SECRET_LOG` and assert exact plaintext TLS ClientHello CRYPTO frame extraction.
2. `TestComputeJA4Q_GREASEInvariantAndNoRawSNI`: build two QUIC ClientHellos differing only in GREASE values, extension ordering, and SNI hostname (`a.example` vs `b.example`). Assert both produce the **exact same** canonical `q13d...` fingerprint and the output string never contains `"a.example"` or `"b.example"`.
3. `TestQUICReassembler_SpoofEviction`: insert `MaxActive + 100` unique spoofed 1-packet flows, then send a complete valid 2-packet flow; assert the valid flow succeeds via oldest-entry LRU eviction.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -v ./internal/quic -run 'TestQUICInitialDecrypt_RFC9001AppendixA1|TestComputeJA4Q_GREASEInvariantAndNoRawSNI|TestQUICReassembler_SpoofEviction'
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. **RFC 9001 §5.2 HKDF-Expand-Label (standard TLS 1.3 `HkdfLabel` struct):**
   - `initialSaltV1 = hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")`
   - `initialSaltV2 = hex("0dede3def700a6db819381be6e269dcbf9bd2ed9")`
   - `HkdfLabel = uint16(length) || uint8(len("tls13 "+label)) || ("tls13 "+label) || uint8(0)` (use `golang.org/x/crypto/hkdf` — verify already in `go.mod`).
   - Derive `initialSecret = hkdf.Extract(sha256.New, dcid, salt)` -> `clientInitialSecret` (`"client in"`, 32B) -> `key` (`"quic key"`, 16B; v2 `"quicv2 key"`), `iv` (`"quic iv"`, 12B; v2 `"quicv2 iv"`), `hp` (`"quic hp"`, 16B; v2 `"quicv2 hp"`).
   - Remove header protection (§5.4.1): AES-128-ECB encrypt `sample = pkt[pnOffset+4 : pnOffset+20]` with `hp`, unmask first byte (`^= mask[0] & 0x0f`), decode `pnLen = (unmasked0 & 0x03) + 1`, unmask packet number bytes, reconstruct `pn`, XOR `nonce = iv ^ pn`, and call `gcm.Open(nil, nonce, ciphertext, unmaskedHeader)` with full unprotected header as `AD`.
2. **Canonical `JA4` (`q13...`):** Parse cipher suites in `clienthello.go`, then delegate to `internal/tls.ComputeJA4FromFields` (setting protocol `'q'`, filtering GREASE, sorting ciphers and extensions, dropping raw SNI).
3. **LRU eviction at `MaxActive`:** Replace hard-drop with `container/list` oldest-entry eviction (preferring evicting uncompleted single-packet entries) and increment `metrics.QUICReassemblerEvictionsTotal.Inc()`.

#### Step 3 (REFACTOR — Fuzz & Docs)
- Run all 4 QUIC fuzz targets (`10s` each) and document QUIC v1/v2 Initial inspection in `docs/fragments/phase-877e-quic-rfc9001.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/quic/...
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzDecodeInitialHeader$' -fuzztime=10s ./internal/quic/
```

### Junior-Engineer Pitfalls
- Remember `quic_secret_log` is **not** required for Initial packets (they use the public cleartext DCID salt). Keep keylog support only as an optional fallback for 0-RTT/Handshake debugging.
- Double-check big-endian byte order for `HkdfLabel.length` (2 bytes) and packet-number XOR alignment at the **end** of the 12-byte IV (`nonce[12-len(pnBytes)+i] ^= pnBytes[i]`).

### Acceptance Criteria
- [ ] RFC 9001 Appendix A.1 Initial packet decrypts byte-for-byte without `QUIC_SECRET_LOG`.
- [ ] `ComputeJA4Q` is GREASE-invariant, extension-order-invariant, emits `q13...`, and contains zero raw SNI.
- [ ] `MaxActive + 100` spoofed single-packet flows do not prevent a valid QUIC flow from reassembling.
- [ ] `go test -race ./internal/quic/...` and `FuzzDecodeInitialHeader` pass.

### Out of Scope
- Decrypting QUIC 1-RTT application data.

---

## Files to Modify

| File | Sub-Phase | Action |
| :--- | :--- | :--- |
| `internal/server/forward.go` | `877a` | Rewrite `ReassembleClientHello` as lossless single-buffer record walker |
| `internal/server/events.go` | `877a` | Atomic snapshot read for `StreamHMACSecret` |
| `internal/server/server.go` | `877a` | Atomic snapshot for `s.Cfg` and `s.StreamHMACSecret` |
| `internal/server/reassemble_multirecord_test.go` | `877a` | Create regression & race tests |
| `internal/tls/parser.go` | `877b` | Add `0 < recLen <= 16384` bounds; remove `unsafe.String` aliasing |
| `internal/tls/parser_test.go` | `877b` | Add multi-record bounds & buffer-overwrite tests |
| `internal/security/policy_engine.go` | `877c` | Compile sibling predicates + all combinators as `nodeAll` |
| `internal/config/loader.go` | `877c` | Fix De Morgan `country_known` negation validation |
| `internal/security/policy_engine_test.go` | `877c` | Add sibling-predicate & combinator tests |
| `internal/config/loader_test.go` | `877c` | Add De Morgan negation validation tests |
| `internal/tap/tlsparse.go` | `877d` | 64 KiB cap, `0x0300..0x0304`, fail on leading non-`0x01` handshake |
| `internal/security/sni_analyzer.go` | `877d` | IPv6 parse before regex, trailing `.`/SRV `_`, lowercase `ExpectedHostnames` |
| `internal/server/pipeline_helpers.go` | `877d` | Verify `ExpectedHostnames` normalization passthrough |
| `internal/tap/tlsparse_parity_test.go` | `877d` | Create parity tests vs `internal/tls` |
| `internal/security/sni_analyzer_test.go` | `877d` | Add IPv6, trailing-dot, SRV, and case tests |
| `internal/quic/decoder.go` | `877e` | RFC 9001 header protection + AEAD decryption + LRU eviction |
| `internal/quic/keylog.go` | `877e` | Standard TLS 1.3 `HkdfLabel` + v1/v2 DCID Initial salts |
| `internal/quic/clienthello.go` | `877e` | Parse cipher suites for JA4 |
| `internal/quic/ja4q.go` | `877e` | Delegate to canonical GREASE-filtered `ComputeJA4FromFields` |
| `internal/quic/rfc9001_vectors_test.go` | `877e` | Create RFC 9001 Appendix A.1 + JA4Q + spoof eviction tests |
