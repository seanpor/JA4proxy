# Verification, Differential/Stream Fuzzing, Goroutine Leak Gates & CI Parity

## Goal

Eliminate vacuous fuzzing assertions, unmask 100% of socket/timer goroutine leaks in `soak_leak_test.go` (and enforce a fast leak gate in every CI run), replace tautological Redis chaos checks with real blackholed-Redis TLS forwarding tests, start background workers in `BenchmarkPipeline_Score`, bring `management/` and `src/tarpit/` into CI `ruff`/`mypy`/`bandit`/blocking `pip-audit` while stripping test dependencies from production images, and add an end-to-end `docker-compose.prod.yml` CI boot gate validating seccomp, HAProxy, Redis ACLs, and live `events:connection` emission.

---

## Junior Engineer Workflow & TDD Rules (Read Before Coding)

1. **Claim Lease:** Sync `main`, verify `git ls-remote --heads origin 'phase-884a*'`, push empty lease commit on `phase-884a-<slug>`, then flip `status: IN_PROGRESS` in `docs/phases/manifest.yaml` in your first real commit.
2. **Findings Register:** Register findings via `docker run --rm -v "$PWD":/src -w /src ja4proxy-tools python3 scripts/findings_register.py add ...` **before** editing code; complete the 5-point HIGH/CRITICAL Security-Fix Self-Review Checklist in PR descriptions.
3. **Strict TDD & Container-Strict Tooling:** Prove every new gate actually **fails** when the bug it guards is temporarily reintroduced (two-state revert proof!). Use `GOROOT=/snap/go/current /snap/go/current/bin/go` for Go and `make` / `ja4proxy-tools` container for Python (never host Python). Use `vi` for edits, add `docs/fragments/phase-884x-<slug>.md`, sign commits `Co-Authored-By: Gemini <noreply@google.com>`, and pass `make preflight`.

---

## Sub-Phase Decomposition

```mermaid
flowchart TD
    A["884a: Fix Fuzzers, Multi-Record Oracle & Hypothesis Schemas"] --> B["884b: Unmask Leak Gates, Real Blackhole Chaos & Benchmarks"]
    B --> C["884c: CI SAST/mypy/pip-audit Parity & Prod Compose Boot Gate"]
```

---

## Sub-Phase 884a: Fix `FuzzProtocolSmuggling`, Multi-Record `FuzzFragmentation` Oracle, Bidirectional `FuzzDifferentialClientHello`, `FuzzExtractJA4X` & Hypothesis Schemas (SMALL)

### Findings Closed & Invariant Impact
- **`[TEST-02]` (High)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Accuracy Over Throughput (fuzz harnesses must assert real invariants, not vacuous tautologies).

### Files & Symbols Touch List
- Modify: [fuzz_test.go](../../../cmd/ja4pd/fuzz_test.go#L97-L252)
- Modify: [splice_invariant_test.go](../../../cmd/ja4pd/splice_invariant_test.go#L55-L140)
- Modify: [differential_fuzz_test.go](../../../internal/tls/differential_fuzz_test.go#L136-L210)
- Create: `internal/tls/ja4x_fuzz_test.go`
- Modify: [Makefile](../../../Makefile) (register `FuzzExtractJA4X` in `test-go-fuzz-smoke`)
- Modify: [test_api_contract_fuzz.py](../../../management/tests/test_api_contract_fuzz.py#L90-L141)
- Modify: [fuzzing.yml](../../../.github/workflows/fuzzing.yml)

### Root Cause Walk-Through
1. `FuzzProtocolSmuggling` disables `EnforceTLSRecord`, making its assertion permanently `false` (never fails even if raw HTTP is smuggled through!).
2. `FuzzFragmentation` caps inputs at `4 KiB` with zero byte-equality or JA4 oracle (cannot detect `[TLS-01]` multi-record drops or evasion!).
3. `FuzzDifferentialClientHello` only checks one direction — missing handshakes accepted by Go's `crypto/tls` yet rejected by `ParseClientHello`.
4. No `FuzzExtractJA4X` target exists for X.509 certificate ASN.1 parsing.
5. Hypothesis tests in `test_api_contract_fuzz.py` submit wrong `{"entries": ...}` JSON keys (getting instant `422`s) and skip `POST /api/v1/bans` entirely!

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Prove Vacuous Harnesses Miss Defects)
Temporarily confirm each defect is invisible to the current harness (document observation in PR body):
- With `EnforceTLSRecord: true`, verify `FuzzProtocolSmuggling` actually rejects non-`0x16` payloads.
- Feed a `20 KiB` 2-record PQ ClientHello split across 2-byte record header + coalesced partial 2nd record into `FuzzFragmentation`.
- Feed valid `crypto/tls` ClientHello with trailing-dot or unusual extension ordering into `FuzzDifferentialClientHello`.
- Run current `test_api_contract_fuzz.py` and observe `422` schema rejections on every generated payload.

#### Step 2 (GREEN — Code Fix Blueprint)
1. **`fuzz_test.go` (`FuzzProtocolSmuggling`):** Set `cfg.Security.EnforceTLSRecord = true` and assert non-`0x16` payloads result in **0 bytes** forwarded to the backend.
2. **`splice_invariant_test.go` / `fuzz_test.go` (`FuzzFragmentation`):** Raise input cap to `65536` bytes across arbitrary `1..N` TCP chunk cuts (including coalesced multi-record ClientHellos) and assert:
   - Exact byte-for-byte backend payload equality vs single-write baseline.
   - Exact JA4 and SNI equality vs single-write baseline.
3. **`differential_fuzz_test.go`:** Add reverse check — when Go's `crypto/tls` server accepts a ClientHello via `GetConfigForClient`, assert `tlsparse.ParseClientHello` returns `err == nil` and matches SNI, ALPN, and negotiated supported versions.
4. **`internal/tls/ja4x_fuzz_test.go`:** Add `FuzzExtractJA4X(f *testing.F)` seeded with valid DER certs + truncated/malformed ASN.1 bytes, verifying zero panics and bounded output; register in `Makefile` `test-go-fuzz-smoke` and `.github/workflows/fuzzing.yml`.
5. **`test_api_contract_fuzz.py`:** Fix payload schemas to match current Pydantic models (e.g. `{"item": ...}` or exact route schema) and add a Hypothesis strategy exercising `POST /api/v1/bans` with arbitrary IPv4/IPv6 CIDR strings (asserting status `< 500` and runtime `< 250ms`!).

#### Step 3 (REFACTOR — Run Fuzz Smoke & Docs)
- Run `make test-go-fuzz-smoke` and write `docs/fragments/phase-884a-fuzz-oracle-fixes.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzProtocolSmuggling$' -fuzztime=10s ./cmd/ja4pd/
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzFragmentation$' -fuzztime=10s ./cmd/ja4pd/
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzDifferentialClientHello$' -fuzztime=10s ./internal/tls/
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzExtractJA4X$' -fuzztime=10s ./internal/tls/
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_api_contract_fuzz.py -v
```

### Junior-Engineer Pitfalls
- **Seed corpus quality:** Always add 2–3 real ClientHello / multi-record / DER cert seed entries via `f.Add(...)` so Go's coverage-guided fuzzer explores deep extension branches immediately rather than wasting 10s on header rejections.

### Acceptance Criteria
- [ ] `FuzzProtocolSmuggling` runs with `EnforceTLSRecord: true` and asserts `0` forwarded bytes on non-`0x16`.
- [ ] `FuzzFragmentation` supports `64 KiB` multi-record inputs with byte-for-byte + JA4 parity oracle.
- [ ] `FuzzDifferentialClientHello` asserts bidirectional parity against `crypto/tls`.
- [ ] `FuzzExtractJA4X` is registered in `Makefile` and `.github/workflows/fuzzing.yml`.
- [ ] Hypothesis tests hit real Pydantic schemas including `POST /api/v1/bans` CIDR strings with zero `5xx` responses.

### Out of Scope
- Running multi-hour OSS-Fuzz infrastructure.

---

## Sub-Phase 884b: Unmask `runtime_pollWait`/`time.Sleep` Leak Checks in CI, Real Blackhole-Redis Chaos Assertions & Worker-Active Benchmarks (SMALL)

### Findings Closed & Invariant Impact
- **`[TEST-03]` (High)**, **`[TEST-05]` (Medium)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Zero Unbounded Resource Growth (detect real socket/timer goroutine leaks in CI), Observable Graceful Degradation (verify slow/blackholed Redis chaos).

### Files & Symbols Touch List
- Modify: [soak_leak_test.go](../../../cmd/ja4pd/soak_leak_test.go#L1-L32)
- Create: `cmd/ja4pd/leak_gate_test.go` (no `//go:build soak` tag — runs in default CI!)
- Modify: [test_go_proxy_chaos.py](../../../tests/chaos/test_go_proxy_chaos.py#L38-L44), [test_go_proxy_chaos.py](../../../tests/chaos/test_go_proxy_chaos.py#L191), [test_go_proxy_chaos.py](../../../tests/chaos/test_go_proxy_chaos.py#L204-L252)
- Modify: [bench_test.go](../../../cmd/ja4pd/bench_test.go#L63-L111)
- Modify: [ci.yml](../../../.github/workflows/ci.yml)

### Root Cause Walk-Through
1. `soak_leak_test.go` sits behind `//go:build soak` (never runs in CI!) and calls `goleak.IgnoreTopFunction("internal/poll.runtime_pollWait")` and `time.Sleep`, masking **100%** of leaked network sockets and sleeping goroutines.
2. `tests/chaos/test_go_proxy_chaos.py` contains `assert ... or True` tautologies, silent `pytest.skip` fallbacks, and tests closed-port `ECONNREFUSED` bare TCP connects instead of a blackholed Redis + real TLS payload exchange.
3. `BenchmarkPipeline_Score` (`bench_test.go:63-111`) omits `StartBackgroundWorkers(ctx)`, measuring cache hits/channel drops instead of actual scoring throughput.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Prove Leak & Chaos Tests Catch Bugs)
1. Temporarily spawn a leaking `net.Conn.Read` goroutine in `leak_gate_test.go` and confirm `goleak.VerifyNone(t, goleak.IgnoreCurrent())` **fails** (proving `runtime_pollWait` is no longer masked!).
2. Run current `test_go_proxy_chaos.py` and document every `or True` and `pytest.skip` line removed.

#### Step 2 (GREEN — Code Fix Blueprint)
1. **`soak_leak_test.go`:** Replace `IgnoreTopFunction("internal/poll.runtime_pollWait")` and `time.Sleep` exclusions with `cur := goleak.IgnoreCurrent()` captured **before** starting the test server/connections, and assert `goleak.VerifyNone(t, cur)` after graceful shutdown.
2. **`cmd/ja4pd/leak_gate_test.go`:** Add a fast (`<15s`), always-on CI test `TestHandleConn_ZeroSocketAndTimerLeaks` sending 200 mixed normal, fragmented, slowloris-timeout, and tarpitted TLS connections, shutting down the server, and asserting `goleak.VerifyNone(t, cur)`.
3. **`tests/chaos/test_go_proxy_chaos.py`:** Delete every `or True` tautology and unjustified `pytest.skip`; replace closed-port `ECONNREFUSED` test with an in-test blackhole TCP listener (accepts socket, never replies) simulating wedged Redis, send a full TLS 1.3 ClientHello + HTTP payload through the proxy, and assert: (a) response completes within `<250ms` (verifying `879a` circuit breaker!), and (b) `ja4proxy_redis_circuit_state` reports open!
4. **`bench_test.go`:** Call `p.StartBackgroundWorkers(ctx)` (with `defer cancel()`) inside `BenchmarkPipeline_Score` and assert zero dropped work items during benchmark iterations.

#### Step 3 (REFACTOR — Verification & Docs)
- Run `make test-soak` (or targeted leak test) and write `docs/fragments/phase-884b-leak-chaos-bench-gates.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -v ./cmd/ja4pd -run TestHandleConn_ZeroSocketAndTimerLeaks
GOROOT=/snap/go/current /snap/go/current/bin/go test -bench=BenchmarkPipeline_Score -benchmem -benchtime=2s ./cmd/ja4pd/
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest tests/chaos/test_go_proxy_chaos.py --collect-only -q
```

### Junior-Engineer Pitfalls
- **Snapshot order matters:** Call `cur := goleak.IgnoreCurrent()` **at line 1** of the test before launching any servers/listeners, never after!
- Wait briefly (`<= 2s` poll) inside `goleak` only for deterministic `server.Shutdown()` / `wg.Wait()` cleanup — never slap arbitrary `time.Sleep(5s)` around assertions.

### Acceptance Criteria
- [ ] Zero `IgnoreTopFunction("internal/poll.runtime_pollWait")` or `time.Sleep` exclusions remain in `soak_leak_test.go`.
- [ ] `TestHandleConn_ZeroSocketAndTimerLeaks` runs in default `go test ./...` / CI (no build tag) and passes under `-race`.
- [ ] Zero `assert ... or True` tautologies remain in `test_go_proxy_chaos.py`; blackholed-Redis chaos test validates TLS payload forwarding `<250ms` + circuit-breaker metric.
- [ ] `BenchmarkPipeline_Score` starts `StartBackgroundWorkers(ctx)`.

### Out of Scope
- Long-running 2-hour bare-metal soak runner (`872c`).

---

## Sub-Phase 884c: Expand CI `mypy`/`bandit`/`ruff`/`pip-audit` to `management/` & `src/tarpit/` (Split Dev Deps) + `docker-compose.prod.yml` Boot Gate (SMALL)

### Findings Closed & Invariant Impact
- **`[TEST-04]` (High — CI & dep split)**, **`[TEST-01]` (Critical — prod compose boot gate)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Security Boundary Integrity (no test packages in prod image, full SAST/type/CVE coverage), Observable Graceful Degradation (prove prod compose actually boots and forwards TLS end-to-end).

### Files & Symbols Touch List
- Modify: [Makefile](../../../Makefile#L365-L397), [Makefile](../../../Makefile#L907-L914)
- Modify: [ci.yml](../../../.github/workflows/ci.yml#L413-L434)
- Modify: [requirements.txt](../../../management/requirements.txt#L25-L27)
- Create: `management/requirements-dev.txt`
- Modify: [Dockerfile.management](../../../deploy/docker/Dockerfile.management)
- Modify: [Dockerfile.test](../../../deploy/docker/Dockerfile.test) (if management tests run inside tools/test image; verify `Dockerfile.tools` too!)
- Create: `scripts/smoke/test_prod_compose_boot.sh`

### Root Cause Walk-Through
1. `Makefile` and `.github/workflows/ci.yml` omit `management/` and `src/tarpit/` from `mypy`, `bandit` (`lint-security`), `ruff`, and blocking `pip-audit` — leaving the entire enterprise Auth, OIDC/SAML/MFA, RBAC, and GDPR codebase un-audited!
2. `management/requirements.txt` bundles `pytest`, `pytest-asyncio`, `fakeredis`, and dev-only test libraries straight into the production management Docker image.
3. No CI job boots `deploy/docker/docker-compose.prod.yml` (allowing broken `seccomp/proxy.json`, missing `proxy.yml` mount, broken Redis ACLs, and HAProxy `/health` mismatches to ship green!).

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Surface Hidden Findings First)
Run containerized linters directly on `management/` and `src/tarpit/` to record existing baseline warnings/errors:
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools ruff check management/ src/tarpit/
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools mypy management/ src/tarpit/
docker run --rm -v "$PWD":/src -w /src ja4proxy-bandit bandit -r management/ src/tarpit/ -ll --skip B104
```
Fix any genuine lint/type/SAST errors revealed (do **not** add blanket ignores — log approved exceptions in `docs/security/EXCEPTIONS.md` only if truly false-positive).

#### Step 2 (GREEN — Code Fix Blueprint)
1. **Split dev deps:** Move `pytest`, `pytest-asyncio`, `fakeredis`, and test-only libraries from `management/requirements.txt` into `management/requirements-dev.txt` (keep `-r requirements.txt` at top of `requirements-dev.txt`). Update `deploy/docker/Dockerfile.management` to install **only** `management/requirements.txt`, and update `Dockerfile.tools` / `Dockerfile.test` to install `management/requirements-dev.txt`.
2. **Wire CI gates in `Makefile` and `.github/workflows/ci.yml`:**
   - Extend `ruff check`, `mypy`, and `bandit -r src/ management/ -ll --skip B104` to include `management/` and `src/tarpit/`.
   - Add blocking `pip-audit --strict` checks for `management/requirements.txt` and `src/tarpit/requirements.txt` (created in `880b`).
   - Update `scripts/apply_updates_python.py` awareness only if required by `make lint-resolution` (`check_deps_resolution.py`).
3. **Create `scripts/smoke/test_prod_compose_boot.sh` & CI job:**
   - Generate ephemeral test secrets in a temp dir (never touching repo files!).
   - Run `docker compose -f deploy/docker/docker-compose.prod.yml --env-file "$TMP_ENV" up -d --build --wait` (with `trap ... down -v` cleanup).
   - Assert:
     1. `proxy` boots cleanly under `config/seccomp/proxy.json` (`distroless:nonroot`).
     2. `/livez` and `/readyz` return `200`, and HAProxy marks `ja4proxy_workers` backend **`UP`**.
     3. Sending a real TLS 1.3 ClientHello through HAProxy -> `ja4pd` -> backend succeeds.
     4. Redis `XLEN events:connection` increments by `>= 1`.
     5. `management` connects cleanly under `redis_acl.conf.template` and serves authenticated healthcheck (`200`).
   - Add as a CI job in `.github/workflows/ci.yml` (remember `AGENTS.md`: do not add a `paths:` filter that skips creating required contexts!).

#### Step 3 (REFACTOR — Verification & Docs)
- Run `make lint-resolution`, `make lint-python`, and `bash scripts/smoke/test_prod_compose_boot.sh`.
- Write `docs/fragments/phase-884c-ci-parity-prod-boot.md`.

### Verification Commands
```bash
make lint-resolution
make lint-security
make lint-static
bash scripts/smoke/test_prod_compose_boot.sh
```

### Junior-Engineer Pitfalls
- **Check `check_deps_resolution.py`:** Whenever splitting `requirements.txt` into prod + dev files, immediately run `make lint-resolution` to confirm multi-environment parity checks pass.
- **Clean up containers:** Always wrap `docker compose up` in `trap 'docker compose ... down -v --remove-orphans' EXIT` inside `test_prod_compose_boot.sh` so failed runs never leak volumes or ports on CI runners.

### Acceptance Criteria
- [ ] `pytest`, `fakeredis`, and test-only deps are absent from `management/requirements.txt` and production `Dockerfile.management`.
- [ ] `Makefile` and `.github/workflows/ci.yml` run `ruff`, `mypy`, `bandit`, and blocking `pip-audit` across `management/` and `src/tarpit/`.
- [ ] `scripts/smoke/test_prod_compose_boot.sh` boots `docker-compose.prod.yml` with `seccomp/proxy.json`, verifies HAProxy `UP`, forwards TLS 1.3, confirms `XLEN events:connection >= 1`, and passes in CI.
- [ ] `make preflight` exits `0`.

### Out of Scope
- Deploying to production Kubernetes clusters.

---

## Files to Modify

| File | Sub-Phase | Action |
| :--- | :--- | :--- |
| `cmd/ja4pd/fuzz_test.go` | `884a` | Enable `EnforceTLSRecord: true` in `FuzzProtocolSmuggling` |
| `cmd/ja4pd/splice_invariant_test.go` | `884a` | `64 KiB` multi-record `FuzzFragmentation` byte + JA4 oracle |
| `internal/tls/differential_fuzz_test.go` | `884a` | Bidirectional parity against Go `crypto/tls` |
| `internal/tls/ja4x_fuzz_test.go` | `884a` | Create `FuzzExtractJA4X` target |
| `management/tests/test_api_contract_fuzz.py` | `884a` | Fix Pydantic payloads; add `POST /api/v1/bans` CIDR strategy |
| `.github/workflows/fuzzing.yml` | `884a` | Register `FuzzExtractJA4X` |
| `cmd/ja4pd/soak_leak_test.go` | `884b` | Remove `runtime_pollWait`/`time.Sleep` exclusions |
| `cmd/ja4pd/leak_gate_test.go` | `884b` | Create always-on CI goroutine/socket leak gate |
| `tests/chaos/test_go_proxy_chaos.py` | `884b` | Remove `or True`/`pytest.skip`; real blackholed-Redis TLS test |
| `cmd/ja4pd/bench_test.go` | `884b` | Start `StartBackgroundWorkers(ctx)` in `BenchmarkPipeline_Score` |
| `.github/workflows/ci.yml` | `884b`, `884c` | CI leak gate, `management/`+`src/tarpit/` checks, prod compose smoke job |
| `Makefile` | `884a`, `884c` | Register `FuzzExtractJA4X`; extend Python linters/`pip-audit` |
| `management/requirements.txt` | `884c` | Remove test/dev-only packages |
| `management/requirements-dev.txt` | `884c` | Create dev/test requirements file |
| `deploy/docker/Dockerfile.management` | `884c` | Install prod-only `management/requirements.txt` |
| `deploy/docker/Dockerfile.test` | `884c` | Install `management/requirements-dev.txt` |
| `scripts/smoke/test_prod_compose_boot.sh` | `884c` | Create end-to-end `docker-compose.prod.yml` CI boot smoke test |
