# Tarpit, L4 Forwarder & Runtime Resource Exhaustion Hardening

## Goal

Prevent trickling tarpit connections from pinning slots forever and starving 50% of `AcceptSem`, harden Python `tarpit-server.py` against `EMFILE` FD exhaustion and unauthenticated metrics exposure, eliminate initial-write stalls / half-close truncation / `64 KiB/conn` double-buffering / single-backend `TIME_WAIT` port exhaustion in `Server.Forward`, bound `DNSEnrichment` lookups with contexts while removing spoofable residential-PTR score reductions, and enforce `ExtKeyUsageClientAuth` in `MTLSVerifier`. This phase directly enforces **Zero Unbounded Resource Growth** and **Observable, Graceful Degradation**.

---

## Junior Engineer Workflow & TDD Rules (Read Before Coding)

1. **Claim Lease:** Sync `main`, verify `git ls-remote --heads origin 'phase-880a*'`, push empty lease commit on `phase-880a-<slug>`, then flip `status: IN_PROGRESS` in `docs/phases/manifest.yaml` in your first real commit.
2. **Findings Register:** Register findings via `docker run --rm -v "$PWD":/src -w /src ja4proxy-tools python3 scripts/findings_register.py add ...` **before** editing code; include the 5-point HIGH/CRITICAL Security-Fix Self-Review Checklist in PR descriptions.
3. **Strict TDD & Container-Strict Tooling:** Red-Green-Refactor; Go via `GOROOT=/snap/go/current /snap/go/current/bin/go`, Python via `make` / `ja4proxy-tools` container (zero host Python). Use `vi` for edits, add `docs/fragments/phase-880x-<slug>.md`, sign commits `Co-Authored-By: Gemini <noreply@google.com>`, and pass `make preflight`.

---

## Sub-Phase Decomposition

```mermaid
flowchart TD
    A["880a: Clamp Server.Tarpit Deadlines & Isolate TarpitSem"] --> B["880b: Harden tarpit-server.py Against EMFILE & Unauth :9099"]
    B --> C["880c: Forward Write Deadlines, CloseWrite, splice(2) & Egress IPs"]
    C --> D["880d: Context-Bounded DNS, ASN-Gated PTR & mTLS ClientAuth EKU"]
```

---

## Sub-Phase 880a: Clamp `Server.Tarpit` Lifetime Deadlines, Isolate Tarpit Budget from `AcceptSem` & Instrument Dial Errors (SMALL)

### Findings Closed & Invariant Impact
- **`[MEM-01]` (Critical)**, **`[OBS-03]` (Medium — tarpit dial error metric)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Zero Unbounded Resource Growth (`AcceptSem` protection), Observable Graceful Degradation.

### Files & Symbols Touch List
- Modify: [tarpit.go](../../../internal/server/tarpit.go#L65-L122)
- Modify: [server.go](../../../internal/server/server.go#L351-L393)
- Modify: [metrics.go](../../../internal/metrics/metrics.go) (add `TarpitBackendErrorsTotal`)
- Create: `internal/server/tarpit_lifetime_test.go`

### Root Cause Walk-Through
Inside `Server.Tarpit`, every loop iteration calls `SetReadDeadline(now + inactivity)` and `SetWriteDeadline(now + inactivity)`. In Go's `net.Conn`, `SetReadDeadline` and `SetWriteDeadline` **overwrite** the earlier `SetDeadline(now + MaxLifetimeSeconds)`! Because `tarpit-server.py` drips 1 byte/second, any tarpitted bot stays alive **forever** and pins up to `500/1000` (50%) of the global `AcceptSem` used by legitimate traffic. Furthermore, failed tarpit backend dials emit zero Prometheus metrics.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/server/tarpit_lifetime_test.go`:
1. `TestServerTarpit_EnforcesHardMaxLifetimeUnderTrickle`: set `MaxLifetimeSeconds = 1` (or `200ms` via config/field), `InactivityTimeout = 500ms`. Drip 1 byte every `50ms` in both directions. Assert `Tarpit()` returns within `<450ms` (never kept alive by trickling!).
2. `TestServerTarpit_DoesNotStarveAcceptSem`: fill `TarpitSem` to capacity while sending a clean legitimate TLS connection; assert the legitimate connection acquires `AcceptSem` immediately and succeeds.
3. `TestServerTarpit_IncrementsDialErrorMetric`: point tarpit address to a closed port; assert `ja4proxy_tarpit_backend_errors_total` increments by `1`.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -v ./internal/server -run TestServerTarpit_
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. **Immutable `hardExpiry` helper in `tarpit.go`:**
   ```go
   hardExpiry := time.Now().Add(time.Duration(cfg.MaxLifetimeSeconds) * time.Second)
   clamp := func(idle time.Duration) (time.Time, bool) {
       now := time.Now()
       if !now.Before(hardExpiry) {
           return time.Time{}, false
       }
       d := now.Add(idle)
       if d.After(hardExpiry) {
           return hardExpiry, true
       }
       return d, true
   }
   ```
   Call `clamp(idleTimeout)` before **every** `SetReadDeadline` / `SetWriteDeadline`; return immediately if `ok == false`.
2. **Isolate `TarpitSem` from `AcceptSem` (`server.go:351-393`):**
   - Release the `AcceptSem` token *before* blocking inside `s.Tarpit()` (guard with a `released := false` flag so `defer` never double-releases!).
   - Cap `TarpitSem` independently at `min(cfg.Tarpit.MaxConcurrentConnections, max(1, acceptCap/5))` (`<= 20%` of FD budget); if `TarpitSem` is full, send immediate RST (`SetLinger(0)`) and increment `metrics.TarpitOverflowDroppedTotal.Inc()`.
3. On failed tarpit backend dial (`tarpit.go:71-80`), call `metrics.TarpitBackendErrorsTotal.Inc()` (registered in `metrics.Collectors()`).

#### Step 3 (REFACTOR — Propagation Sweep & Docs)
- Propagation sweep for `SetReadDeadline` / `SetWriteDeadline` overwriting `SetDeadline`:
  ```bash
  grep -rn 'SetReadDeadline\|SetWriteDeadline' internal/server/
  ```
- Add `docs/fragments/phase-880a-tarpit-deadline-isolation.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/server/... ./internal/metrics/...
```

### Junior-Engineer Pitfalls
- **Double-release panic/corruption:** Never release an `AcceptSem` channel slot twice; track ownership with a single `acceptHeld := true` boolean cleared right when `<-s.AcceptSem` executes.

### Acceptance Criteria
- [ ] Trickling 1 byte every 50ms cannot extend `Server.Tarpit` past `MaxLifetimeSeconds`.
- [ ] Active tarpit saturation never consumes `AcceptSem` slots belonging to legitimate traffic.
- [ ] Failed tarpit dials increment `ja4proxy_tarpit_backend_errors_total`.
- [ ] `go test -race ./internal/server/...` exits `0`.

### Out of Scope
- Hardening Python `tarpit-server.py` (`880b`).

---

## Sub-Phase 880b: Harden Python `tarpit-server.py` Against `EMFILE` FD Exhaustion, RCVBUF Bloat & Unauthenticated `:9099` (SMALL)

### Findings Closed & Invariant Impact
- **`[MEM-02]` (High)**, **`[TEST-04]` (High — pinned tarpit dependency)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Zero Unbounded Resource Growth (`EMFILE` / kernel buffer bloat), Security Boundary Integrity (no public `:9099`).

### Files & Symbols Touch List
- Modify: [tarpit-server.py](../../../src/tarpit/tarpit-server.py#L51-L106)
- Modify: [Dockerfile](../../../src/tarpit/Dockerfile#L13)
- Create: `src/tarpit/requirements.txt` (pinned `prometheus_client==...`)
- Modify: [docker-compose.prod.yml](../../../deploy/docker/docker-compose.prod.yml#L249-L271)
- Create: `tests/unit/test_tarpit_server.py`

### Root Cause Walk-Through
`asyncio.start_server` accepts unlimited TCP sockets and queues coroutines *before* `async with sem:`, triggering `EMFILE` (crash-looping `:9099` healthchecks). The server also never clamps `SO_RCVBUF` or drains `reader` (letting bots push megabytes into kernel receive buffers), exposes unauthenticated `:9099` metrics, lacks `ulimits.nofile` in `docker-compose.prod.yml`, and installs unpinned `prometheus_client` in `src/tarpit/Dockerfile`.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `tests/unit/test_tarpit_server.py`:
1. `test_overflow_closes_immediately_without_waiting`: set `MAX_CONCURRENT = 2`, occupy 2 slots, open connection #3, assert it closes in `<200ms` and increments `tarpit_overflow_rejected_total`.
2. `test_socket_rcvbuf_clamped_and_max_lifetime_enforced`: verify `SO_RCVBUF` option is set to `4096` (or `<= 8192` allowing Linux doubling) and handler exits strictly at `MAX_LIFETIME`.
3. `test_metrics_requires_bearer_token_when_configured`: GET `/health` returns `200` without auth; GET `/metrics` returns `401` without valid bearer token (and `200` with token).
4. `test_compose_prod_tarpit_nofile_and_no_public_9099`: assert `docker-compose.prod.yml` sets `ulimits.nofile` and does not publish `0.0.0.0:9099:9099`.

Run to confirm RED (containerized):
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest tests/unit/test_tarpit_server.py -v
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. Replace `async with sem:` with an immediate counter guard:
   ```python
   if active_connections >= MAX_CONCURRENT:
       OVERFLOW_REJECTED.inc()
       writer.close()
       await writer.wait_closed()
       return
   active_connections += 1
   ```
   Wrap body in `try ... finally: active_connections -= 1`.
2. Set `sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)` on accepted transport socket, enforce `deadline = loop.time() + MAX_LIFETIME`, and periodically drain non-blocking chunks up to 4 KiB (discarding bytes).
3. Split HTTP handler on `:9099`: `/health` returns `200 ok`; `/metrics` verifies constant-time `hmac.compare_digest` bearer token if `TARPIT_METRICS_TOKEN` / `_FILE` is set (bind `:9099` internal-only in `docker-compose.prod.yml` with `ulimits: { nofile: { soft: 65536, hard: 65536 } }`).
4. Create `src/tarpit/requirements.txt` pinning the exact `prometheus_client` version (matching the rest of the repo) and update `src/tarpit/Dockerfile` to `pip install --no-cache-dir -r requirements.txt`.

#### Step 3 (REFACTOR — Lint & Docs)
- Run ruff inside `ja4proxy-tools` and add `docs/fragments/phase-880b-tarpit-server-hardening.md`.

### Verification Commands
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest tests/unit/test_tarpit_server.py -v
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools ruff check src/tarpit/tarpit-server.py tests/unit/test_tarpit_server.py
```

### Junior-Engineer Pitfalls
- Linux doubles `SO_RCVBUF` when read back via `getsockopt` (`4096` becomes `8192`). Assert `<= 8192` in tests rather than exact `== 4096`.
- Check for duplicate YAML keys after editing `docker-compose.prod.yml` using `grep -n 'ulimits\|ports' deploy/docker/docker-compose.prod.yml`.

### Acceptance Criteria
- [ ] Connections exceeding `MAX_CONCURRENT` close immediately without queuing.
- [ ] `SO_RCVBUF` is clamped and `MAX_LIFETIME` terminates connections unconditionally.
- [ ] `:9099/metrics` enforces bearer auth and is not exposed publicly in `docker-compose.prod.yml`; `ulimits.nofile` is `65536`.
- [ ] `prometheus_client` is pinned in `src/tarpit/requirements.txt`.

### Out of Scope
- Replacing userspace tarpitting with kernel `nftables` (tracked separately as future performance work).

---

## Sub-Phase 880c: `Server.Forward` Initial Write Deadlines, `CloseWrite()` Half-Close, Zero-Copy `splice(2)` & Multi-IP Egress (SMALL)

### Findings Closed & Invariant Impact
- **`[MEM-03]` (High)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Zero Unbounded Resource Growth (no hung writers, half `64 KiB/conn` buffer overhead, avoid `TIME_WAIT` port ceiling), Accuracy Over Throughput (no truncated half-closed responses).

### Files & Symbols Touch List
- Modify: [forward.go](../../../internal/server/forward.go#L25-L99)
- Modify: [loader.go](../../../internal/config/loader.go) (add optional `backend.source_ips`)
- Create: `internal/server/forward_halfclose_test.go`

### Root Cause Walk-Through
1. `backendConn.Write(hdr)` and `backendConn.Write(initialData)` lack `SetWriteDeadline`, allowing a stalled upstream to hang goroutines indefinitely.
2. When either side sends TCP FIN (`io.EOF`), the copy goroutine calls full `Close()` on both sockets, truncating half-closed responses still in flight in the reverse direction.
3. Both goroutines hold 32 KiB `BufferPool` buffers (`64 KiB/conn`) using `io.CopyBuffer`, preventing Go's standard library from using zero-copy Linux `splice(2)`.
4. Dialing a single backend VIP from one egress IP exhausts ~28,232 ephemeral ports in `TIME_WAIT` above ~470 conn/s.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/server/forward_halfclose_test.go`:
1. `TestForward_InitialWriteDeadline`: mock backend that stops reading immediately (`SO_RCVBUF` tiny / stalled reader); assert `Forward` returns timeout error within configured initial write deadline (e.g. `150ms`).
2. `TestForward_HalfClosePreservesReversePayload`: client sends payload and calls `CloseWrite()`; backend waits `50ms` and sends `"FINAL_RESPONSE"`. Assert client receives exact `"FINAL_RESPONSE"` bytes (not truncated by early `Close()`!).
3. `TestForward_RoundRobinSourceIPs`: configure `source_ips: ["127.0.0.1", "127.0.0.2"]`; dial mock listener twice and assert both loopback source IPs were used.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -v ./internal/server -run TestForward_
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. Call `backendConn.SetWriteDeadline(time.Now().Add(writeTimeout))` before writing PROXY header and `initialData`. Clear or set idle deadline before steady-state forwarding.
2. Replace the `32 KiB` per-direction `BufferPool` checkout with a `16 KiB + 5` (`16389` byte) `forwardBufPool` (halving steady-state userspace pool overhead without allocating Linux `splice(2)` `pipe2` FDs per direction or sacrificing per-read idle reaping). Keep locally captured `ReadTimeout`/`WriteTimeout` refreshed on every `Read`/`Write` (`JA4PROXY-2026-0068` + Phase 306). Release `initialData = nil` before spawning copy goroutines.
3. On each directional copy completion (`rerr == io.EOF`):
   - Atomically arm `halfCloseExpiry` (`15s` drain deadline).
   - Call `CloseWrite()` on `dst` without closing `dst`/`src` so trailing reverse-direction payload arrives intact.
   - Ensure the reverse reader wakes within `halfCloseDrain` so peers ignoring FIN cannot linger.
4. Add optional `backend.source_ips: []string` to `loader.go`, cycling `LocalAddr: &net.TCPAddr{IP: ip, Port: 0}` atomically via `atomic.Uint64` counter (setting `IP_BIND_ADDRESS_NO_PORT` on Linux via `net.Dialer.Control`).

#### Step 3 (REFACTOR — Benchmark & Docs)
- Run `go test -bench=. -benchmem ./cmd/ja4pd/` to compare memory allocations before/after removing `io.CopyBuffer`.
- Write `docs/fragments/phase-880c-forward-halfclose-splice.md` (documenting `source_ips` and sysctl tuning for `>470 conn/s`).

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/server/... ./internal/config/...
```

### Junior-Engineer Pitfalls
- **Linux `IP_BIND_ADDRESS_NO_PORT`:** Guard Linux-specific `syscall.SetsockoptInt` inside a `//go:build linux` file (`egress_linux.go`) with a no-op stub (`egress_other.go`) so cross-platform builds remain clean.
- Always release `readBuf` **after** writing `initialData` (not before!) and nil out the slice variable so nothing can alias it afterward.

### Acceptance Criteria
- [ ] Stalled upstream during initial PROXY/`initialData` write times out within configured deadline.
- [ ] Client `CloseWrite()` still receives backend's trailing response bytes before socket close.
- [ ] `Forward()` uses `16389`-byte `forwardBufPool` buffers with locally captured per-read/per-write idle deadlines, releasing `initialData` prior to steady-state copy (avoiding bare `io.Copy`/`splice(2)` `pipe2` FD overhead and idle-reaper regressions).
- [ ] `backend.source_ips` round-robins egress source IPs cleanly.

### Out of Scope
- Changing `ReassembleClientHello` (`877a`).

---

## Sub-Phase 880d: Context-Bounded `DNSEnrichment` Lookups, ASN-Gated PTR Scoring & `MTLSVerifier` ClientAuth EKU (SMALL)

### Findings Closed & Invariant Impact
- **`[MEM-05]` (Medium — DNS half)**, **`[SEC-07]` (High — FCrDNS & mTLS half)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Zero Unbounded Resource Growth (prevent worker pool freeze), Security Boundary Integrity (no PTR score spoofing, no server-cert-as-client-cert confusion).

### Files & Symbols Touch List
- Modify: [dns_enrichment.go](../../../internal/security/dns_enrichment.go#L97-L136)
- Modify: [mtls.go](../../../internal/security/mtls.go#L49)
- Create: `internal/security/dns_enrichment_test.go`
- Modify: `internal/security/mtls_test.go`

### Root Cause Walk-Through
1. `dns_enrichment.go:97-109` calls `net.LookupAddr` / `net.LookupHost` with no context timeout. Four attacker-controlled reverse-DNS blackhole nameservers stall all FCrDNS worker goroutines indefinitely!
2. `dns_enrichment.go:127-136` awards a `-10` score reduction when PTR text contains `"home"` or `"pool"` — an attacker renting a cloud VPS simply sets rDNS to `home-pool.attacker.example` with matching A record and receives a trust discount!
3. `mtls.go:49` verifies client certificates without specifying `KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}`, allowing a server-only leaf certificate (`ExtKeyUsageServerAuth`) signed by the CA to authenticate as an mTLS client.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
1. In `internal/security/dns_enrichment_test.go`:
   - `TestDNSEnrichment_CancelsStalledLookup`: inject a stub/local UDP DNS blackhole resolver, run lookup with `200ms` timeout, assert return in `<350ms` and negative-cache hit on retry.
   - `TestDNSEnrichment_NoDiscountForDatacenterASNWithHomePTR`: set PTR to `"home-pool.example"` on a datacenter ASN IP; assert score adjustment is **`0`** (not `-10`).
2. In `internal/security/mtls_test.go`:
   - `TestMTLSVerifier_RejectsServerAuthOnlyCert`: generate a CA + leaf cert with **only** `x509.ExtKeyUsageServerAuth`; assert `Verify()` returns error. Generate leaf with `x509.ExtKeyUsageClientAuth`; assert `Verify()` succeeds.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -v ./internal/security -run 'TestDNSEnrichment_|TestMTLSVerifier_RejectsServerAuthOnlyCert'
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. In `dns_enrichment.go`: accept a `Resolver` interface (defaulting to `net.DefaultResolver`) and call `LookupAddr(lookupCtx, ip)` / `LookupHost(lookupCtx, host)` with `lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second); defer cancel()`. On timeout/error, write a short negative cache entry (e.g., `5m`) and increment `metrics.DNSEnrichmentTimeoutsTotal.Inc()`.
2. Remove the unconditional `-10` PTR substring discount (or gate it strictly behind `isVerifiedResidentialASN(asn)` when ASN classifier explicitly confirms a residential ISP — **default to `0` when ASN is unknown or datacenter**).
3. In `mtls.go:49`: add `KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}` to `x509.VerifyOptions`.

#### Step 3 (REFACTOR — Verification & Docs)
- Propagation sweep: `grep -rn 'net\.LookupAddr\|net\.LookupHost\|x509\.VerifyOptions' internal/`.
- Add `docs/fragments/phase-880d-dns-timeout-mtls-eku.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/security -run 'TestDNSEnrichment|TestMTLSVerifier'
```

### Junior-Engineer Pitfalls
- Check existing `mtls_test.go` test-certificate helpers: if legacy test fixtures omitted `ExtKeyUsageClientAuth`, update the valid client-cert helper to include it while keeping the new negative test using `ExtKeyUsageServerAuth` only.

### Acceptance Criteria
- [ ] Stalled DNS lookups cancel within `2s` (configurable) and populate a short negative cache.
- [ ] `"home"`/`"pool"` PTR strings never reduce risk score for unknown/datacenter ASNs.
- [ ] `MTLSVerifier` rejects certificates lacking `ExtKeyUsageClientAuth`.
- [ ] Zero context-unaware `net.LookupAddr`/`net.LookupHost` calls remain in `internal/security/`.

### Out of Scope
- `SyncAgent` mTLS listener deadlines (`879d`).

---

## Files to Modify

| File | Sub-Phase | Action |
| :--- | :--- | :--- |
| `internal/server/tarpit.go` | `880a` | Clamp deadlines to `hardExpiry`, increment `TarpitBackendErrorsTotal` |
| `internal/server/server.go` | `880a` | Isolate `TarpitSem` and release `AcceptSem` early |
| `internal/metrics/metrics.go` | `880a`, `880d` | Register `TarpitBackendErrorsTotal`, `TarpitOverflowDroppedTotal`, `DNSEnrichmentTimeoutsTotal` |
| `internal/server/tarpit_lifetime_test.go` | `880a` | Create lifetime clamp, `AcceptSem`, and dial-error tests |
| `src/tarpit/tarpit-server.py` | `880b` | Immediate overflow reject, `SO_RCVBUF` clamp, `/health` vs authed `/metrics` |
| `src/tarpit/requirements.txt` | `880b` | Create with pinned `prometheus_client` |
| `src/tarpit/Dockerfile` | `880b` | Install from pinned `requirements.txt` |
| `deploy/docker/docker-compose.prod.yml` | `880b` | Add `ulimits.nofile: 65536`, drop public `:9099` exposure |
| `tests/unit/test_tarpit_server.py` | `880b` | Create overflow, `SO_RCVBUF`, auth, and compose parity tests |
| `internal/server/forward.go` | `880c` | Initial write deadlines, `CloseWrite()`, `io.Copy` `splice(2)`, `source_ips` |
| `internal/config/loader.go` | `880c` | Add optional `backend.source_ips` |
| `internal/server/forward_halfclose_test.go` | `880c` | Create write-deadline, half-close, and egress IP tests |
| `internal/security/dns_enrichment.go` | `880d` | Context-bounded `net.Resolver`, negative cache, ASN-gated PTR |
| `internal/security/mtls.go` | `880d` | Require `ExtKeyUsageClientAuth` |
| `internal/security/dns_enrichment_test.go` | `880d` | Create DNS timeout and PTR spoof tests |
| `internal/security/mtls_test.go` | `880d` | Add `ExtKeyUsageServerAuth`-only rejection test |
