# Redis Resilience, Hot-Path Tail-Latency Elimination & Control-Plane Sync

## Goal

Eliminate 10–40 second TLS handshake stalls when Redis slows or blackholes by introducing zero-RTT atomic dial/ban caches and wiring `CircuitBreaker.RecordFailure()`, reconnect the severed Go/Python signed Pub/Sub control plane (including `${VAR}_FILE` support and `config:dial:sig` consistency), prevent transient Redis outages from wiping in-memory security lists, harden `sliding_window.lua` / `OffenseCounter` / `RDAPEnricher` / `cache.LRU`, and eliminate cross-DC `SyncAgent` replication loops and unauthenticated mTLS listener stalls. This phase directly enforces **Observable, Graceful Degradation** and **Zero Unbounded Resource Growth**.

---

## Junior Engineer Workflow & TDD Rules (Read Before Coding)

1. **Claim Lease:** Sync `main`, verify `git ls-remote --heads origin 'phase-879a*'`, push empty lease commit on `phase-879a-<slug>`, then flip `status: IN_PROGRESS` in `docs/phases/manifest.yaml` in your first real commit.
2. **Findings Register:** Register findings via `docker run --rm -v "$PWD":/src -w /src ja4proxy-tools python3 scripts/findings_register.py add ...` **before** editing code; include the 5-point HIGH/CRITICAL Security-Fix Self-Review Checklist in your PR description.
3. **Strict TDD & Container-Strict Tooling:** Red-Green-Refactor; use `GOROOT=/snap/go/current /snap/go/current/bin/go` for Go and `make` / `ja4proxy-tools` Docker container for Python (never host Python). Use `vi` for edits, add `docs/fragments/phase-879x-<slug>.md`, sign commits `Co-Authored-By: Gemini <noreply@google.com>`, and pass `make preflight`.

---

## Sub-Phase Decomposition

```mermaid
flowchart TD
    A["879a: Zero-RTT Dial/Ban Cache, 50ms Timeout & CircuitBreaker"] --> B["879b: Wired PubSubHandler, Channel-Bound HMAC & _FILE Secrets"]
    B --> C["879c: Fail-Safe Lists, Lua NOSCRIPT, O(1) OffenseCounter & RDAP/LRU"]
    C --> D["879d: SyncAgent SetRaw Loop Fix, PEL Drain & mTLS Bounds"]
```

---

## Sub-Phase 879a: Zero-RTT Atomic Dial/Ban Cache, `50ms` Hot-Path Budget & Wired `CircuitBreaker` (SMALL)

### Findings Closed & Invariant Impact
- **`[STATE-01]` (Critical)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Observable Graceful Degradation, Accuracy Over Throughput, Zero Unbounded Resource Growth (`AcceptSem` collapse prevention).

### Files & Symbols Touch List
- Modify: [client.go](../../../internal/redis/client.go#L57-L93), [client.go](../../../internal/redis/client.go#L217-L229)
- Modify: [circuit_breaker.go](../../../internal/security/circuit_breaker.go#L82)
- Modify: [pipeline.go](../../../internal/security/pipeline.go#L821-L823), [pipeline.go](../../../internal/security/pipeline.go#L921-L963)
- Create: `internal/redis/circuit_breaker_wiring_test.go`

### Root Cause Walk-Through
`CircuitBreaker.RecordFailure()` (`circuit_breaker.go:82`) has **0 production callers** because `redis.Client` swallows errors internally (`return 0` / `return ""`). Meanwhile, `Pipeline.process` calls `GetDial()` **twice** plus `ban:{ip}` synchronously on every connection using `go-redis`'s default `MaxRetries: 3` and `5s` timeouts. If Redis is blackholed (drops packets without RST), each TLS handshake stalls `10–40s`, instantly filling `AcceptSem` (`1000/1000`) and taking the proxy offline.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/redis/circuit_breaker_wiring_test.go`:
1. Start a TCP listener that `Accept()`s connections and **never responds** (simulating a blackholed Redis VIP).
2. Point `redis.Client` + `CircuitBreaker` at it, execute 3 consecutive hot-path calls (`GetDial` / `IsBanned`).
3. Assert: (a) each call returns within `<200ms` (not `10–40s`!), (b) `breaker.State() == StateOpen`, (c) subsequent call fails fast in `<1ms` without touching the socket, and (d) `ja4proxy_redis_circuit_state` gauge reflects open state (`2` or documented enum).

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -v -timeout=15s ./internal/redis -run TestCircuitBreaker_BlackholeTripsFast
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. **Tighten `go-redis` hot-path options (`client.go:57-93`):**
   - Set `MaxRetries: -1` (disables retries completely in `go-redis/v9`; note `0` means default `3` retries in `go-redis` — **read carefully!**), `DialTimeout: 100 * time.Millisecond`, `ReadTimeout: 50 * time.Millisecond`, `WriteTimeout: 50 * time.Millisecond` (make configurable with these safe defaults).
2. **Surface transport errors & wire `CircuitBreaker`:**
   - Add an error-callback hook (`OnRedisResult(err error)`) or return `(val, err)` from `Client` methods (`redis.Nil` counts as a **success**, not a failure!).
   - Call `breaker.RecordFailure()` on timeouts/network errors and `breaker.RecordSuccess()` on `nil`/`redis.Nil`. Update `metrics.RedisCircuitState.Set(...)` on every state transition.
3. **Zero-RTT atomic `config:dial` & local `ban:` mirror:**
   - Store `dial` in `atomic.Int32` refreshed by a single background goroutine every `2s` (and instantly via `PubSubHandler` in `879b`). Hot-path `Pipeline.process` calls `p.cachedDial()` — **zero synchronous Redis RTTs**.
   - Store active bans in an in-memory concurrent TTL map (`sync.Map` or sharded map with bounded cleanup) refreshed via background `SCAN` (`COUNT 200`, low cadence `5s`) + instant Pub/Sub updates in `879b`. Hot-path falls back only when breaker is closed and cache is cold, respecting `50ms` timeout.

#### Step 3 (REFACTOR — Propagation Sweep & Docs)
- Propagation sweep:
  ```bash
  grep -rn 'MaxRetries:\s*0' internal/
  grep -rn 'RecordFailure' internal/
  ```
- Confirm `go-redis` `MaxRetries: -1` is documented clearly so no junior engineer later changes `-1` to `0` expecting zero retries!
- Add `docs/fragments/phase-879a-redis-circuit-breaker.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/redis/... ./internal/security/...
```

### Junior-Engineer Pitfalls
- **Classic `go-redis` trap:** `Options.MaxRetries: 0` tells `go-redis` to use the **default of 3 retries**. You **must** pass `MaxRetries: -1` to disable retries!
- Never count `redis.Nil` (cache miss / key not found) as a circuit-breaker failure.

### Acceptance Criteria
- [ ] Blackholed Redis trips `CircuitBreaker` open in `<250ms` across 3 calls.
- [ ] Open circuit fails fast in `<1ms` and updates `ja4proxy_redis_circuit_state`.
- [ ] `Pipeline.process` makes `0` synchronous `GetDial()` Redis RTTs in steady state.
- [ ] `go-redis` uses `MaxRetries: -1`, `ReadTimeout: 50ms`, `WriteTimeout: 50ms`.

### Out of Scope
- Pub/Sub push invalidation wiring (`879b`).

---

## Sub-Phase 879b: Wire `PubSubHandler` with Channel-Bound Replay-Safe HMAC, `_FILE` Secrets & Signed Dial (SMALL)

### Findings Closed & Invariant Impact
- **`[STATE-02]` (Critical — control-plane & signing portion)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Security Boundary Integrity (spoofed/replayed Redis messages rejected), Observable Graceful Degradation (instant dial/ban propagation).

### Files & Symbols Touch List
- Modify: [pubsub.go](../../../internal/redis/pubsub.go#L68), [pubsub.go](../../../internal/redis/pubsub.go#L209-L237)
- Modify: [client.go](../../../internal/redis/client.go#L145)
- Modify: [server.go](../../../internal/server/server.go) (launch `PubSubHandler.Run(ctx)`, pass `DialHMACSecret`)
- Modify: [pubsub_signing.py](../../../management/api/pubsub_signing.py#L42-L55)
- Modify: [dial_revert.py](../../../management/tasks/dial_revert.py#L24-L47)
- Modify: `internal/redis/pubsub_test.go`
- Create: `management/tests/test_pubsub_signing_parity.py`

### Root Cause Walk-Through
1. `PubSubHandler` is never started in `Server.Serve`, so dial changes, bans, and list reloads wait indefinitely (or depend on restarts).
2. `VerifyPubSubHMAC` signs only the raw payload — allowing a valid message from one channel to be replayed on another channel or replayed hours later.
3. `redis.New` hardcodes `integrityKeyFile: ""` (`client.go:145`), disabling signed-dial verification (`JA4PROXY-2026-0040`).
4. Python's `management/api/pubsub_signing.py:_expand_env_vars` lacks `${VAR}_FILE` Docker-secret fallback (unlike Go's `loader.go:205-213`).
5. `management/tasks/dial_revert.py` writes `config:dial` without updating `config:dial:sig`, skips signed Pub/Sub publish, and calls `aclose()` on the shared FastAPI Redis client!

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
1. In `internal/redis/pubsub_test.go`: test (a) cross-channel replay (signature generated for `ja4proxy:ban` submitted to `ja4proxy:dial` -> rejected), (b) stale timestamp (`now - 120s` -> rejected), (c) duplicate nonce replay (second identical envelope -> rejected), and (d) valid Go envelope accepted.
2. Create `management/tests/test_pubsub_signing_parity.py`:
   - Test `_expand_env_vars` reads `PUBSUB_HMAC_KEY_FILE` when `PUBSUB_HMAC_KEY` is unset.
   - Test Python envelope matches the exact Go canonical string `channel + ":" + ts + ":" + nonce + ":" + payload`.
   - Test `dial_revert.py` writes both `config:dial` and `config:dial:sig`, publishes a signed `dial_change`, and does **not** call `redis.aclose()` on the passed shared client.

Run to confirm RED:
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -v ./internal/redis -run TestPubSubHMAC
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_pubsub_signing_parity.py -v
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. Define canonical v2 envelope in both Go (`pubsub.go`) and Python (`pubsub_signing.py`):
   - Fields: `ts` (Unix int64 seconds), `nonce` (16-byte random hex), `payload` (string/JSON), `sig` (hex HMAC-SHA256 of `channel + ":" + strconv.FormatInt(ts,10) + ":" + nonce + ":" + payload`).
   - Reject if `abs(now - ts) > 60` seconds or if `nonce` exists in a bounded LRU (`max 10000`, TTL `120s`); increment `metrics.PubSubRejectedTotal.WithLabelValues(reason).Inc()`.
2. Start `s.PubSub.Run(ctx)` inside `Server.Serve` and connect handlers for `dial_change` (updates atomic dial), `ban`/`unban` (updates local ban mirror + `cache.DeleteByIP`), and `config_invalidate` (triggers `LoadSecurityLists`).
3. Pass `cfg.Security.DialHMACSecret` (or key file path) into `redis.New(...)` instead of hardcoded `""`.
4. Add `${VAR}_FILE` lookup to `pubsub_signing.py:_expand_env_vars` (strip trailing `\r\n`, fail loudly if file missing or unreadable).
5. Update `dial_revert.py` to write `config:dial` + `config:dial:sig` atomically (pipeline/MULTI), publish signed `dial_change`, and remove `await redis.aclose()` on the shared app client.

#### Step 3 (REFACTOR — Fuzz & Docs)
- Run `FuzzVerifyPubSubHMAC` and `FuzzPubSubEnvelopeRoundtrip` (`10s` each).
- Document key rotation and `PUBSUB_HMAC_KEY_FILE` in `docs/fragments/phase-879b-pubsub-signed-dial.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/redis/... ./internal/server/...
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_pubsub_signing_parity.py -v
```

### Junior-Engineer Pitfalls
- **Cross-language HMAC match:** Verify exact separator bytes (`":"`), UTC integer seconds (not floats!), lowercase hex, and UTF-8 encoding between Python and Go.
- Never use `hmac.compare_digest` mismatch or `==` in Python / `bytes.Equal` in Go — always use `hmac.compare_digest` and `hmac.Equal`.

### Acceptance Criteria
- [ ] Cross-channel replay, stale timestamp (`>60s`), and duplicate nonce are rejected with telemetry.
- [ ] `Server.Serve` runs `PubSubHandler.Run(ctx)` and applies instant dial/ban updates.
- [ ] `redis.New` receives the real dial integrity key file/secret (never hardcoded `""`).
- [ ] `pubsub_signing.py` expands `_FILE` secrets and `dial_revert.py` updates `config:dial:sig` without closing the shared client.

### Out of Scope
- Fixing `redis_acl.conf.template`, `docker-compose.prod.yml` mounts, and `allkeys-lru` eviction (`882e`).

---

## Sub-Phase 879c: Fail-Safe `LoadSecurityLists`, `sliding_window.lua` `NOSCRIPT`/Bounds, `O(1)` `OffenseCounter` & RDAP/LRU Fixes (SMALL)

### Findings Closed & Invariant Impact
- **`[STATE-04]` (High — Go half)**, **`[STATE-05]` (High)**, **`[STATE-07]` (Low)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Observable Graceful Degradation (no silent blacklist wiping), Zero Unbounded Resource Growth (bounded ZSETs, no `SCAN` storms).

### Files & Symbols Touch List
- Modify: [pipeline_helpers.go](../../../internal/server/pipeline_helpers.go#L164-L191) (`LoadSecurityLists`)
- Modify: [server.go](../../../internal/server/server.go#L149-L154), [server.go](../../../internal/server/server.go#L752-L757)
- Modify: [client.go](../../../internal/redis/client.go#L394-L482)
- Modify: [sliding_window.lua](../../../internal/redis/scripts/sliding_window.lua#L30-L45)
- Modify: [offense_counter.go](../../../internal/security/offense_counter.go#L44-L66), [offense_counter.go](../../../internal/security/offense_counter.go#L129-L135)
- Modify: [rdap_enrichment.go](../../../internal/security/rdap_enrichment.go#L236-L289)
- Modify: [local.go](../../../internal/cache/local.go#L40-L47)

### Root Cause Walk-Through
1. **`[STATE-04]`** `LoadSecurityLists` replaces in-memory JA4 blacklists/whitelists/CIDRs with empty maps if Redis `SMEMBERS` fails, and overwrites static `proxy.yml` lists on `Reload()`.
2. **`[STATE-05]`** `client.go:394-482` never reloads `sliding_window.lua` SHA on `NOSCRIPT` after Redis failover/SCRIPT FLUSH; `sliding_window.lua` deletes keys when `ttl == 0`, lacks `{ip}` Redis Cluster hash tags, and allows unbounded ZSET cardinality; `OffenseCounter` runs a full-DB `SCAN` on every rate-limit hit plus non-atomic `INCR`+`EXPIRE` (leaving immortal keys on crash); `RDAPEnricher` never caches `rdap:ip:<ip>` and writes unread `ban_cidr:*` keys.
3. **`[STATE-07]`** `cache.LRU.Set` treats negative TTLs as immortal and has no `Clear()` method.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Write targeted unit tests in each package:
1. `TestLoadSecurityLists_PreservesLastKnownGoodOnRedisError`: load blacklist `{"bad_ja4"}` + static `proxy.yml` entry `{"static_ja4"}`, make Redis fail on reload, assert BOTH entries remain enforced and `ja4proxy_security_list_reload_errors_total` increments.
2. `TestSlidingWindow_ReloadsOnNOSCRIPTAndCapsZSET`: flush scripts in miniredis, call `SlidingWindow`, assert auto-reload succeeds; insert `max+50` items, assert `ZCARD <= max` and `ttl <= 0` returns error or clamps to `>= 1`.
3. `TestOffenseCounter_ZeroScanAndAtomicExpire`: fail test if mock/client sees `SCAN`; trigger 2 IPs in same `/24` and assert `O(1)` `SADD`/`SCARD` count == `2` with positive `TTL > 0`.
4. `TestRDAPEnricher_CachesResultInRedis`: perform 2 lookups for the same IP -> assert HTTP server hit **once**.
5. `TestLRU_NegativeTTLIgnoredAndClear`: call `Set("k", "v", -time.Second)` -> assert `Get("k")` misses; call `Clear()` -> assert map is empty.

#### Step 2 (GREEN — Code Fix Blueprint)
1. **`LoadSecurityLists`:** Fetch each Redis set into a fresh temp set; if **any** call returns an error, increment `metrics.SecurityListReloadErrorsTotal.Inc()`, log `ERROR`, and **retain the previous in-memory snapshot**! Always union static `proxy.yml` lists onto the loaded snapshot before atomic swap.
2. **`sliding_window.lua` + `client.go`:**
   - Wrap `EVALSHA` with `if err != nil && strings.Contains(err.Error(), "NOSCRIPT")` -> `SCRIPT LOAD` + retry once.
   - Use hash tags (`rate:{ip}:...`) so Redis Cluster places related keys in the same slot.
   - Inside Lua: clamp `ttl = math.max(1, tonumber(ARGV[3]) or 1)`, trim `ZREMRANGEBYRANK key 0 -(max_entries + 1)` when `ZCARD > max_entries`, and always run `EXPIRE key ttl`.
3. **`OffenseCounter`:** Replace `SCAN` with `SADD offense:subnet:{cidr} {ip}` + `EXPIRE` inside a tiny atomic Lua script (`INCR` + `EXPIRE` when `TTL == -1`, `SADD` + `SCARD` + `EXPIRE`).
4. **`RDAPEnricher`:** Write serialized result to `rdap:ip:<ip>` with configured TTL (default `24h`, negative cache `1h` on 404) and write auto-bans into the canonical `ja4proxy:ban_cidrs` set consumed by `Pipeline` (aligned with `881a`).
5. **`cache.LRU`:** If `ttl <= 0`, return immediately (do not store immortal entry). Add `Clear()` locking `mu`, clearing map/list.

#### Step 3 (REFACTOR — Fuzz & Docs)
- Run `FuzzLRUOperations` (`10s`) and add `docs/fragments/phase-879c-failsafe-lists-lua.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/redis/... ./internal/security/... ./internal/cache/... ./internal/server/...
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzLRUOperations$' -fuzztime=10s ./internal/cache/
```

### Junior-Engineer Pitfalls
- Remember: `lua` changes in `internal/redis/scripts/sliding_window.lua` must pass `make lint-lua` if `luacheck` is configured.
- In `OffenseCounter`, **always** use `netip.Prefix.Masked()` so `/24` keys are canonical (e.g. `198.51.100.0/24`, never `198.51.100.42/24`).

### Acceptance Criteria
- [ ] Redis error during `LoadSecurityLists` leaves prior in-memory lists and static `proxy.yml` lists untouched.
- [ ] `NOSCRIPT` triggers automatic `SCRIPT LOAD` + retry; `sliding_window.lua` enforces `ttl >= 1`, ZSET cap, and `{...}` hash tags.
- [ ] `OffenseCounter` makes zero `SCAN` calls and sets TTL atomically.
- [ ] `RDAPEnricher` caches `rdap:ip:<ip>` and `cache.LRU` ignores `ttl <= 0` and supports `Clear()`.

### Out of Scope
- Reaping expired `canonical_lists.py` entries on the Python side (`881c`).

---

## Sub-Phase 879d: `SyncAgent` Loop-Free `SetRaw` Inbound Apply, PEL `"0"` Drain, Signed `TTLMS` & mTLS Bounds (SMALL)

### Findings Closed & Invariant Impact
- **`[STATE-03]` (High)**, **`[MEM-05]` (Medium — `SyncAgent` half)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Zero Unbounded Resource Growth (stop infinite WAN ping-pong & mTLS goroutine leaks), Observable Graceful Degradation (no silent PEL drop).

### Files & Symbols Touch List
- Modify: [agent.go](../../../internal/cluster/sync/agent.go#L140-L447), [agent.go](../../../internal/cluster/sync/agent.go#L602-L675)
- Modify: [client.go](../../../internal/redis/client.go#L164-L299)
- Create: `internal/cluster/sync/agent_loop_test.go`

### Root Cause Walk-Through
1. `SyncAgent.processInbound` applies remote mutations using `rc.Set`/`SAdd`/`SRem`/`ZAdd`, which invoke `maybeSync()` — echoing every inbound event right back onto the outbound replication stream in an infinite cross-DC ping-pong loop!
2. `handlePendingMessages` reads stream ID `"0"` but discards entries instead of delivering and `XACK`ing them (permanent PEL blackhole).
3. `TTLMS` is unsigned/unvalidated, `OriginTS` has no max-age replay check, and a hardcoded `"test-zset"` backdoor exists in production code.
4. `SyncAgent` mTLS listeners lack `SetDeadline`, connection semaphores, and `io.LimitReader`, letting a stalled/malicious peer pin goroutines and RAM indefinitely.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/cluster/sync/agent_loop_test.go`:
1. `TestSyncAgent_InboundDoesNotEcho`: deliver a signed remote `set` event from `"dc-b"` to `"dc-a"` agent; assert the Redis write lands AND `"dc-a"` outbound stream length remains **`0`**.
2. `TestSyncAgent_SelfOriginDropped`: deliver event with `OriginDC == "dc-a"` to `"dc-a"`; assert ignored and `XACK`ed.
3. `TestSyncAgent_DrainsPendingPELOnStartup`: pre-populate an unACKed message in the consumer group's PEL (`"0"`), start agent, assert message is applied and `XPENDING` count drops to **`0`**.
4. `TestSyncAgent_RejectsStaleOriginTSAndTestZSet`: send event with `OriginTS = now - 10m` and key `"test-zset"` -> both rejected with metric increment.
5. `TestSyncAgent_mTLSListenerBounds`: connect >64 concurrent idle peers + send a 2 MiB oversized frame -> excess connections rejected immediately and oversized payload cut off at 1 MiB.

#### Step 2 (GREEN — Code Fix Blueprint)
1. Add `SetRaw`, `SAddRaw`, `SRemRaw`, `ZAddRaw` on `internal/redis/client.go` that execute the Redis write **without** calling `maybeSync()`. Call those methods exclusively from `SyncAgent.processInbound`, and drop any event whose `OriginDC == a.localDC`.
2. In `handlePendingMessages`, loop `XREADGROUP ... "0"` until empty, delivering each valid event via `processInbound` and calling `XACK` only after apply succeeds (or moving permanently malformed entries to a bounded DLQ counter + `XACK`).
3. Make `TTLMS` `int64` (covered by the HMAC signature!), reject `TTLMS < 0` or `time.Since(OriginTS) > 5*time.Minute`, and delete the `"test-zset"` branch completely.
4. Guard `SyncAgent` mTLS listeners with a buffered semaphore (`cap 64`), `conn.SetDeadline(time.Now().Add(10 * time.Second))`, and `io.LimitReader(conn, 1<<20)`.

#### Step 3 (REFACTOR — Propagation Sweep & Docs)
- Grep for `"test-zset"` across the entire repository to verify zero leftovers.
- Add `docs/fragments/phase-879d-sync-agent-hardening.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/cluster/sync/... ./internal/redis/...
```

### Junior-Engineer Pitfalls
- **Never** `XACK` a PEL message before `processInbound` succeeds — otherwise a transient Redis blip silently loses the replicated ban.
- Ensure `TTLMS` is included inside the canonical HMAC-signed payload bytes so an attacker cannot strip expiry or turn a 1-hour ban into a permanent one.

### Acceptance Criteria
- [ ] Inbound `SyncAgent` events never echo back onto the outbound stream.
- [ ] PEL `"0"` messages are drained and `XACK`ed on startup.
- [ ] Stale `OriginTS` (`>5m`), negative/tampered `TTLMS`, and `"test-zset"` are rejected.
- [ ] mTLS listener caps concurrency at `64`, deadlines at `10s`, and frame size at `1 MiB`.

### Out of Scope
- Disabling default-on `ja4proxy:dc:dc-a:sync:out` stream when sync is disabled (`883c`).

---

## Files to Modify

| File | Sub-Phase | Action |
| :--- | :--- | :--- |
| `internal/redis/client.go` | `879a`, `879b`, `879c`, `879d` | `MaxRetries: -1`, `50ms` timeouts, `DialHMACSecret`, `NOSCRIPT` reload, `*Raw` writes |
| `internal/security/circuit_breaker.go` | `879a` | Wire `RecordFailure`/`RecordSuccess` & state gauge |
| `internal/security/pipeline.go` | `879a` | Atomic zero-RTT `dial` cache & local ban mirror |
| `internal/redis/circuit_breaker_wiring_test.go` | `879a` | Create blackholed-Redis trip test |
| `internal/redis/pubsub.go` | `879b` | Channel-bound timestamped nonce-checked HMAC v2 |
| `internal/server/server.go` | `879b`, `879c` | Start `PubSubHandler.Run(ctx)`, pass dial key, union static lists |
| `management/api/pubsub_signing.py` | `879b` | Add `_FILE` expansion & canonical v2 HMAC |
| `management/tasks/dial_revert.py` | `879b` | Write `config:dial:sig`, publish signed event, stop closing shared client |
| `management/tests/test_pubsub_signing_parity.py` | `879b` | Create Go/Python HMAC parity & `_FILE` tests |
| `internal/server/pipeline_helpers.go` | `879c` | Preserve last-known-good lists on Redis error |
| `internal/redis/scripts/sliding_window.lua` | `879c` | `ttl >= 1`, ZSET cap, `{...}` cluster hash tags |
| `internal/security/offense_counter.go` | `879c` | Replace `SCAN` with `O(1)` subnet set + atomic Lua |
| `internal/security/rdap_enrichment.go` | `879c` | Cache `rdap:ip:<ip>` & align ban CIDR key |
| `internal/cache/local.go` | `879c` | Ignore `ttl <= 0`, add `Clear()` |
| `internal/cluster/sync/agent.go` | `879d` | `*Raw` apply, PEL `"0"` drain, signed `TTLMS`, remove `"test-zset"`, mTLS bounds |
| `internal/cluster/sync/agent_loop_test.go` | `879d` | Create echo-loop, PEL, replay, and mTLS bound tests |
