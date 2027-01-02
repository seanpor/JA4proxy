# Management Plane Security, MFA/Auth Hardening, SSRF Guards & Stream Bounds

## Goal

Eliminate synchronous `O(2^64)` IPv6 CIDR ban expansion DoS in the Management API, close all three MFA bypasses and the unauthenticated `O(N)` `bcrypt` bearer-token CPU DoS, escape SSE live-feed XSS under a nonce-based CSP while enforcing triage RBAC and reaping expired canonical-list entries, paginate all six unbounded `XRANGE` endpoints while multiplexing SSE over a single Redis reader, and close outbound SSRF, response-truncation, and `/0`-prefix trie-poisoning paths across `AbuseIPDB`, `NetBox`, `FeedDownloader`, `BuildRanger`, `webhook`, and `SafeResolver`. This phase enforces **Security Boundary Integrity** and **Zero Unbounded Resource Growth**.

---

## Junior Engineer Workflow & TDD Rules (Read Before Coding)

1. **Claim Lease:** Sync `main`, verify `git ls-remote --heads origin 'phase-881a*'`, push empty lease commit on `phase-881a-<slug>`, then flip `status: IN_PROGRESS` in `docs/phases/manifest.yaml` in your first real commit.
2. **Findings Register:** Register findings via `docker run --rm -v "$PWD":/src -w /src ja4proxy-tools python3 scripts/findings_register.py add ...` **before** editing code; complete the 5-point HIGH/CRITICAL Security-Fix Self-Review Checklist in every PR.
3. **Strict TDD & Container-Strict Tooling:** Red-Green-Refactor; run Python strictly inside `ja4proxy-tools` (never host Python!) and Go via `GOROOT=/snap/go/current /snap/go/current/bin/go`. Use `vi` for edits, add `docs/fragments/phase-881x-<slug>.md`, sign commits `Co-Authored-By: Gemini <noreply@google.com>`, and pass `make preflight`.

---

## Sub-Phase Decomposition

```mermaid
flowchart TD
    A["881a: Native CIDR Bans & /bans/{ip} Validation"] --> B["881b: Close 3 MFA Bypasses & O(1) Bearer Lookup"]
    B --> C["881c: Escape SSE XSS, Nonce CSP, RBAC & List Reaping"]
    C --> D["881d: Paginate 6 XRANGE Routes & Single-Reader SSE"]
    D --> E["881e: Outbound TI, NetBox, Feed & Webhook SSRF Guards"]
```

---

## Sub-Phase 881a: Native CIDR Trie Storage for `POST /api/v1/bans` (Eliminating `O(2^64)` IPv6 DoS) & Strict `/bans/{ip}` Validation (SMALL)

### Findings Closed & Invariant Impact
- **`[SEC-04]` (Critical)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Zero Unbounded Resource Growth (prevent OOM/hang on `/64` IPv6 ban), Security Boundary Integrity (prevent self-lockout bans on loopback/RFC 1918).

### Files & Symbols Touch List
- Modify: [bans.py](../../../management/api/routes/bans.py#L61-L145), [bans.py](../../../management/api/routes/bans.py#L234-L273)
- Modify: [models.py](../../../management/api/models.py#L149) (`BanCreateRequest`)
- Modify: [pipeline_helpers.go](../../../internal/server/pipeline_helpers.go) (load `ja4proxy:ban_cidrs` hash into `cidranger` trie)
- Create: `management/tests/test_bans_security.py`

### Root Cause Walk-Through
`POST /api/v1/bans` sets `_MAX_CIDR_PREFIX = 16` for both IPv4 **and** IPv6, then synchronously expands every IP in the prefix into a Python list (`2^64`–`2^112` entries for IPv6!). Even a routine operator `/64` IPv6 ban immediately hangs and OOM-kills the Management API. Meanwhile `POST /api/v1/bans/{ip:path}` skips IP format validation, private/loopback self-lockout checks, and `ttl` maximum bounds.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `management/tests/test_bans_security.py`:
1. `test_ban_ipv6_64_stored_as_single_cidr_entry`: POST `{"cidr": "2001:db8:abcd::/64", "ttl": 3600}` -> assert `201`/`200` in `<100ms`, zero host expansion, and Redis contains **1** canonical entry in `ja4proxy:ban_cidrs` (not `2^64` `ban:*` keys!).
2. `test_ban_rejects_too_broad_and_private_prefixes`: POST `0.0.0.0/0`, `10.0.0.0/8`, `127.0.0.0/8`, `::/0`, `2001:db8::/32` -> all return `400`/`422`.
3. `test_ban_path_validates_ip_private_and_max_ttl`: POST `/api/v1/bans/not-an-ip`, `/api/v1/bans/127.0.0.1`, `/api/v1/bans/203.0.113.5?ttl=999999999` -> all return `400`/`422`.

Run to confirm RED:
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_bans_security.py -v
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. In `management/api/routes/bans.py`:
   - Delete `_expand_cidr` host-list expansion completely!
   - Validate `net = ipaddress.ip_network(cidr, strict=False)`:
     - IPv4 minimum prefix `/16` (`net.prefixlen >= 16`).
     - IPv6 minimum prefix `/48` (`net.prefixlen >= 48`).
     - Reject loopback, unspecified, multicast, link-local, and (unless explicit `allow_private` admin override flag) RFC 1918 / ULA ranges.
   - Store a single hash field `HSET ja4proxy:ban_cidrs <canonical_cidr> <json_with_expires_at_reason_actor>` + publish signed invalidation event.
   - Enforce `ipaddress.ip_address(ip)`, same private-range guard, and `1 <= ttl <= MAX_BAN_TTL` (e.g. `30 * 86400`) on both `BanCreateRequest` (`models.py:149`) and `POST /api/v1/bans/{ip:path}`.
2. In `internal/server/pipeline_helpers.go`: load `ja4proxy:ban_cidrs` (skipping entries with `expires_at <= now`) directly into Go's `cidranger` trie on startup and `PubSubHandler` reload.

#### Step 3 (REFACTOR — Schema Doc & Fragment)
- Document `ja4proxy:ban_cidrs` in `docs/reference/REDIS_SCHEMA.md` and write `docs/fragments/phase-881a-native-cidr-bans.md`.

### Verification Commands
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_bans_security.py -v
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/server/... ./internal/security/...
```

### Junior-Engineer Pitfalls
- **Never** call `list(net.hosts())` or `for ip in net:` on an `ipaddress.IPv6Network` anywhere in Python — always store the CIDR prefix string itself and let Go's `cidranger` match it in `O(prefix_len)`.

### Acceptance Criteria
- [ ] `POST /api/v1/bans` stores IPv4 `/16`..`/32` and IPv6 `/48`..`/128` as a single canonical `ja4proxy:ban_cidrs` entry in `<100ms`.
- [ ] `0.0.0.0/0`, `::/0`, overly broad prefixes, loopback/private ranges, invalid IPs, and excessive TTLs return `400`/`422`.
- [ ] Go proxy enforces `ja4proxy:ban_cidrs` via `cidranger` and skips expired entries.

### Out of Scope
- Changing `DELETE /api/v1/compliance/dsar/{ip}` (`883a`).

---

## Sub-Phase 881b: Close All 3 MFA Bypasses, Atomic TOTP Replay/Lockout & `O(1)` Indexed Bearer Token Lookup (SMALL)

### Findings Closed & Invariant Impact
- **`[SEC-05]` (Critical)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Security Boundary Integrity (no MFA bypass, no brute-force/replay, no auth CPU DoS).

### Files & Symbols Touch List
- Modify: [mfa_totp.py](../../../management/api/routes/mfa_totp.py#L83-L154), [mfa_totp.py](../../../management/api/routes/mfa_totp.py#L210-L245)
- Modify: [tokens.py](../../../management/api/routes/tokens.py#L60-L106)
- Modify: [auth.py](../../../management/api/auth.py#L364-L438), [auth.py](../../../management/api/auth.py#L525-L564)
- Create: `management/tests/test_mfa_and_token_security.py`

### Root Cause Walk-Through
1. `GET /auth/mfa/totp/setup` mutates state and silently overwrites `mfa:totp:secret:{user}` without requiring existing MFA verification (CSRF / session hijack -> instant TOTP takeover!).
2. `POST /api/v1/tokens` mints long-lived bearer tokens using a pre-MFA session without `Depends(require_mfa_verified)`.
3. `require_mfa_verified` (`auth.py:525-564`) only checks TOTP enrollment — ignoring WebAuthn credentials.
4. TOTP verification lacks attempt rate-limiting/lockout and performs non-atomic `GET` + `SETEX` replay checks (two concurrent requests reuse the same 6-digit code).
5. `get_bearer_user` iterates over **every** stored bearer token running `bcrypt.checkpw` sequentially (`O(N)` CPU DoS from an unauthenticated caller).

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `management/tests/test_mfa_and_token_security.py`:
1. `test_totp_setup_requires_post_and_does_not_overwrite_active_secret`: `GET /auth/mfa/totp/setup` returns `405`; `POST` while TOTP already enrolled without `mfa_verified=True` returns `403`; initial `POST` writes `mfa:totp:pending:{user}`, leaving `mfa:totp:secret:{user}` unset until verified.
2. `test_token_mint_requires_mfa_verified`: pre-MFA session calling `POST /api/v1/tokens` returns `403`.
3. `test_require_mfa_verified_recognizes_webauthn`: user with WebAuthn enrolled (no TOTP) and `mfa_verified=False` receives `403`.
4. `test_totp_atomic_replay_and_lockout`: two concurrent `verify` calls with the same TOTP code -> **exactly 1** succeeds; 6 wrong guesses within 5m lock out verification with `429`.
5. `test_bearer_lookup_is_o1_single_bcrypt`: seed 50 tokens formatted `ja4p_<id>_<secret>`, send token #50, spy on `bcrypt.checkpw` call count -> assert call count == **`1`** (not `50`!).

Run to confirm RED:
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_mfa_and_token_security.py -v
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. **`mfa_totp.py`:**
   - Change `/auth/mfa/totp/setup` route decorator from `@router.get` to `@router.post`.
   - If user already has TOTP or WebAuthn enrolled, require `mfa_verified == True`.
   - Store setup secret under `mfa:totp:pending:{user}` (`EX 600`); promote atomically to `mfa:totp:secret:{user}` only after first valid code verification.
   - Use atomic `SET mfa:totp:used:{user}:{code} 1 NX EX 90` — reject if Redis returns `None`/falsy.
   - Rate-limit failed attempts using `INCR mfa:totp:fail:{user}` + `EXPIRE 300` (reject `>= 5` with `429 Too Many Requests`).
2. **`auth.py` & `tokens.py`:**
   - Update `require_mfa_verified` (`auth.py:525-564`) to check `mfa:totp:secret:{user}` **OR** `mfa:webauthn:credentials:{user}`.
   - Add `Depends(require_mfa_verified)` to `POST /api/v1/tokens` (`tokens.py:60-106`).
   - Mint new tokens as `ja4p_<16-hex-id>_<random-secret>` indexed in `HSET api:tokens <id> <record_with_bcrypt_hash>`. In `get_bearer_user`, parse `<id>`, perform single `HGET`, and execute **1** `bcrypt.checkpw` (for legacy unprefixed tokens, apply strict per-IP rate limiting + deprecation warning log).

#### Step 3 (REFACTOR — Security Checklist & Docs)
- Check `management/tests/` for any existing tests calling `GET /auth/mfa/totp/setup` and update to `POST` with proper MFA fixtures.
- Add `docs/fragments/phase-881b-mfa-token-hardening.md`.

### Verification Commands
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_mfa_and_token_security.py management/tests/ -q
```

### Junior-Engineer Pitfalls
- **Never** leak whether `<token_id>` exists via timing or distinct error messages — return identical `401 Invalid credentials` for missing ID and wrong secret.
- Keep `mfa:totp:pending:{user}` separate from `mfa:totp:secret:{user}` until the confirmation step succeeds, otherwise refreshing the setup page locks out an operator.

### Acceptance Criteria
- [ ] All 5 tests in `test_mfa_and_token_security.py` fail before fix and pass after.
- [ ] `GET /auth/mfa/totp/setup` returns `405`; `POST` requires verified MFA to rotate existing enrollment.
- [ ] `POST /api/v1/tokens` rejects pre-MFA sessions; WebAuthn-only users require MFA verification.
- [ ] Atomic `SET NX EX` blocks concurrent TOTP replay and 5 failed guesses return `429`.
- [ ] Bearer-token verification runs at most `1` `bcrypt.checkpw` for `ja4p_<id>_<secret>` tokens.

### Out of Scope
- Migrating password hashes from bcrypt to argon2id.

---

## Sub-Phase 881c: Escape SSE Live-Feed XSS, Nonce-Based CSP, Auditor RBAC Fixes & Expired Canonical-List Reaping (SMALL)

### Findings Closed & Invariant Impact
- **`[SEC-06]` (High)**, **`[STATE-04]` (High — Python half)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Security Boundary Integrity (prevent stored XSS -> admin session hijacking & auditor privilege escalation), State Consistency.

### Files & Symbols Touch List
- Modify: [events.py](../../../management/api/routes/events.py#L45-L135) (`_build_row`)
- Modify: [main.py](../../../management/api/main.py#L344-L348) (CSP header middleware)
- Modify: [partials.py](../../../management/api/routes/partials.py#L1246), [partials.py](../../../management/api/routes/partials.py#L1528), [partials.py](../../../management/api/routes/partials.py#L1564)
- Modify: [canonical_lists.py](../../../management/api/routes/canonical_lists.py#L254-L309)
- Create: `management/tests/test_xss_csp_rbac.py`

### Root Cause Walk-Through
1. `_build_row` in `events.py` interpolates attacker-influenced `ip`, `ja4`, `action`, `score`, and `ts_display` directly into HTML table rows without escaping — combined with `'unsafe-inline' 'unsafe-eval'` in `main.py:344-348`, any crafted event executes arbitrary JS inside an admin's browser (also contains a `ttl_seconds` typo bug).
2. `partials.py:1246, 1528, 1564` allow `Role.auditor` (read-only role!) to mutate/dismiss triage & intelligence findings.
3. `canonical_lists.py:254-309` filters expired entries out of API/UI responses without `SREM`ing them from Redis sets, leaving expired entries enforced indefinitely in Go!

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `management/tests/test_xss_csp_rbac.py`:
1. `test_sse_build_row_escapes_html_payload`: pass `ip="<img src=x onerror=alert(1)>"`, `ja4="<b>x</b>"`, `action="\" onclick=x"` to `_build_row`; assert raw `<img`, `<b>`, and unescaped `"` are absent and `&lt;img` is present.
2. `test_csp_has_no_unsafe_inline_or_unsafe_eval`: GET `/` or authenticated HTML page -> assert `Content-Security-Policy` header contains a per-request `'nonce-...'` and **neither** `'unsafe-inline'` nor `'unsafe-eval'`.
3. `test_auditor_cannot_dismiss_findings`: call triage/intelligence dismissal routes in `partials.py` as `Role.auditor` -> assert `403`.
4. `test_canonical_lists_reaps_expired_entries`: insert an expired entry into Redis list set + metadata, read via `canonical_lists`, assert entry is `SREM`'d from Redis and metadata deleted + invalidation published.

Run to confirm RED:
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_xss_csp_rbac.py -v
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. In `events.py:_build_row`: wrap **every** interpolated string with `html.escape(str(val), quote=True)` and fix the `ttl_seconds` field bug.
2. In `main.py:344-348`: generate `nonce = secrets.token_urlsafe(16)` per request (`request.state.csp_nonce`), emit `script-src 'self' 'nonce-{nonce}'` (removing `'unsafe-inline'` and `'unsafe-eval'`), and pass `nonce` into Jinja templates' `<script nonce="{{ request.state.csp_nonce }}">` tags.
3. In `partials.py:1246, 1528, 1564`: tighten role guard to `require_role(Role.analyst)` (or `Role.operator`/`Role.admin` matching repo convention).
4. In `canonical_lists.py:254-309`: whenever an expired entry is observed during list read/sweep, execute `SREM` + `DEL` metadata + publish signed invalidation event (plus register a lightweight periodic reap task).

#### Step 3 (REFACTOR — UI Rendering Check & Fragment)
- Verify all Jinja HTML page rendering tests pass (`management/tests/`), including `status_code == 200` with `"text/html"` in headers.
- Add `docs/fragments/phase-881c-xss-csp-rbac-reap.md`.

### Verification Commands
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_xss_csp_rbac.py management/tests/ -q
```

### Junior-Engineer Pitfalls
- Removing `'unsafe-inline'` breaks inline `<script>` tags lacking `nonce="{{ request.state.csp_nonce }}"` — grep `management/templates/` for `<script` and `on[a-z]+=` attributes and verify existing UI tests pass!

### Acceptance Criteria
- [ ] All fields in `_build_row` are HTML-escaped (`quote=True`) and `ttl_seconds` bug is fixed.
- [ ] CSP header omits `'unsafe-inline'` and `'unsafe-eval'` in favor of per-request nonces.
- [ ] `Role.auditor` receives `403` on triage/intelligence mutation routes.
- [ ] Expired `canonical_lists.py` entries are actively `SREM`'d from Redis and trigger invalidation.

### Out of Scope
- Changing Go `LoadSecurityLists` error handling (`879c`).

---

## Sub-Phase 881d: Paginate All 6 Unbounded `XRANGE` Endpoints & Multiplex `/api/v1/events` SSE via Single-Reader Broadcaster (SMALL)

### Findings Closed & Invariant Impact
- **`[MEM-04]` (High)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Zero Unbounded Resource Growth (prevent 256 MiB container OOM & Redis pool exhaustion).

### Files & Symbols Touch List
- Modify: [pack_builder.py](../../../management/compliance/pack_builder.py#L169)
- Modify: [compliance.py](../../../management/api/routes/compliance.py#L1070), [compliance.py](../../../management/api/routes/compliance.py#L1107)
- Modify: [connections.py](../../../management/api/routes/connections.py#L225), [connections.py](../../../management/api/routes/connections.py#L291), [connections.py](../../../management/api/routes/connections.py#L343)
- Modify: [events.py](../../../management/api/routes/events.py#L185)
- Modify: [redis_client.py](../../../management/api/redis_client.py#L153)
- Create: `management/tests/test_stream_bounds_and_sse.py`

### Root Cause Walk-Through
Six endpoints call `redis.xrange("events:connection")` **without `count=`**, loading 100k–1M+ stream entries into RAM at once and OOM-killing the 256 MiB management container. Meanwhile, each `/api/v1/events` SSE client holds its own blocking `XREAD(block=5000)` Redis connection; 20 open browser tabs exhaust `max_connections=20`, locking out **every** API request including login and healthchecks!

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `management/tests/test_stream_bounds_and_sse.py`:
1. `test_all_xrange_calls_pass_bounded_count`: seed fake Redis with `3500` events, hit each of the 6 routes while spying on `redis.xrange`; assert every `xrange` call supplies `count <= 1000` and total scanned events respect a hard cap (e.g., `max_events`).
2. `test_sse_broadcaster_multiplexes_30_clients_on_one_redis_conn`: open `30` concurrent SSE subscribers; assert **1** background `XREAD` loop feeds all 30 queues without exceeding Redis pool capacity, and a stalled slow subscriber drops oldest events cleanly via bounded `asyncio.Queue(maxsize=256)`.
3. `test_redis_pool_max_connections_ge_100`: assert `redis_client.py` configures `max_connections >= 100`.

Run to confirm RED:
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_stream_bounds_and_sse.py -v
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. Create a shared async generator helper `iter_stream_bounded(redis, stream, start="-", end="+", page_size=1000, max_items=50_000)`:
   - Calls `await redis.xrange(stream, min=cursor, max=end, count=page_size)`.
   - Advances `cursor = f"({last_id}"` (exclusive lower bound so entries never duplicate!).
   - Stops on empty batch or `yielded >= max_items`.
2. Replace all 6 bare `xrange("events:connection", ...)` calls with `iter_stream_bounded`.
3. Add a singleton `EventStreamBroadcaster` (started in app lifespan): 1 task runs `XREAD(block=5000, count=200)` and pushes events into each subscriber's `asyncio.Queue(maxsize=256)` via `put_nowait` (on `QueueFull`, drop oldest/increment `sse_dropped_events_total` and disconnect chronically stalled clients). Cap max concurrent SSE subscribers (e.g., `100`, returning `503` above cap).
4. Raise `max_connections` from `20` to `100` in `management/api/redis_client.py:153`.

#### Step 3 (REFACTOR — Propagation Sweep & Docs)
- Propagation sweep:
  ```bash
  grep -rn '\.xrange(' management/
  ```
  Verify zero calls lack `count=`.
- Write `docs/fragments/phase-881d-xrange-pagination-sse.md`.

### Verification Commands
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_stream_bounds_and_sse.py management/tests/ -q
```

### Junior-Engineer Pitfalls
- **Exclusive cursor syntax:** Redis `XRANGE` is inclusive on `min`; prefix `"("` before `last_id` (`f"({last_id}"`) on page 2+ or every page boundary duplicates one event!

### Acceptance Criteria
- [ ] Zero bare `.xrange(` calls without `count=` remain in `management/`.
- [ ] 30 concurrent SSE clients share **1** Redis reader task with bounded `Queue(maxsize=256)`.
- [ ] `redis_client.py` sets `max_connections >= 100`.
- [ ] All tests in `test_stream_bounds_and_sse.py` pass.

### Out of Scope
- Fixing `PackBuilder` field-name mismatches (`882d`).

---

## Sub-Phase 881e: Outbound TI, Feed, Webhook & `SafeResolver` SSRF/Truncation/`/0`-Prefix Hardening (SMALL)

### Findings Closed & Invariant Impact
- **`[SEC-07]` (High — outbound TI/SSRF/trie half)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Security Boundary Integrity (block SSRF/NAT64/CGNAT/token leaks), Accuracy Over Throughput (prevent `/0` blocklist outages and HTTP 500 -> `0` cache poisoning).

### Files & Symbols Touch List
- Modify: [abuseipdb.go](../../../internal/security/abuseipdb.go#L255-L291)
- Modify: [netbox.go](../../../internal/config/netbox.go#L51-L103)
- Modify: [feed_downloader.go](../../../internal/security/feed_downloader.go#L167)
- Modify: [blocklists.go](../../../internal/security/blocklists.go#L117-L142)
- Modify: [delivery.go](../../../internal/webhook/delivery.go#L286-L328)
- Modify: [safe_resolver.py](../../../src/analytics/ti_feeds/safe_resolver.py#L24-L108)
- Modify: [rest_generic.py](../../../src/analytics/ti_feeds/rest_generic.py#L194-L212)

### Root Cause Walk-Through
1. `AbuseIPDB.lookupAPI` caches score `0` for 24h on HTTP 401/429/500, lacks `io.LimitReader`, and panics if `r.redis == nil`.
2. `netbox.go` follows pagination `next` URLs blindly — permitting cleartext HTTP bearer-token exfiltration or cross-origin SSRF.
3. `feed_downloader.go:167` silently truncates feeds at `64 MiB` mid-line (`LimitReader`), leaving partial prefixes; `blocklists.go:117-142` (`BuildRanger`) accepts `/0` prefixes (blocking the entire internet!).
4. `webhook/delivery.go` allows `ProxyFromEnvironment` and omits `100.64.0.0/10` (CGNAT) and `64:ff9b::/96` (NAT64) SSRF blocks.
5. `safe_resolver.py` bypasses SSRF checks on IP-literal redirects, `100.64.0.0/10`, and `ValueError` exceptions; `rest_generic.py` reads unbounded HTTP response bodies.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Add targeted unit tests across Go (`internal/security`, `internal/config`, `internal/webhook`) and Python (`tests/unit/`):
1. `TestAbuseIPDB_Non200DoesNotCacheZeroAndNilRedisSafe`: mock HTTP 401 & 500 with `redis == nil`; assert no panic and no `0` cached for 24h.
2. `TestNetBox_RejectsCleartextAndCrossOriginNextURL`: return `next: "http://169.254.169.254/latest"` -> assert rejected without sending `Authorization` header.
3. `TestFeedDownloader_DetectsTruncationAndBuildRangerRejectsBroadPrefixes`: feed `0.0.0.0/0`, `::/0`, `10.0.0.0/7` -> all rejected by `BuildRanger`; `LimitReader` hitting `cap+1` bytes returns truncation error.
4. `TestWebhookIsPrivateIP_BlocksCGNATAndNAT64`: test `100.64.0.1`, `64:ff9b::169.254.169.254`, and `::ffff:127.0.0.1` -> all blocked; `Transport.Proxy == nil`.
5. `test_safe_resolver_blocks_ip_redirect_cgnat_and_value_error` + `test_rest_generic_clamps_response_body` (containerized pytest).

#### Step 2 (GREEN — Code Fix Blueprint)
1. **`abuseipdb.go`:** Check `if r.redis != nil` before caching; wrap `io.LimitReader(resp.Body, 256<<10)`; return error without caching whenever `resp.StatusCode != http.StatusOK`.
2. **`netbox.go`:** Parse `next` URL; verify `u.Scheme == "https"`, exact same host/port as configured base URL, and non-private resolved IP before issuing follow-up GET (disable automatic redirects or re-validate in `CheckRedirect`).
3. **`feed_downloader.go` & `blocklists.go`:** Read `maxBytes + 1` via `io.LimitReader`; if `len(body) > maxBytes`, return error (do not parse truncated line!). In `BuildRanger`, reject IPv4 prefix `< 8` and IPv6 prefix `< 16` with warning/error metric.
4. **`webhook/delivery.go`:** Set `Proxy: nil` on `http.Transport`; block `100.64.0.0/10`, `64:ff9b::/96`, `64:ff9b:1::/48`, and always call `addr.Unmap()` before checking private/link-local/loopback/multicast ranges.
5. **`safe_resolver.py` & `rest_generic.py`:** Fail closed on `ValueError` (never allow!), call `ip.ipv4_mapped or ip`, block `100.64.0.0/10` and `64:ff9b::/96` on both initial URL and redirect IP literals, and cap `rest_generic.py` streamed response reads at `256 * 1024` bytes (`raise` on overflow).

#### Step 3 (REFACTOR — Fuzz & Docs)
- Run `FuzzIsPrivateIP` and `FuzzBuildRanger` (`10s` each) inside Go.
- Write `docs/fragments/phase-881e-outbound-ssrf-guards.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/security/... ./internal/config/... ./internal/webhook/...
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzIsPrivateIP$' -fuzztime=10s ./internal/webhook/
GOROOT=/snap/go/current /snap/go/current/bin/go test -run='^$' -fuzz='^FuzzBuildRanger$' -fuzztime=10s ./internal/security/
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest tests/unit/ -k 'safe_resolver or rest_generic' -v
```

### Junior-Engineer Pitfalls
- **IPv4-mapped IPv6 bypass:** Always normalize with Go `addr.Unmap()` and Python `addr.ipv4_mapped or addr` **before** checking CIDR deny lists — otherwise `::ffff:169.254.169.254` evades IPv4 metadata checks!
- `net.Dialer.Control` in Go validates the resolved IP **at dial time**, closing DNS-rebinding TOCTOU windows.

### Acceptance Criteria
- [ ] `AbuseIPDB` never caches `0` on non-200 HTTP status and handles `redis == nil`.
- [ ] `NetBox` blocks cleartext/cross-origin `next` URLs without leaking tokens.
- [ ] `FeedDownloader` rejects truncated bodies and `BuildRanger` rejects IPv4 `< /8` / IPv6 `< /16` (including `/0`).
- [ ] Go `webhook` (`Proxy: nil`) and Python `SafeResolver` both block `100.64.0.0/10`, `64:ff9b::/96`, and IPv4-mapped addresses; `rest_generic.py` caps body at `256 KiB`.

### Out of Scope
- Webhook `Dispatcher.Run` loop and HMAC body alignment (`882a`).

---

## Files to Modify

| File | Sub-Phase | Action |
| :--- | :--- | :--- |
| `management/api/routes/bans.py` | `881a` | Store single canonical CIDR in `ja4proxy:ban_cidrs`; validate `/bans/{ip}` |
| `management/api/models.py` | `881a` | Prefix/private/TTL validators on `BanCreateRequest` |
| `internal/server/pipeline_helpers.go` | `881a` | Load `ja4proxy:ban_cidrs` into `cidranger` trie |
| `management/tests/test_bans_security.py` | `881a` | Create IPv6 CIDR DoS & validation tests |
| `management/api/routes/mfa_totp.py` | `881b` | `POST` setup, pending key, atomic `SET NX EX`, 5/5m lockout |
| `management/api/routes/tokens.py` | `881b` | Require `require_mfa_verified`; mint `ja4p_<id>_<secret>` |
| `management/api/auth.py` | `881b` | Check WebAuthn in `require_mfa_verified`; `O(1)` bearer lookup |
| `management/tests/test_mfa_and_token_security.py` | `881b` | Create MFA bypass & `O(1)` bcrypt tests |
| `management/api/routes/events.py` | `881c`, `881d` | Escape `_build_row` XSS; single-reader SSE broadcaster |
| `management/api/main.py` | `881c` | Per-request CSP nonces (drop `unsafe-inline`/`unsafe-eval`) |
| `management/api/routes/partials.py` | `881c` | Enforce analyst+ RBAC on dismissal routes |
| `management/api/routes/canonical_lists.py` | `881c` | Actively `SREM` & invalidate expired entries |
| `management/tests/test_xss_csp_rbac.py` | `881c` | Create XSS, CSP, RBAC, and list-reap tests |
| `management/compliance/pack_builder.py` | `881d` | Paginate `xrange` with `count=1000` |
| `management/api/routes/compliance.py` | `881d` | Paginate `xrange` with `count=1000` |
| `management/api/routes/connections.py` | `881d` | Paginate all 3 `xrange` calls with `count=1000` |
| `management/api/redis_client.py` | `881d` | Raise `max_connections` from `20` to `100` |
| `management/tests/test_stream_bounds_and_sse.py` | `881d` | Create bounded `XRANGE` & SSE fan-out tests |
| `internal/security/abuseipdb.go` | `881e` | Nil-Redis guard, HTTP 200 check, `LimitReader` |
| `internal/config/netbox.go` | `881e` | Same-origin HTTPS + SSRF check on pagination `next` |
| `internal/security/feed_downloader.go` | `881e` | Detect `LimitReader` truncation |
| `internal/security/blocklists.go` | `881e` | Reject IPv4 `< /8` and IPv6 `< /16` prefixes |
| `internal/webhook/delivery.go` | `881e` | `Proxy: nil`, block CGNAT/NAT64/mapped IPv6 |
| `src/analytics/ti_feeds/safe_resolver.py` | `881e` | Fail-closed IP-literal redirect, CGNAT, NAT64 guards |
| `src/analytics/ti_feeds/rest_generic.py` | `881e` | `256 KiB` body cap |
