# Zero-Trust Architectural, Code, and Operational Risk Audit — `JA4proxy`

---

## 1. Executive Risk Heat Map

| Audit Domain | Critical | High | Medium | Low | Total |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. TLS Parsing & Fingerprinting Accuracy vs. Performance** | 2 | 3 | 0 | 0 | **5** |
| **2. Memory, Concurrency & Resource Exhaustion (Go & Runtime)** | 1 | 3 | 2 | 0 | **6** |
| **3. Cybersecurity & Adversarial Evasion / Abuse** | 5 | 3 | 0 | 0 | **8** |
| **4. Redundancy, State Consistency, Detection & Failback** | 2 | 4 | 0 | 1 | **7** |
| **5. Observability & Silent-Failure Blind Spots** | 1 | 1 | 3 | 1 | **6** |
| **6. Privacy, Data Protection & Compliance Risk (GDPR / EU)** | 1 | 3 | 1 | 0 | **5** |
| **7. Testing, Verification & Operational Readiness Gaps** | 1 | 3 | 1 | 0 | **5** |
| **Total Verified Findings** | **13** | **20** | **7** | **2** | **42** |

### Top 3 Existential Threats to Core System Invariants

1. **Invariant #1 Collapse (Deterministic Accuracy & Zero Byte Drops) — Multi-Record TCP Coalescing Corrupts TLS Streams & `PolicyEngine` Silently Drops Sibling Predicates (`[TLS-01]`, `[TLS-03]`, `[SEC-03]`):**
   `ReassembleClientHello` ([forward.go](../../internal/server/forward.go#L174-L228)) assumes TCP reads align to TLS record boundaries. When a multi-record ClientHello (e.g., post-quantum X25519MLKEM768 >16 KiB) arrives with Record 1 + a partial Record 2 in the first `Read(buf)`, `io.ReadFull(clientConn, header)` reads mid-payload bytes from Record 2 as a TLS record header—either dropping valid connections under protocol lockdown or permanently discarding 5+ mid-stream bytes before forwarding to the backend. Simultaneously, `PolicyEngine` ([policy_engine.go](../../internal/security/policy_engine.go#L263-L294)) silently ignores sibling predicates (e.g., `cidr:`) whenever `all`/`any`/`not` is present in the same `match:` block, and `DecisionCache` ([pipeline.go](../../internal/security/pipeline.go#L904-L926)) caches `(IP, JA4)` `allow` verdicts for **30 minutes** *before* `ban:{ip}`, `RateLimiter`, `SNIAnalyzer`, and `BeaconingDetector` execute.
2. **Invariant #2 Collapse (Observable, Graceful Degradation) — Truncated Wiring Silently Disables 14+ Detection Subsystems, Pub/Sub, Stream Telemetry, and Redis Circuit Breaking (`[SEC-01]`, `[STATE-01]`, `[STATE-02]`, `[OBS-01]`):**
   `BuildPipelineConfig` ([pipeline_helpers.go](../../internal/server/pipeline_helpers.go#L50-L146)) stops mapping fields halfway through `PipelineConfig`, leaving Spamhaus DROP/EDROP feeds, Static IP Allowlist, Country Blacklist, ASN/Tor/Datacenter classification, FCrDNS, Beaconing, AbuseIPDB, RDAP, JA4X, TAP/JA4T consumers, and Auto-Escalation zero-initialized (`false`/`nil`), while `proxy.yml` schema drift leaves the Go Rate Limiter disabled. `PubSubHandler` and `CircuitBreaker.RecordFailure()` have **zero production callers**; a blackholed Redis stalls synchronous hot-path `GetString("ban:...")` + double `GetDial()` calls for **10–40 seconds per handshake** until `AcceptSem` saturates and drops all production traffic. Meanwhile, `EmitConnectionEvent` ([events.go](../../internal/server/events.go#L63)) aborts whenever `s.Dispatcher == nil` (default `webhooks.enabled: false`), emitting **zero** events to `events:connection`.
3. **Invariant #3 Collapse (Zero Unbounded Resource Growth) — Indefinite Tarpit Slot Pinning, Userspace Tarpit `EMFILE` Exhaustion, and `O(2^64)` IPv6 Ban Expansion OOM (`[MEM-01]`, `[MEM-02]`, `[SEC-04]`):**
   In `Server.Tarpit` ([tarpit.go](../../internal/server/tarpit.go#L91-L106)), per-iteration `SetReadDeadline(now + inactivity)` overwrites `SetDeadline(now + lifetime)`, defeating `MaxLifetimeSeconds` whenever 1 byte trickles within 60s and pinning up to 50% of global `AcceptSem` slots indefinitely. Downstream, `tarpit-server.py` ([tarpit-server.py](../../src/tarpit/tarpit-server.py#L98-L105)) accepts unbounded TCP sockets before `async with sem:`, exhausting container FDs (`EMFILE`). In the Management API, `POST /api/v1/bans` ([bans.py](../../management/api/routes/bans.py#L61-L108)) applies IPv4's `/16` prefix limit to IPv6 and executes `[str(ip) for ip in network]` on a `/64` (`2^64` addresses), instantly hanging and OOM-killing the control plane.

---

## 2. Detailed Findings Register

### Domain 1: TLS Parsing & Fingerprinting Accuracy vs. Performance

#### `[TLS-01]` Multi-Record `ReassembleClientHello` TCP-Coalescing Framing Desync, Mid-Stream Byte Loss, and 1–3 Byte Handshake-Header Fragmentation Evasion
- **Severity & Likelihood:** **Critical** (High likelihood — triggered organically by post-quantum ML-KEM / large-extension TLS 1.3 handshakes >16 KiB over real TCP segmentation, and trivially weaponized in 2 packets for 100% JA4 evasion).
- **Location:** [forward.go](../../internal/server/forward.go#L144-L235) (`Server.ReassembleClientHello`), [server.go](../../internal/server/server.go#L548-L580) (`Server.HandleConn`).
- **Failure / Exploit Scenario:**
  - **Path A (Legitimate PQ TLS Connection Drop / Mid-Stream Byte Loss):**
    1. A client sends a valid 20 KiB PQ ClientHello split across Record 1 (`5 + 16384` bytes) and Record 2 (`5 + 3616` bytes).
    2. Kernel TCP coalesces Record 1 + the first 2,000 bytes of Record 2 into `HandleConn`'s initial `clientConn.Read(buf)` (`len(data) == 18389`; 1,621 bytes of Record 2 remain unread in `clientConn`).
    3. `ReassembleClientHello` checks Record 1 (`want = 16389`); `len(data) < want` is false.
    4. At line 176, `currentHandshake := len(data) - 5` miscounts Record 2's 5-byte TLS record header as handshake payload (`18384 < totalHandshakeWanted`), then enters the loop at line 186 and calls `io.ReadFull(clientConn, header)` at line 191—reading 5 bytes from **byte offset 1,995 inside Record 2's body** instead of a record boundary.
    5. Under default protocol lockdown (`header[0] != 0x16`), line 204 returns `data[:0]` and `HandleConn` **drops the valid TLS connection**. When `lockdown == false` (or if `io.ReadFull(clientConn, body[:nextLen])` times out mid-read at line 214), all bytes read into local `header` and `body` before `break` are **discarded without appending to `data`**, permanently losing bytes from the TCP stream sent to `backendConn`.
    6. Conversely, if Record 1 (`5+500`) + Record 2 (`5+500`) arrive together (`len(data)=1010`, 1,000 handshake bytes) and a 4-byte Record 3 (`totalHandshakeWanted=1004`) trails by 1ms, `currentHandshake = 1010 - 5 = 1005 >= 1004` exits early without reading Record 3, causing `ParseClientHello` to fail with `ErrTruncated`.
  - **Path B (2-Packet Total JA4/SNI Evasion):**
    1. Attacker sends TCP Packet 1 containing a valid 1-byte TLS Handshake record: `\x16\x03\x01\x00\x01\x01` (`recordLen = 1`, HandshakeType = `0x01` ClientHello, total 6 bytes), followed 2ms later by Packet 2 containing Record 2 with the remaining 3-byte uint24 length and malicious ClientHello.
    2. `ReassembleClientHello` sees `want = 6 == len(data)`, then hits line 174: `if len(data) >= 9` — **false** (`6 < 9`), returning immediately without reading Packet 2.
    3. `ParseClientHello` returns `ErrTruncated`; `JA4` and `SNI` remain `""`, bypassing JA4 blacklists, SNI DGA/malicious rules, and JA4 rate limiters, while `Forward()` seamlessly streams both packets to the upstream TLS server, which reassembles the valid record-fragmented handshake.
- **Impact on Invariants:** Directly violates **Invariant #1 (Accuracy Over Throughput)**: drops mid-stream bytes, drops legitimate multi-record TLS 1.3 clients, and permits trivial 2-packet fingerprint evasion.
- **Actionable Remediation:**
  1. Rewrite `ReassembleClientHello` as a pure record-walking state machine over a single growable `raw` buffer (capped at `65536` bytes): never read into side buffers (`header`/`body`) before appending; read directly into `raw[len(raw):cap]` so **every byte ever read from `clientConn` is preserved in `raw`**.
  2. Walk complete TLS records (`pos + 5 + recLen <= len(raw)`) to compute exact accumulated handshake payload bytes (`sum(recLen)`) and read additional bytes whenever accumulated handshake bytes `< 4` (so split 4-byte handshake headers are completed) or `< 4 + handshakeLen`, rejecting zero-length handshake records (`recLen == 0`, RFC 8446 §5.1) and oversized records (`recLen > 16384`).
  - **Verification Gate:** Extend `TestInvariant_Splice_HomomorphicChunkSlicingAndReplay` in [splice_invariant_test.go](../../cmd/ja4pd/splice_invariant_test.go#L55) to split 1–3 record ClientHellos (up to 48 KiB, including 1-byte first records `\x16\x03\x01\x00\x01\x01`) across arbitrary TCP chunk sizes `(1..32768)` and assert **both** `bytes.Equal(backendReceived, clientSent)` and `connCtx.JA4 == expectedJA4`.

---

#### `[TLS-02]` `ParseClientHello` Multi-Record Coalescing Bypasses RFC 8446 16 KiB Record Limit & Zero-Length Checks, Plus Asymmetric `unsafe.String` Buffer Aliasing
- **Severity & Likelihood:** **High** (Medium-High likelihood — parser differential exploitable via multi-record framing; latent memory-corruption hazard for any direct `ParseClientHello` caller reusing buffers).
- **Location:** [parser.go](../../internal/tls/parser.go#L43-L98), [parser.go](../../internal/tls/parser.go#L297), [parser.go](../../internal/tls/parser.go#L349), [parser.go](../../internal/tls/parser.go#L419-L421).
- **Failure / Exploit Scenario:**
  1. In `ParseClientHello`, the single-record path enforces `if recordLen > 16384 { return nil, errors.New("TLS record too large") }` (line 86). However, the multi-record loop (lines 47–58) never checks `recLen > 16384` or `recLen == 0`. Sending a 20,000-byte record followed by a 5-byte empty record `\x16\x03\x03\x00\x00` yields `recordCount == 2`, bypassing the 16 KiB check and producing a JA4 fingerprint for a stream that compliant TLS servers reject with `record_overflow` / `unexpected_message`.
  2. When `recordCount > 1` (lines 68–75), `ParseClientHello` clones `info.SNI` and `info.ALPNProtocols` via `strings.Clone`. When `recordCount == 1` (line 97, >99.9% of traffic), `parseSNI` and `parseALPN` construct strings via `unsafe.String(unsafe.SliceData(b), len(b))` pointing directly into the caller's `data` slice (and `info.CompressionMethods` / `info.Raw` sub-slice `data`). Although `PopulateTLSFingerprints` currently copies strings via `sanitizeString`/`cloneStringSlice`, any direct caller of `ParseClientHello` on pooled/mmap buffers (such as `afpacket` or test/CLI callers) suffers silent immutable-string corruption when `data` is reused.
- **Impact on Invariants:** Compromises **Invariant #1 (Accuracy)** via parser differentials and violates Go string immutability invariants under buffer reuse.
- **Actionable Remediation:**
  1. Inside the multi-record loop in [parser.go](../../internal/tls/parser.go#L51-L55), enforce `if recLen == 0 || recLen > 16384 { return nil, errors.New("invalid TLS handshake record length") }` and validate `data[pos+1] == 0x03`.
  2. Replace `unsafeString(name)` in `parseSNI` and `parseALPN` with `string(name)` (a single ~15–30 byte heap copy, or stack-allocated arena) and remove `unsafe` from `internal/tls/parser.go`, eliminating the asymmetric aliasing footgun completely.
  - **Verification Gate:** Unit + `-race` test that calls `ParseClientHello(buf)` on a single-record ClientHello, overwrites `buf` with `0xFF`, and asserts `info.SNI` and `info.ALPNProtocols` remain unchanged; differential fuzz assertion rejecting `recLen == 0` and `recLen > 16384` across multi-record inputs.

---

#### `[TLS-03]` Declarative `PolicyEngine` Silently Drops Sibling Leaf Predicates on Combinator Nodes (`all`/`any`/`not`) and Enforces Inverted De Morgan Country Negation
- **Severity & Likelihood:** **Critical** (High likelihood — standard YAML policy authoring causes silent global allow/bypass or global outage without any config error or warning).
- **Location:** [policy_engine.go](../../internal/security/policy_engine.go#L263-L294) (`compilePolicyMatch`), [policy_engine.go](../../internal/security/policy_engine.go#L726-L762) (`matchPolicyNode`), [loader.go](../../internal/config/loader.go#L1080-L1241) (`validatePolicyMatch`).
- **Failure / Exploit Scenario:**
  1. An operator authors a partner-allow rule mixing a sibling predicate and an `any:` combinator (explicitly permitted by `PolicyMatchYAML` and accepted without error by `validatePolicyMatch`):
     ```yaml
     match:
       cidr: "198.51.100.0/24"
       any:
         - sni: "api.corp.example"
         - sni: "sso.corp.example"
     action: allow
     bypass_tls_enforcer: true
     ```
  2. `compilePolicyMatch` compiles `cidr` into `node.preds`, then executes `else if m.Any != nil { node.kind = nodeAny ... }`. (If a rule specifies both `all:` and `not:`, `else if` also silently drops `not:`!)
  3. At runtime, `matchPolicyNode` switches on `n.kind`: `case nodeAny:` iterates `n.children` and **never evaluates `n.preds`**. Every internet host (`0.0.0.0/0`) sending `SNI: api.corp.example` matches `allow` + `bypass_tls_enforcer: true`. Conversely, on a `block` rule with `sni: "internal.admin"` + `not: {cidr: "10.0.0.0/8"}`, `sni` is dropped and 100% of external customer traffic is blocked.
  4. **Inverted De Morgan Country Check:** In [loader.go](../../internal/config/loader.go#L1234-L1238), `validatePolicyMatch` rejects `not: {country: ["US"]}` unless `m.Not.CountryKnown == true` (inside `not:`). When the operator writes `not: {country_known: true, country: ["US"]}`, `n.child` evaluates `(Country != "" && Country == "US")`, which is `false` when `Country == ""` (GeoIP miss), so `nodeNot` returns `!false == true` — **matching 100% of unknown-country traffic**, the exact opposite of the guardrail's stated purpose!
- **Impact on Invariants:** Directly violates **Invariant #1 (Accuracy)** and **Security** — causes catastrophic false-allow bypasses or false-block outages.
- **Actionable Remediation:**
  1. In `matchPolicyNode` ([policy_engine.go](../../internal/security/policy_engine.go#L726)), evaluate `for i := range n.preds { if !evalPolicyPred(&n.preds[i], conn) { return false } }` **before** the `switch n.kind`, and in `compilePolicyMatch` either compile simultaneous `All` + `Any` + `Not` + leaf `preds` into a single `nodeAll` parent or reject >1 combinator key in the same `match:` map at `validatePolicyMatch`.
  2. Fix `validatePolicyMatch` ([loader.go](../../internal/config/loader.go#L1234)) so `country_known: true` is required on the **enclosing parent `match:`** (`m.CountryKnown != nil && *m.CountryKnown`), not inside `m.Not`.
  - **Verification Gate:** Property-based test in `internal/security/policy_engine_test.go` comparing `PolicyEngine.Evaluate` against a naive recursive reference evaluator over randomly generated ASTs mixing sibling predicates with `all`/`any`/`not` and `Country == ""`.

---

#### `[TLS-04]` Cross-Component TLS Parser Differentials Between `ja4pd`, `ja4-tap`, and `SNIAnalyzer`
- **Severity & Likelihood:** **High** (High likelihood — trivial single-byte record header edit blinds `ja4-tap`, while valid IPv6/FQDN/SRV SNIs trigger +100 false bans in `SNIAnalyzer`).
- **Location:** [tlsparse.go](../../internal/tap/tlsparse.go#L13), [tlsparse.go](../../internal/tap/tlsparse.go#L88-L132), [parser.go](../../internal/tls/parser.go#L81-L110), [sni_analyzer.go](../../internal/security/sni_analyzer.go#L58-L95), [sni_analyzer.go](../../internal/security/sni_analyzer.go#L152-L163), [pipeline_helpers.go](../../internal/server/pipeline_helpers.go#L65).
- **Failure / Exploit Scenario:**
  1. **TAP Evasion via Record Version `0x0304`:** `ja4-tap` ([tlsparse.go](../../internal/tap/tlsparse.go#L88)) aborts (`fatal: true`) if `legacy_record_version > 0x0303`, and caps `maxHandshakeBytes = 16384`. Both `ja4pd` ([parser.go](../../internal/tls/parser.go#L81-L97), which ignores `data[1:3]` and allows 64 KiB) and OpenSSL/Go `crypto/tls` servers accept `0x0304` in the TLS record header—allowing an attacker to evade passive TAP OS/JA4T/ban-intent correlation completely with 1 modified byte (`16 03 04 ...`). Conversely, `ja4-tap` skips leading non-ClientHello handshake messages (`HelloRequest`), whereas `ja4pd` fails open with `ErrNotClientHello`.
  2. **`SNIAnalyzer` False-Positive `+100` Hard Bans:** In `SNIAnalyzer.Analyze` ([sni_analyzer.go](../../internal/security/sni_analyzer.go#L58-L95)), `CanonicalizeSNI` checks `maliciousSNIRegex` (`^[a-z0-9]([a-z0-9-]{0,61}...`) *before* `net.ParseIP(sni)`. IPv6 literals (`2001:db8::1` or `[2001:db8::1]`), valid trailing-dot FQDNs (`api.example.com.`), and internal underscore hostnames (`_grpc.corp.internal`, which `sniPolicyValid` in `pipeline_helpers.go:384` explicitly treats as valid) fail `maliciousSNIRegex` and receive `malicious_sni` (`Score: +100` -> instant `ban` at high dial!). Furthermore, `BuildPipelineConfig` ([pipeline_helpers.go](../../internal/server/pipeline_helpers.go#L65)) builds `ExpectedHostnames` without lowercasing entries, so mixed-case config entries (`Backend.Internal`) never match lowercased `sni` and always fire `unexpected_sni` (+15).
- **Impact on Invariants:** Compromises **Invariant #1 (Accuracy)** — causes false-positive bans on RFC-valid traffic and trivial TAP sensor evasion.
- **Actionable Remediation:**
  1. Unify TLS record-layer extraction between `internal/tls` and `internal/tap` (`maxHandshakeBytes = 65536`, accept record versions `0x0300..0x0304`).
  2. In `SNIAnalyzer.Analyze`, strip a single trailing dot, check IPv4/bracketed-IPv6 literals *before* `maliciousSNIRegex`, permit underscores in non-terminal labels if `sniPolicyValid` allows them, and lowercase all `ExpectedHostnames` keys in `BuildPipelineConfig`.
  - **Verification Gate:** Cross-parser parity fuzz test asserting `ja4-tap` and `ja4pd` extract identical `ClientHello` payloads on arbitrary inputs; unit tests for IPv6 literals, trailing-dot FQDNs, underscores, and mixed-case `ExpectedHostnames`.

---

#### `[TLS-05]` QUIC Initial Decryption & `ComputeJA4Q` Cryptographically Broken and Non-Deterministic
- **Severity & Likelihood:** **High** (Certain — 100% of real RFC 9000/9001 QUIC Initial packets fail decryption, and any parsed features produce unstable per-connection hashes).
- **Location:** [decoder.go](../../internal/quic/decoder.go#L79-L87), [decoder.go](../../internal/quic/decoder.go#L180-L279), [keylog.go](../../internal/quic/keylog.go#L147-L189), [clienthello.go](../../internal/quic/clienthello.go#L39-L48), [ja4q.go](../../internal/quic/ja4q.go#L37-L113).
- **Failure / Exploit Scenario:**
  1. **Broken RFC 9001 Cryptography:** QUIC Initial packets are encrypted using deterministic keys derived via `HKDF-Extract(initial_salt, client_dcid)` (`0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a` for v1; `0x0dede3def700a6db819381be6e269dcbf9bd2ed9` for v2) plus AES-ECB header-protection removal (`quic hp`). Instead, `decoder.go:252` demands a static `QUIC_SECRET_LOG` file containing `QUIC_SECRET_CLIENT_HANDSHAKE_TRAFFIC_SECRET` (a post-ClientHello per-session secret unavailable to a passive sensor), `keylog.go:168` uses `"HKDF-Expand-Label:tls13 quic key"` instead of RFC 8446's `"tls13 quic key"`, header protection is never removed, packet numbers are not XORed into the IV, and `ad` is empty (`var ad []byte`). Zero real-world QUIC packets can ever be decrypted.
  2. **GREASE & Extension-Permutation Accuracy Failure:** `ParseClientHelloFeatures` ([clienthello.go](../../internal/quic/clienthello.go#L43-L46)) skips cipher suites entirely, and `computeJA4QHash` ([ja4q.go](../../internal/quic/ja4q.go#L78-L112)) neither strips RFC 8701 GREASE values (`0x?a?a`) nor sorts extensions—and `ComputeJA4Q` embeds raw unsanitized `SNI` directly into `{ver}_{sni}_{hash}`. Because Chrome/Edge/Firefox randomize GREASE and permute extension order on every handshake, identical clients produce a different `JA4Q` on every connection.
  3. **4,096-Packet UDP Spoof DoS:** `DecodeInitial` ([decoder.go](../../internal/quic/decoder.go#L180-L198)) inserts every new DCID into `d.active` before validating cryptography, capping at `MaxActive = 4096` (and `FlushEvicted` compares `time.Now()` to capture `ci.Timestamp`). A 300 KB burst of 4,096 spoofed `0x80` UDP packets fills `d.active` and blinds QUIC tracking for 30s.
- **Impact on Invariants:** Violates **Invariant #1 (Accuracy)**, **Security** (unnecessary `SSLKEYLOGFILE` secret exposure on a `CAP_NET_RAW` sensor), and **Resource Stability**.
- **Actionable Remediation:**
  1. Remove `KeyLog` / `QUIC_SECRET_LOG` entirely; implement standard RFC 9001 §5.2–5.4 Initial key derivation from `DCID` + `initial_salt` (v1 & v2), header protection removal, and multi-packet `CRYPTO` frame reassembly.
  2. Replace custom `ComputeJA4Q` with canonical FoxIO `JA4` (`proto = 'q'`) sharing `internal/tls`'s GREASE-filtered, sorted-cipher/sorted-extension `ComputeJA4` implementation.
  3. Evict LRU entries when `len(d.active) >= MaxActive` using packet capture timestamps (`ci.Timestamp`).
  - **Verification Gate:** Unit test decrypting a real RFC 9001 §A.2 QUIC v1 Initial test-vector packet (and a real `curl --http3` / Chrome capture) without any keylog file, asserting canonical `q13d...` JA4 output stability across GREASE permutations.

---

### Domain 2: Memory, Concurrency & Resource Exhaustion (Go & Runtime)

#### `[MEM-01]` Tarpit `MaxLifetimeSeconds` Ceiling Defeated by Per-Read `SetReadDeadline` Overwrite + Shared `AcceptSem` Starvation
- **Severity & Likelihood:** **Critical** (High likelihood — default `tarpit-server.py` drips 1 byte/sec, so any tarpitted bot trickling 1 byte every <60s holds slots forever and starves 50% of `AcceptSem`).
- **Location:** [tarpit.go](../../internal/server/tarpit.go#L88-L122) (`Server.Tarpit`), [server.go](../../internal/server/server.go#L351-L393) (`ServeListener` / `AdmitConn`).
- **Failure / Exploit Scenario:**
  1. `Server.Tarpit` computes `deadline := time.Now().Add(lifetime)` (`300s`) and calls `clientConn.SetDeadline(deadline)` and `tarpitConn.SetDeadline(deadline)` (lines 91–93).
  2. Immediately afterward, two `copyOne` goroutines start. On iteration 1 (line 99), `src.SetReadDeadline(time.Now().Add(inactivity))` (`60s`) and `dst.SetWriteDeadline(time.Now().Add(inactivity))` (line 104) **overwrite Go's underlying socket read and write deadlines**, permanently erasing `deadline`!
  3. Because `tarpit-server.py` writes 1 byte/sec (or if `TARPIT_DURATION` > 300s / slow client recv window) and a malicious client trickles 1 byte every 45s, both read and write deadlines continually roll forward `now + 60s` past `300s` forever.
  4. Because `Tarpit` runs *inside* `HandleConn` while holding a global `AcceptSem` token (`MaxConnections = 1000` default vs `Tarpit.MaxActiveConnections = 500`), 167 attacker IPs (`3` conns/IP) permanently consume 500 `AcceptSem` tokens, 1,500 goroutines, and 1,000 FDs—cutting legitimate proxy capacity in half (or 100% outage if `max_concurrent_connections >= max_connections`).
- **Impact on Invariants:** Violates **Invariant #3 (Zero Unbounded Resource Growth)** and **Availability / Throughput**.
- **Actionable Remediation:**
  1. Clamp every per-I/O deadline in `copyOne` against the hard lifetime ceiling:
     ```go
     stepDeadline := time.Now().Add(inactivity)
     if stepDeadline.After(deadline) {
         stepDeadline = deadline
     }
     _ = src.SetReadDeadline(stepDeadline)
     ```
     and run a `time.AfterFunc(lifetime, func() { _ = clientConn.Close(); _ = tarpitConn.Close() })` hard timer (`defer timer.Stop()`).
  2. Release the primary `AcceptSem` token upon transitioning into `Tarpit` (gating tarpitted sockets strictly on their dedicated `TarpitConcurrent` budget, capped at `<= MaxConnections / 4`), or implement in-process zero-backend tarpitting (`TCP_WINDOW_CLAMP` / `SO_RCVBUF` + single timer wheel) eliminating the second TCP socket and 2 extra goroutines per attacker.
  - **Verification Gate:** Regression test with `InactivityTimeoutSeconds = 2`, `MaxLifetimeSeconds = 3` where both client and tarpit peer write 1 byte every 500ms; assert `Tarpit()` terminates within `<= 3.5s` and `TarpitConcurrent == 0`.

---

#### `[MEM-02]` Userspace `tarpit-server.py` Unbounded `accept()` Coroutine/FD Exhaustion (`EMFILE`) and Unread Receive-Buffer Memory Growth
- **Severity & Likelihood:** **High** (High likelihood — triggered whenever concurrent tarpitted connections exceed `TARPIT_MAX_CONNECTIONS` or container `RLIMIT_NOFILE`).
- **Location:** [tarpit-server.py](../../src/tarpit/tarpit-server.py#L51-L106), [docker-compose.prod.yml](../../deploy/docker/docker-compose.prod.yml#L249-L271).
- **Failure / Exploit Scenario:**
  1. `asyncio.start_server(limited_handler, "0.0.0.0", TARPIT_PORT)` accepts every incoming TCP socket in the event loop *before* entering `async with sem:` (`Semaphore(1000)` at line 101). Overflow connections are never closed; they accumulate open FDs + coroutines queued on `sem`.
  2. `handle_tarpit_connection` never reads from `reader` and sets neither `SO_RCVBUF` nor `TCP_WINDOW_CLAMP`, allowing attackers to fill kernel `rmem` + `StreamReader` buffers on every trapped socket (`128M` container limit).
  3. With no `ulimits.nofile` in `docker-compose.prod.yml`, hitting soft `nofile = 1024` triggers `EMFILE`, breaking `start_http_server(9099)` (`0.0.0.0:9099`, unauthenticated) and causing Docker healthchecks to restart-loop the tarpit container.
- **Impact on Invariants:** Violates **Invariant #3 (FD & Memory Stability)** and **Invariant #2 (Observable Degradation)**.
- **Actionable Remediation:** Replace `asyncio.Semaphore` queueing with an atomic active-connection check that immediately calls `writer.close(); await writer.wait_closed()` on overflow; clamp `SO_RCVBUF` to `1024` bytes and drain/discard `reader.read(4096)` non-blockingly; bind metrics to loopback or require auth; set `ulimits.nofile: {soft: 65535, hard: 65535}` on `proxy`, `haproxy`, `redis`, and `tarpit` in `docker-compose.prod.yml`.
  - **Verification Gate:** Load test opening `TARPIT_MAX_CONNECTIONS + 500` concurrent sockets against `tarpit-server.py` and asserting `/proc/<pid>/fd` count stays `<= TARPIT_MAX_CONNECTIONS + 32` and `:9099` remains responsive.

---

#### `[MEM-03]` Unbounded Initial Write Stall, Half-Close Truncation, Userspace Double-Buffering (`64 KiB/conn`), and Single-Backend `TIME_WAIT` Port Exhaustion in `Server.Forward`
- **Severity & Likelihood:** **High** (High likelihood at >470 conn/s to a single backend VIP or during upstream backpressure).
- **Location:** [forward.go](../../internal/server/forward.go#L25-L99) (`Server.Forward`).
- **Failure / Exploit Scenario:**
  1. **Missing Initial Write Deadline (lines 62, 69):** After `net.DialTimeout` succeeds, `backendConn.Write(hdr)` and `backendConn.Write(initialData)` execute with **no write deadline**. An accepted-but-stalled backend (zero TCP window) pins `HandleConn`, 2 FDs, and 1 `AcceptSem` token forever.
  2. **Half-Close Data Loss (lines 93–95):** When either side sends `FIN` (`io.EOF`), `cp` immediately calls `dst.Close()` and `src.Close()` instead of `(*net.TCPConn).CloseWrite()`, aborting in-flight TLS alerts/responses travelling in the opposite direction.
  3. **64 KiB/Conn Pool Retention & Defeated `splice(2)` (lines 75–92):** Although `HandleConn` returned its 32 KiB buffer early (`JA4PROXY-2026-0114`), `Forward` immediately checks out **two** 32 KiB `BufferPool` buffers (64 KiB/conn; 640 MiB at 10k conns) for the entire connection lifetime and copies bytes in userspace, bypassing Go's zero-copy kernel `splice(2)` (`io.Copy` on `*net.TCPConn`).
  4. **Ephemeral Port Exhaustion (`EADDRNOTAVAIL`):** Dialing a single `BackendHost:BackendPort` shares a fixed 3-tuple `(local_ip, backend_ip, backend_port)`. With ~28,232 default Linux ephemeral ports and 60s `TIME_WAIT`, sustained throughput above **~470 conn/s** exhausts all local ports (`cannot assign requested address`).
- **Impact on Invariants:** Compromises **Invariant #1 (Zero Dropped Bytes on Half-Close)**, **Invariant #3 (Goroutine/FD/Memory Stability)**, and **Throughput**.
- **Actionable Remediation:**
  1. Set `backendConn.SetWriteDeadline(time.Now().Add(time.Duration(cfg.Proxy.WriteTimeout) * time.Second))` before writing `hdr` and `initialData`.
  2. Use `io.Copy(dstTCP, srcTCP)` (enabling Linux `splice(2)` with zero 32 KiB userspace buffers!) paired with a lightweight activity watchdog or idle socket options (`TCP_USER_TIMEOUT` + TCP keepalive), call `dstTCP.CloseWrite()` on `io.EOF`, and close both sockets only after `wg.Wait()`.
  3. Support multi-backend endpoint pools and optional source-IP pool binding (`IP_BIND_ADDRESS_NO_PORT` via `net.Dialer.Control`) plus documented sysctls (`net.ipv4.ip_local_port_range = 10240 65535`, `net.ipv4.tcp_tw_reuse = 1`).
  - **Verification Gate:** Half-close integration test where client calls `CloseWrite()` immediately after sending request and asserts 100% of backend's delayed 1 MiB response arrives intact; stalled-backend zero-window test asserting `Forward` exits within `WriteTimeout`.

---

#### `[MEM-04]` Unbounded `XRANGE` Memory Exhaustion (OOM) Across Six Management Endpoints & Redis Pool Starvation via SSE
- **Severity & Likelihood:** **High** (High likelihood — a single auditor/analyst API call on a populated 100k–1M event stream OOM-kills the 256 MiB management container; 20 SSE tabs starve the entire API).
- **Location:** [pack_builder.py](../../management/compliance/pack_builder.py#L169), [compliance.py](../../management/api/routes/compliance.py#L1070), [compliance.py](../../management/api/routes/compliance.py#L1107), [connections.py](../../management/api/routes/connections.py#L225), [connections.py](../../management/api/routes/connections.py#L291), [connections.py](../../management/api/routes/connections.py#L343), [events.py](../../management/api/routes/events.py#L185), [redis_client.py](../../management/api/redis_client.py#L153).
- **Failure / Exploit Scenario:**
  1. `JA4PROXY-2026-0035` added cursor-batched `XRANGE ... COUNT 1000` **only** to `dsar_export`. Six sibling routes in `pack_builder.py`, `compliance.py`, and `connections.py` still execute `await redis.xrange("events:connection")` with **no `count`**, materializing the entire stream into Python dicts at once and OOM-killing Uvicorn.
  2. `_redis_pool` in `redis_client.py:153` sets `max_connections=20`. Each open browser tab on `GET /api/v1/events` (`Role.analyst`) pins one connection inside `redis.xread(..., block=1000)`. Twenty tabs exhaust all 20 connections, hanging `/auth/login`, `/api/v1/dial`, `/api/v1/bans`, and `/api/v1/health`.
- **Impact on Invariants:** Violates **Invariant #3 (Zero Unbounded Memory/Connection Growth)** and **Control-Plane Availability**.
- **Actionable Remediation:** Route all stream scans through `_iter_dsar_stream_batches(redis, batch_size=1000)` (with `min`/`max` timestamp stream-ID bounds `f"{from_ms}-0"`..`f"{to_ms}-+"`), and replace per-client `XREAD` in `events.py` with a single background `XREAD` fan-out broadcaster task feeding bounded per-client `asyncio.Queue(maxsize=100)` queues (plus a concurrency cap on active SSE clients).
  - **Verification Gate:** Unit grep/AST test forbidding unbatched `.xrange(` across `management/`; integration test opening 25 concurrent `/api/v1/events` streams while asserting `GET /api/v1/health` and `PUT /api/v1/dial` complete in `< 100ms`.

---

#### `[MEM-05]` Context-Unaware Blocking DNS Lookups & Missing Deadlines/Size Caps on `SyncAgent` mTLS Listeners
- **Severity & Likelihood:** **Medium** (Medium likelihood — 4 attacker-controlled reverse-DNS blackholes stall all FCrDNS workers; compromised/stalled WAN peer leaks goroutines/RAM in `SyncAgent`).
- **Location:** [dns_enrichment.go](../../internal/security/dns_enrichment.go#L97-L109) (`DNSEnrichment.enrich`), [agent.go](../../internal/cluster/sync/agent.go#L140-L176) (`handleInbound`), [agent.go](../../internal/cluster/sync/agent.go#L242-L288) (`handleDialRPC`).
- **Failure / Exploit Scenario:**
  1. `DNSEnrichment.enrich` calls package-level `net.LookupAddr(clientIP)` and `net.LookupHost(hostname)` instead of `net.DefaultResolver.LookupAddr(lookupCtx, clientIP)` with `ResolverTimeoutSeconds` (`5s` in `proxy.yml:555`, unplumbed). Package-level `net.Lookup*` ignores `ctx` cancellation on shutdown/reload and blocks up to ~30s on non-responsive authoritative `in-addr.arpa` servers controlled by an attacker, pinning all 4 workers and causing `DNSEnrichmentQueueDropsTotal` saturation.
  2. `SyncAgent.handleInbound` and `handleDialRPC` call `tlsConn.Handshake()` and `json.NewDecoder(tlsConn).Decode(...)` with **no `SetDeadline`** and **no `io.LimitReader`**, enabling slowloris goroutine/FD leaks and multi-gigabyte JSON allocation OOMs from a compromised peer.
- **Impact on Invariants:** Compromises **Invariant #3 (Goroutine, FD, and Memory Bounding)**.
- **Actionable Remediation:** Plumb `ResolverTimeoutSeconds` into `DNSEnrichmentConfig`, derive `lookupCtx, cancel := context.WithTimeout(ctx, timeout)` per lookup, and call `net.DefaultResolver.LookupAddr` / `LookupIPAddr`; add `tlsConn.SetDeadline(time.Now().Add(10*time.Second))`, a connection semaphore, and `io.LimitReader(tlsConn, 256<<10)` before `json.NewDecoder` in `SyncAgent`.
  - **Verification Gate:** Unit test with a non-responding UDP DNS mock server asserting `DNSEnrichment.Stop()` and `enrich()` return within configured `ResolverTimeoutSeconds + 200ms`.

---

#### `[MEM-06]` Data Races on `s.Cfg` in `ReassembleClientHello` and `s.StreamHMACSecret` During `Server.Reload()`
- **Severity & Likelihood:** **Medium** (Medium likelihood — concurrent SIGHUP reload during active traffic triggers undefined Go memory-model races).
- **Location:** [forward.go](../../internal/server/forward.go#L109) (`ReassembleClientHello`), [events.go](../../internal/server/events.go#L154) (`StreamEventWorker`), [server.go](../../internal/server/server.go#L753-L756) (`Server.Reload`).
- **Failure / Exploit Scenario:** `HandleConn` snapshots `cfg := s.Cfg` under `s.Mu.RLock()` ([server.go](../../internal/server/server.go#L429-L431)), but `ReassembleClientHello` reads `s.Cfg` directly without holding `s.Mu.RLock()` ([forward.go](../../internal/server/forward.go#L109)) while `Server.Reload` mutates `s.Cfg = newCfg` ([server.go](../../internal/server/server.go#L754)). Likewise, `StreamEventWorker` reads `s.StreamHMACSecret` unlocked while reloads ignore secret updates.
- **Impact on Invariants:** Violates Go memory safety under concurrent `SIGHUP` reload.
- **Actionable Remediation:** Pass the already-snapshotted `cfg` pointer (or `lockdown bool`) into `ReassembleClientHello` (or read `s.Cfg` via `atomic.Pointer[config.Config]`), and store `StreamHMACSecret` in an `atomic.Pointer[string]`.
  - **Verification Gate:** `go test -race ./internal/server/...` running 32 concurrent `HandleConn` loops alongside continuous `Server.Reload()` calls for 5 seconds.

---

### Domain 3: Cybersecurity & Adversarial Evasion / Abuse

#### `[SEC-01]` Truncated `BuildPipelineConfig` + `config/proxy.yml` Schema Split-Brain Silently Disables 14+ Core Security Subsystems in Production
- **Severity & Likelihood:** **Critical** (Certain — active on 100% of current deployments out of the box).
- **Location:** [pipeline_helpers.go](../../internal/server/pipeline_helpers.go#L50-L146) (`BuildPipelineConfig`), [pipeline_helpers.go](../../internal/server/pipeline_helpers.go#L434-L462) (unused `BuildBlocklistFeeds` & `BuildStaticAllowlist`), [pipeline.go](../../internal/security/pipeline.go#L269-L356) (`PipelineConfig`), [tcp_analyzer.go](../../internal/security/tcp_analyzer.go#L55-L165), [loader.go](../../internal/config/loader.go#L222-L508), [proxy.yml](../../config/proxy.yml#L105-L156), [proxy.yml](../../config/proxy.yml#L219), [proxy.yml](../../config/proxy.yml#L513-L539).
- **Failure / Exploit Scenario:**
  1. **Truncated `BuildPipelineConfig`:** `BuildPipelineConfig` stops mapping fields after `TCPAnalyzerReturnVisitorMinDays` (line 144). `BuildBlocklistFeeds` (line 434) and `BuildStaticAllowlist` (line 456) are never called in production. Every field in Groups 4–6 and Phases 203a/248/249/316c/515 of `PipelineConfig` remains at Go zero values (`false`/`nil`/`0`): **Spamhaus DROP/EDROP blocklists, Static IP Allowlist (`static_allowlist.ips`), Country Blacklist, ASN/Tor/Datacenter Classifier, DNS/FCrDNS Enrichment, Beaconing Detector, AbuseIPDB, RDAP Enricher, JA4X Blacklist/Whitelist, TAP OS-Mismatch, JA4T Blocklist, Auto-Escalation (`proxy.yml`), Datacenter Policy (`proxy.yml`), and DecisionCache TTL tuning are 100% disabled at cold start and after `Reload()`.**
  2. **`config/proxy.yml` Schema Split-Brain:** Because `yaml.Node.Decode` runs with `KnownFields(false)`:
     - `config/proxy.yml:127` configures rate limits under `security.rate_limit_strategies.*`, while Go reads top-level `rate_limiter.*` (`DefaultConfig()` leaves `RateLimiter.Enabled == false`), so **Go rate limiting is 100% disabled**.
     - `config/proxy.yml:219` sets `geoip.database_path: "/app/geoip/IP2LOCATION-LITE-DB1.BIN"` (IP2Location format), while `geoip2.Open` ([server.go](../../internal/server/server.go#L139)) only parses MaxMind `.mmdb`, failing open with `"country lookup disabled"`.
     - `config/proxy.yml:513` nests `tcp_analyzer.session_resumption.*` / `connection_lifespan.*`, whereas `TCPAnalyzerConfigYAML` expects flat keys (`session_resumption_enabled`, etc.).
  3. **Read-Only `TCPAnalyzer` Stubs:** `TCPAnalyzer.Analyze` ([tcp_analyzer.go](../../internal/security/tcp_analyzer.go#L57-L143)) issues 3 Redis reads per scored connection (`session:<ip>`, `concurrent:<ip>`, `return_visitor:<ip>`) and checks `conn.ConnectionLifespanMS`, **none of which are ever written anywhere in the Go codebase**.
- **Impact on Invariants:** Catastrophic violation of **Invariant #1 (Accuracy)**, **Invariant #2 (No Silent Failures)**, and **Security** — operators believe 15+ layers of defense (and static IP lockout protection) are active when almost none are executing.
- **Actionable Remediation:**
  1. Complete `BuildPipelineConfig` to map every field of `security.PipelineConfig` (calling `BuildBlocklistFeeds`, `BuildStaticAllowlist`, lowercased `CountryBlacklist`, `ASNClassifier`, `DNSEnrichment`, `Beaconing`, `AbuseIPDB`, `RDAP`, `JA4X`, `TapConsumer`, `JA4TConsumer`, `AutoEscalate`, `DatacenterPolicy`, and `DecisionCache`).
  2. Reconcile `config/proxy.yml` and `internal/config/loader.go` schemas (`rate_limiter:`, `tcp_analyzer:`, MaxMind `.mmdb` path), call `cfg.Validate()` inside `config.Load()`, and enforce strict YAML field validation across all Go-consumed config blocks (matching `tls_enforcer` and `connection_policy`).
  3. Implement the write paths for `TCPAnalyzer` (or disable dead Redis lookups until implemented).
  - **Verification Gate:** Reflection-based Go test asserting every field on `security.PipelineConfig` is non-zero when `BuildPipelineConfig` is fed a populated `config.Config`, plus an integration test loading the literal `config/proxy.yml` with `KnownFields(true)` on all Go-owned sections.

---

#### `[SEC-02]` Default-Trusted `10.0.0.0/8` PROXY Protocol Spoofing Bypasses `upstream_trust.enabled: false`
- **Severity & Likelihood:** **Critical** (High likelihood — exploitable in any Kubernetes `externalTrafficPolicy: Cluster` SNAT deployment, cloud VPC/NLB in `10.0.0.0/8`, or via passthrough `haproxy.cfg` on a `10.x.x.x` Docker bridge).
- **Location:** [server.go](../../internal/server/server.go#L199), [server.go](../../internal/server/server.go#L464-L500) (`HandleConn`), [proxy_protocol.go](../../internal/proxy/proxy_protocol.go#L93-L109) (`IsTrustedProxySource` — uncalled!), [proxy.yml](../../config/proxy.yml#L36), [proxy.yml](../../config/proxy.yml#L349-L367), [haproxy.cfg](../../config/haproxy.cfg#L53-L73).
- **Failure / Exploit Scenario:**
  1. `config/proxy.yml` ships `proxy.proxy_protocol: true` (line 36), `upstream_trust.enabled: false` (line 350: *"Default: false. Enable only when behind a trusted upstream"*), and `trusted_upstream_sources.static_cidrs: ["10.0.0.0/8"]` (line 366).
  2. `Server` initializes `s.TrustedCIDRs` from `cfg.TrustedUpstreamSources.StaticCIDRs` (`["10.0.0.0/8"]`), and `HandleConn` (line 467) calls `proxypkg.IsTrustedProxySourceCIDRs(socketIP, s.GetTrustedCIDRs())`—**completely bypassing `proxypkg.IsTrustedProxySource` and ignoring `upstream_trust.enabled: false`**. (Note `upstream_trust` in `proxy.yml` is also at root level while Go defined `cfg.Proxy.UpstreamTrust`!)
  3. Furthermore, `config/haproxy.cfg` (`frontend tls_in`, line 53) runs in `mode tcp` **without `accept-proxy` or `send-proxy-v2`**, forwarding raw client TCP payload bytes untouched to `proxy:8080`.
  4. Any external client routed via Kubernetes kube-proxy SNAT (`10.x.x.x`), a `10.x.x.x` Docker bridge behind HAProxy, or any workload in `10.0.0.0/8` prepends `PROXY TCP4 <spoofed_ip> 10.0.0.1 44321 443\r\n` before its ClientHello. `ja4pd` trusts `socketIP` (`10.x.x.x`) and sets `connCtx.ClientIP = <spoofed_ip>`, allowing the attacker to impersonate allowlisted IPs, evade `ban:<attacker_ip>`, or deliberately trigger auto-bans against innocent victim IPs / gateways.
- **Impact on Invariants:** Compromises **Invariant #1 (Accuracy — falsely banning victim IPs)** and **Security (complete IP-identity spoofing)**.
- **Actionable Remediation:**
  1. Require an explicit `upstream_trust.enabled: true` gate before trusting *any* static or NetBox CIDRs in `HandleConn`, unify `upstream_trust` and `trusted_upstream_sources` into a single schema block with **empty default CIDRs (`[]`)**, and log a startup `WARN` whenever broad RFC1918 ranges (`/8`, `/12`) are trusted.
  2. In `config/haproxy.cfg`, add `send-proxy-v2` on `server worker1 proxy:8080` (and `emergency-fallback`) so HAProxy overwrites/supplies the authoritative L4 peer address rather than passing raw client preambles through.
  - **Verification Gate:** Integration test using the shipped `config/proxy.yml` connecting from `10.0.0.5` with `PROXY TCP4 198.51.100.99 ...` while `upstream_trust.enabled == false`, asserting the PROXY header is stripped as untrusted and `connCtx.ClientIP == "10.0.0.5"`.

---

#### `[SEC-03]` 30-Minute `DecisionCache` `ALLOW` Entry Bypasses Manual `ban:{ip}`, `RateLimiter`, `SNIAnalyzer`, and `BeaconingDetector`
- **Severity & Likelihood:** **Critical** (High likelihood — single clean handshake grants a 30-minute immunity pass against rate limits, malicious SNIs, emergency bans, and short-window C2 beaconing detection).
- **Location:** [pipeline.go](../../internal/security/pipeline.go#L904-L964) (`Pipeline.process` Steps 6 & 7), [pipeline.go](../../internal/security/pipeline.go#L1765-L1776) (`scoreWorkItem`), [cache.go](../../internal/security/cache.go#L50-L53) (`defaultAllowTTL = 30 * time.Minute`), [cache.go](../../internal/security/cache.go#L225-L230) (`policyCacheKey`).
- **Failure / Exploit Scenario:**
  1. Attacker connects once from `IP_A` using standard `JA4_A` and benign `SNI = "backend"`. Async `scoreWorkItem` scores `0` (`Action: "allow"`) and caches the verdict in `DecisionCache` under `policyCacheKey{Epoch, Tag, IP: IP_A, JA4: JA4_A}` (**excluding `SNI`**) with `allowTTL = 30m`.
  2. Immediately afterward, from the same `(IP_A, JA4_A)`:
     - **Rate-Limit & DDoS Bypass:** Attacker floods 50,000 connections/sec. Every connection hits `p.cache.Get(key)` at Step 6 (line 910) and returns `allow` immediately; `rateLimiter.Check` never executes for 30 minutes.
     - **SNI Bypass:** Attacker switches `SNI` to DGA domains, IP literals, or missing SNI; `sniAnalyzer.Analyze` never executes on cache hits.
     - **Emergency Ban Bypass:** SOC analyst bans `IP_A` (`POST /api/v1/bans/IP_A` -> `ban:IP_A`). Because Step 6 (`DecisionCache` lookup, line 910) executes **before** Step 7 (`ban:` Redis check, line 942) and `PubSubHandler` is unwired, `IP_A` continues bypassing the manual ban for up to **30 minutes**!
     - **Beaconing Detection Mathematically Defeated:** A C2 implant beaconing every 60s records Observation #1 on connection 1, then hits `DecisionCache` for the next 29 connections (skipping `beaconingJobs` at line 1318). At most 2 observations are recorded per 3,600s short window, so `min_observations: 8` can **never** trigger.
- **Impact on Invariants:** Directly violates **Invariant #1 (Accuracy)**, **Security**, and **State Consistency**.
- **Actionable Remediation:**
  1. Move stateful incident hard-blocks (`ban:{ip}` and `blocklists.Check`, using an in-process negative/positive micro-cache of 1–2s + Pub/Sub invalidation for `ban:{ip}`) **ahead** of `DecisionCache` lookup, and evict `IP` from `DecisionCache` on `ban:` Pub/Sub notifications.
  2. Do **not** short-circuit stateful volumetric/temporal detectors (`RateLimiter`, `BeaconingDetector`, `SNIAnalyzer`) behind a 30-minute per-`(IP, JA4)` verdict cache: cache **expensive per-IP enrichment signals** (ASN, GeoIP, FCrDNS, AbuseIPDB, RDAP, TAP) for 30m while keeping stateless `SNIAnalyzer` (~200ns) and rate/beaconing accounting active on every connection (or include canonical `SNI` in `policyCacheKey` and cap `allowTTL` to `<= 5s` with continuous beaconing/rate recording).
  - **Verification Gate:** Integration test verifying: (a) 1 clean connection followed by a 300-RPS burst triggers `rate_limit_*`; (b) 1 clean connection with `SNI=backend` followed by `SNI=""` triggers `missing_sni`; (c) `ban:{ip}` takes effect within `<= 1s` on an already-warmed `(IP, JA4)` pair; (d) 10 connections spaced 1s apart trigger `beaconing`.

---

#### `[SEC-04]` Management Plane `POST /api/v1/bans` IPv6 CIDR Expansion (`2^64`–`2^112` IPs) Synchronous CPU/OOM DoS & Unvalidated `/bans/{ip:path}`
- **Severity & Likelihood:** **Critical** (High likelihood — even an accidental routine `/64` IPv6 ban by a legitimate operator hangs and crashes the Management API immediately).
- **Location:** [bans.py](../../management/api/routes/bans.py#L61-L145) (`_MAX_CIDR_PREFIX`, `_expand_cidr`, `create_ban_cidr`), [bans.py](../../management/api/routes/bans.py#L234-L273) (`create_ban`), [models.py](../../management/api/models.py#L149) (`BanCreateRequest`).
- **Failure / Exploit Scenario:**
  1. `_MAX_CIDR_PREFIX = 16` is checked via `if network.prefixlen < _MAX_CIDR_PREFIX:` identically for IPv4 and IPv6.
  2. Sending `POST /api/v1/bans` with `{"ip": "2001:db8::/64", "reason": "hostile subnet"}` passes `64 < 16 == False` and executes `hosts = [str(ip) for ip in network]` (line 106) synchronously on the main asyncio loop over `18,446,744,073,709,551,616` (`2^64`) addresses—pegging CPU at 100% and OOM-crashing the container.
  3. Meanwhile, `POST /api/v1/bans/{ip:path}` (`create_ban`, line 234) performs **no** `ipaddress` parsing, **no** `_PRIVATE_NETWORKS` check (allowing `ban:127.0.0.1` or arbitrary Redis suffix injection `ban:foo/bar`), and **no** upper bound on `ttl` (`ge=1`, unlimited years).
- **Impact on Invariants:** Violates **Invariant #3 (Zero Unbounded Resource Growth)** and **Control-Plane Security/Availability**.
- **Actionable Remediation:** Store CIDR bans natively in `geoip:blocked_cidrs` / `ban_cidr:{cidr}` (wired into Go's `cidranger` trie!) instead of expanding per-host keys, or cap host expansion at `network.num_addresses <= 4096` (`prefixlen >= 20` IPv4, `prefixlen >= 116` IPv6); enforce `ipaddress.ip_address` + `_PRIVATE_NETWORKS` + `le=2592000` (30d) on `POST /api/v1/bans/{ip:path}`.
  - **Verification Gate:** Unit test POSTing `{"ip": "2001:db8::/64", "reason": "ipv6 subnet test"}` to `/api/v1/bans` and asserting fast `< 20ms` CIDR-trie registration (or HTTP `422`), plus Hypothesis fuzzing covering `POST /api/v1/bans`.

---

#### `[SEC-05]` Multi-Path Management MFA Bypass (`GET /auth/mfa/totp/setup` Overwrite, Pre-MFA Bearer Minting, WebAuthn Blindness) & Unauthenticated `O(N)` `bcrypt` Bearer DoS
- **Severity & Likelihood:** **Critical** (Medium-High likelihood — compromises single-factor password sessions into full MFA-verified admin control; unauthenticated bearer requests trivially CPU-DoS Uvicorn).
- **Location:** [mfa_totp.py](../../management/api/routes/mfa_totp.py#L83-L154), [mfa_totp.py](../../management/api/routes/mfa_totp.py#L210-L245), [tokens.py](../../management/api/routes/tokens.py#L60-L106), [auth.py](../../management/api/auth.py#L364-L438), [auth.py](../../management/api/auth.py#L525-L564).
- **Failure / Exploit Scenario:**
  1. **MFA Bypass 1 (TOTP Overwrite via `GET`):** An attacker with a stolen admin password logs in (`POST /auth/login`), receiving an unverified cookie JWT. Calling `GET /auth/mfa/totp/setup` requires only `get_current_user` (not `require_mfa_verified`) and **overwrites** `mgmt:totp:admin` with a new secret + returns 8 fresh plaintext `backup_codes` (locking out the real admin and letting the attacker immediately verify MFA!). Because it is a `GET` route, `CSRFMiddleware` does not protect it.
  2. **MFA Bypass 2 (Pre-MFA Bearer Minting):** Calling `POST /api/v1/tokens` requires `require_admin` (not `require_mfa_verified`), minting a raw `Bearer` token; `require_mfa_verified` (`auth.py:539`) exempts all `Bearer ` callers unconditionally.
  3. **MFA Bypass 3 (WebAuthn Blindness & Unthrottled TOTP):** `require_mfa_verified` (`auth.py:553`) checks only `mgmt:totp:{user_id}` and ignores `mgmt:webauthn:user:{user_id}:credentials`; `POST /auth/mfa/totp/verify` has zero rate limiting on 6-digit codes and uses non-atomic `EXISTS` + `SET` anti-replay.
  4. **Unauthenticated `O(N)` `bcrypt` CPU DoS (`get_bearer_user`, `auth.py:378-406`):** Every request presenting `Authorization: Bearer <invalid>` loads **every** token ID in `mgmt:token:idx` and runs `_bcrypt.checkpw` against each hash. With 25 stored tokens (~250ms/bcrypt), **5 unauthenticated requests/sec** consume >30 CPU-seconds/sec, saturating `asyncio.to_thread` and wedging the Management API and EDL feeds.
- **Impact on Invariants:** Compromises **Security (Complete Authentication/MFA & Availability Breakdown)**.
- **Actionable Remediation:**
  1. Change `/auth/mfa/totp/setup` to `POST`; enforce `require_mfa_verified` whenever TOTP *or* WebAuthn is already enrolled before allowing TOTP rotation, WebAuthn changes, token minting/rotation, config reloads, list edits, or DSAR erasure; add Redis lockout + atomic `SET used_key 1 EX 90 NX` to `totp_verify`.
  2. Format API bearer tokens as `ja4p_<token_id>_<random_secret>` (or index by `HMAC-SHA256(jwt_secret, raw_token)`) so `get_bearer_user` performs **at most one `HGETALL` + one constant-time check (`O(1)`)** and rate-limits invalid bearer IPs.
  - **Verification Gate:** Security regression tests asserting `POST /auth/mfa/totp/setup` and `POST /api/v1/tokens` return `403 mfa_verification_required` for an enrolled-but-unverified session, plus a benchmark asserting 100 invalid bearer requests complete in `< 200ms` total with 50 stored tokens.

---

#### `[SEC-06]` Live-Stream Stored XSS in Management SSE Feed (`/api/v1/events`) Amplified by `'unsafe-inline'` CSP & RBAC Bypass on Finding Dismissal
- **Severity & Likelihood:** **High** (Medium likelihood — unescaped Redis stream fields render directly into SOC admin DOM under `'unsafe-inline' 'unsafe-eval'` CSP; read-only `auditor` users can dismiss active threats).
- **Location:** [events.py](../../management/api/routes/events.py#L45-L135) (`_build_row`), [main.py](../../management/api/main.py#L344-L348), [partials.py](../../management/api/routes/partials.py#L1246), [partials.py](../../management/api/routes/partials.py#L1528), [partials.py](../../management/api/routes/partials.py#L1564).
- **Failure / Exploit Scenario:**
  1. `_build_row` interpolates `ts_display` (raw `@timestamp` fallback), `ip` (`source.ip`), `ja4`, `action`, and `score` directly into HTML tags and single/double-quoted `hx-vals` / `href` attributes without `html.escape()`. Because `main.py:345` ships `script-src 'self' 'unsafe-inline' 'unsafe-eval'`, any poisoned stream field executes JavaScript in every open admin session (minting admin tokens via `/api/v1/tokens`). *(Note line 99 also sends `ttl_seconds: 3600` to `POST /api/v1/bans`, which expects `duration_hours` and silently bans for 24h instead of 1h.)*
  2. `POST /api/v1/triage/dismiss/{ip}`, `POST /api/v1/intelligence/dismiss/{finding_id}`, and `POST /api/v1/intelligence/mark-fp/{finding_id}` depend only on `get_current_user`, allowing read-only `Role.auditor` credentials to suppress active attack alerts and poison `analytics:feedback`.
- **Impact on Invariants:** Compromises **Security (Admin Session Hijack & RBAC Integrity)**.
- **Actionable Remediation:** `html.escape(str(val), quote=True)` every field in `_build_row` (building `hx-vals` with `html.escape(json.dumps({"ip": ip, "reason": "Banned from live feed", "duration_hours": 1}), quote=True)`), remove `'unsafe-inline' 'unsafe-eval'` using CSP nonces, and enforce `Depends(require_role(Role.analyst))` on triage/intelligence mutation endpoints.
  - **Verification Gate:** Unit test feeding `<img src=x onerror=alert(1)>'"` in every ECS field of `_build_row` and asserting zero unescaped `<`, `>`, `"`, or `'` characters in the emitted HTML; RBAC test asserting `Role.auditor` receives `403` on all three `POST` routes.

---

#### `[SEC-07]` Outbound SSRF, Credential Exfiltration, and Cache/Trie Poisoning Across Enrichment, Webhooks, NetBox, and TI Feeds
- **Severity & Likelihood:** **High** (Medium-High likelihood — upstream 5xx/401 poisons AbuseIPDB scores to 0 for 24h; redirects/pagination leak API tokens or reach internal cloud metadata/CGNAT; attacker PTRs reduce risk scores).
- **Location:** [netbox.go](../../internal/config/netbox.go#L51-L103), [abuseipdb.go](../../internal/security/abuseipdb.go#L255-L291), [feed_downloader.go](../../internal/security/feed_downloader.go#L167), [blocklists.go](../../internal/security/blocklists.go#L117-L142), [delivery.go](../../internal/webhook/delivery.go#L286-L328), [safe_resolver.py](../../src/analytics/ti_feeds/safe_resolver.py#L24-L108), [rest_generic.py](../../src/analytics/ti_feeds/rest_generic.py#L194-L212), [dns_enrichment.go](../../internal/security/dns_enrichment.go#L127-L136), [mtls.go](../../internal/security/mtls.go#L49).
- **Failure / Exploit Scenario:**
  1. **AbuseIPDB Cache Poisoning & Nil Panic (`abuseipdb.go:255-291`):** `lookup()` checks `3xx` and `429`, **but never checks `resp.StatusCode != 200`**. On `401`, `403`, or `503`, `Decode(&result)` succeeds with `AbuseConfidenceScore == 0`, clears `AbuseIPDBQuotaExhausted`, and caches `0` in Redis for **24 hours** (`86400s`)! Also, if `a.redis == nil`, `a.redis.SetString(...)` at line 289 panics after `GetSignal` enqueued the IP at line 159.
  2. **NetBox Token Leak & SSRF (`netbox.go:56,99`):** `https://` is checked only on page 1; `reqURL = *nbResp.Next` blindly follows `http://` or cross-host URLs on page 2+ while attaching `Authorization: Token <token>`, with no page cap.
  3. **Blocklist Feed Truncation & `/0` Injection (`feed_downloader.go:167`, `blocklists.go:130`):** `io.LimitReader(resp.Body, 64<<20)` can truncate mid-line (`"198.51.100.0/24"` -> `"198.51.100.0/2"`), and `BuildRanger` accepts `/0`..`/7` prefixes—blackholing huge swaths of the public internet!
  4. **TI Feed & Webhook SSRF Bypasses:** `SafeResolver` (`safe_resolver.py:48,68`) returns `True` (public!) on `ValueError` and on `100.64.0.0/10` (Alibaba IMDS `100.100.100.200` / EKS CGNAT / Tailscale); `aiohttp` skips `SafeResolver` when `302` redirects point to an IP literal (`http://169.254.169.254/...`) and leaks `X-API-Key` cross-origin (`rest_generic.py:195`, also missing the 10 MiB body cap). Go's `webhook.isPrivateIP` (`delivery.go:286,326`) likewise misses `100.64.0.0/10`, global multicast, `64:ff9b::/96` NAT64, and sets `Proxy: http.ProxyFromEnvironment` without `CheckRedirect`.
  5. **Attacker FCrDNS Score Manipulation & `MTLSVerifier` EKU Bug:** Any attacker VPS configuring forward+reverse DNS for `dsl-home-pool.attacker.tld` matches `strings.Contains(lower, "home")` (`dns_enrichment.go:128`) and receives a **`-10` risk score discount**; `MTLSVerifier.Verify` (`mtls.go:49`) omits `ExtKeyUsageClientAuth` (Go defaults to `ExtKeyUsageServerAuth`, rejecting real client certs and accepting server certs).
- **Impact on Invariants:** Compromises **Invariant #1 (Accuracy — `/2` global false blocks & poisoned `0`/`-10` scores)** and **Security (SSRF & API key exfiltration)**.
- **Actionable Remediation:** Require `resp.StatusCode == http.StatusOK` + nil-guard `a.redis` in `AbuseIPDB.lookup`; enforce same-origin `https://` + `maxPages = 100` + `CheckRedirect` refusal in `netbox.go`; fail `FeedDownloader.Refresh` if `resp.Body` hits `maxFeedBytes + 1` and reject prefixes `< /8` (IPv4) / `< /19` (IPv6) in `BuildRanger`; disable redirects and block `100.64.0.0/10`, `198.18.0.0/15`, `224.0.0.0/4`, `64:ff9b::/96` (fail-closed on parse errors) in `SafeResolver` and `webhook`; restrict residential PTR reduction to ASN-verified consumer ISPs; set `KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}` in `mtls.go`.
  - **Verification Gate:** Unit tests covering HTTP 500/401 on `AbuseIPDB`, `302 -> http://169.254.169.254` and `100.100.100.200` on `RESTGenericClient`/`webhook`/`NetBox`, truncated 64 MiB feed rejection, and `/0` CIDR rejection in `BuildRanger`.

---

#### `[SEC-08]` Container, Seccomp, AppArmor & Privilege Boundary Defects (`distroless:debug` Shell, Broken `seccomp/proxy.json`, `CAP_DAC_OVERRIDE`, `docker-socket-proxy` Secret Exposure)
- **Severity & Likelihood:** **High** (Certain — `docker-compose.prod.yml` fails Go syscalls under `seccomp/proxy.json` while shipping a BusyBox shell and `CAP_DAC_OVERRIDE` in the DMZ proxy image).
- **Location:** [Dockerfile.go-proxy](../../deploy/docker/Dockerfile.go-proxy#L36), [proxy.json](../../config/seccomp/proxy.json#L1-L115), [docker-compose.prod.yml](../../deploy/docker/docker-compose.prod.yml#L108-L148), [docker-compose.monitoring.yml](../../deploy/docker/docker-compose.monitoring.yml#L245-L355), [values.yaml](../../deploy/charts/ja4proxy/values.yaml#L8), [redis.yaml](../../deploy/charts/ja4proxy/templates/redis.yaml#L24), [networkpolicy.yaml](../../deploy/charts/ja4proxy/templates/networkpolicy.yaml#L87-L94).
- **Failure / Exploit Scenario:**
  1. `Dockerfile.go-proxy:36` uses `gcr.io/distroless/static:debug`, embedding a full `/busybox/sh` shell and utilities inside the internet-facing DMZ container.
  2. `config/seccomp/proxy.json` (applied at `docker-compose.prod.yml:109` with `SCMP_ACT_ERRNO` `errno=1` `EPERM`) omits `execve`, `clone3`, `rseq`, `sched_getaffinity`, `newfstatat`, `statx`, `epoll_pwait2`, `faccessat2`, `gettid`, and `splice` (while allowing `settimeofday`!). Because Linux/Go only fall back from `clone3`/`epoll_pwait2` on `ENOSYS` (38), not `EPERM` (1), `proxy` cannot start or spawn threads on Linux 5.x/6.x kernels.
  3. `docker-compose.prod.yml` grants `CAP_DAC_OVERRIDE` to `proxy`, `redis`, `redis-exporter`, and `grafana`, and passes `REDIS_UNIX_SOCKET_PATH=/var/run/redis/redis.sock` even though `RedisConfig` in `loader.go` has no `UnixSocketPath` field (silently falling back to unencrypted TCP `:6379`).
  4. In `docker-compose.monitoring.yml:253`, `docker-socket-proxy` sets `CONTAINERS=1`, exposing `GET /containers/{id}/json` (which leaks plaintext `Config.Env` secrets for all containers!) to any container on `ja4proxy-monitoring`; `prometheus` also enables unauthenticated `--web.enable-lifecycle` (`POST /-/quit`).
  5. In Helm (`deploy/charts/ja4proxy/`), `templates/redis.yaml:24` has invalid YAML indentation (`namespace:` under `spec:`), `networkpolicy.yaml:87` blocks egress to external Redis despite `redis.external: true` default, and `values.yaml:8,43` uses `tag: latest` and `runAsUser: 10001` (mismatching image UID `1000`).
- **Impact on Invariants:** Compromises **Security (Container Hardening & Secret Isolation)** and **Operational Bootability**.
- **Actionable Remediation:** Switch `Dockerfile.go-proxy` to `gcr.io/distroless/static-debian12:nonroot@sha256:...`; replace `config/seccomp/proxy.json` with a Go 1.27-validated profile (`defaultErrnoRet: 38` `ENOSYS` for unknown newer syscalls, explicit `execve`, `sched_getaffinity`, `newfstatat`, `statx`, `clone3`, `rseq`, `epoll_pwait2`, `splice`, removing `settimeofday`); eliminate `CAP_DAC_OVERRIDE` via readable group-owned secret mounts; wire `UnixSocketPath` in `internal/config` + `internal/redis`; remove `--web.enable-lifecycle` and restrict `alloy` log collection to file mounts rather than `CONTAINERS=1`; fix Helm `redis.yaml`, `networkpolicy.yaml`, and pinned image tags.
  - **Verification Gate:** CI smoke test booting `docker-compose.prod.yml` end-to-end and passing a live TLS handshake through `haproxy -> proxy -> backend`, plus `helm lint --strict` and `kubeconform` validation of rendered Helm templates.

---

### Domain 4: Redundancy, State Consistency, Detection & Failback

#### `[STATE-01]` Unwired `CircuitBreaker.RecordFailure()` + Double Synchronous Hot-Path `GetDial()` Causes 10–40s TLS Handshake Stalls & Total `AcceptSem` Collapse on Slow Redis
- **Severity & Likelihood:** **Critical** (High likelihood — any Redis hang, packet-loss partition, or Sentinel failover collapses proxy throughput instead of failing open cleanly).
- **Location:** [circuit_breaker.go](../../internal/security/circuit_breaker.go#L82) (`RecordFailure` — 0 callers), [pipeline.go](../../internal/security/pipeline.go#L821-L823), [pipeline.go](../../internal/security/pipeline.go#L921-L963), [client.go](../../internal/redis/client.go#L57-L93), [client.go](../../internal/redis/client.go#L217-L229).
- **Failure / Exploit Scenario:**
  1. `(*redis.Client).Get` swallows all network/timeout errors and returns `("", nil)`. Consequently, `(*CircuitBreaker).RecordFailure()` has **zero callers in production code**—the Phase 843 Redis circuit breaker never trips, and `security_policy.subsystems.redis_failure: false` (fail-closed policy) is dead unreachable code!
  2. `go-redis` options in `client.go:57-93` leave `MaxRetries: 0` (which defaults to **3 retries = 4 attempts** in `go-redis/v9`!) with `ReadTimeout: 5s` (and `buildFailoverOptions` omits `PoolSize: 100`).
  3. On the synchronous connection hot path (`HandleConn` -> `Pipeline.Process`, **before** `Forward()`):
     - Cache misses call `p.redis.GetString(ctx, "ban:"+conn.ClientIP)` using the unbounded server `context.Background()`.
     - **Even on a `DecisionCache` hit**, line 922 calls `p.redis.GetDial(ctx)`, and when `dial == 0` (default) or on any deferred async return, `Process()` line 822 (`if res.Dial == 0`) calls `p.redis.GetDial(ctx)` **a second time**!
  4. When Redis packets blackhole (TCP drop/hang), every TLS connection blocks synchronously for **10–40 seconds** (`ban:` GET + `config:dial` GET ×2 with retries). At just 50–100 RPS, all 1,000 `AcceptSem` slots saturate in `< 20s` and `AdmitConn` drops 100% of incoming TLS traffic (`accept_overflow`).
- **Impact on Invariants:** Directly violates **Invariant #2 (Observable, Graceful Degradation)** and **Failback / Availability**.
- **Actionable Remediation:**
  1. Cache `config:dial` in an atomic in-memory `atomic.Int32` refreshed asynchronously every 2s (and immediately via Pub/Sub), **eliminating 100% of synchronous `GetDial` RPCs from `Pipeline.Process`**.
  2. Set `MaxRetries: -1` (disable retries on hot-path client), wrap synchronous `ban:` checks in a hard `50ms` `context.WithTimeout` (`GetErr`), and invoke `cb.RecordFailure()` on any non-`redis.Nil` error and `cb.RecordSuccess()` on `ok`/`redis.Nil`—honoring `ShouldFailOpen("redis_failure")` and emitting `ja4proxy_fail_open_events_total{subsystem="redis_failure"}`.
  - **Verification Gate:** Fault-injection test pausing a TCP proxy in front of Redis (blackhole, zero RSTs) under 200 RPS TLS traffic; assert p99 handshake forwarding latency stays `< 100ms` after the first 5 timeouts, `CircuitBreaker` transitions to `StateOpen`, and zero `accept_overflow` drops occur.

---

#### `[STATE-02]` Severed Control-to-Data Plane: Unwired `PubSubHandler`, Broken Redis ACLs (`PUBLISH`/`INFO`), `allkeys-lru` Security-State Eviction, and Dead `JA4PROXY-2026-0040` Signed Dial
- **Severity & Likelihood:** **Critical** (Certain — dynamic UI/TI updates never reach `ja4pd`, Redis ACLs block `PUBLISH`/`INFO`, flood traffic can evict `config:dial`, and Signed Dial verification is hardcoded off).
- **Location:** [pubsub.go](../../internal/redis/pubsub.go#L68), [pubsub.go](../../internal/redis/pubsub.go#L209-L237), [client.go](../../internal/redis/client.go#L145), [redis_acl.conf.template](../../config/redis_acl.conf.template#L75-L82), [docker-compose.prod.yml](../../deploy/docker/docker-compose.prod.yml#L183-L193), [pubsub_signing.py](../../management/api/pubsub_signing.py#L42-L55), [dial_revert.py](../../management/tasks/dial_revert.py#L24-L47).
- **Failure / Exploit Scenario:**
  1. **Unwired `PubSubHandler`:** `NewPubSubHandler` has zero callers outside `*_test.go`. `ja4pd` never subscribes to `config:reload`, `config:dial:change`, `ja4:*`, or `geoip:cidr:update`. Furthermore, `verifyPubSubHMAC` (`pubsub.go:220`) hashes `env.Type + ":" + env.Value` without checking `env.Type == channel` or a timestamp, allowing cross-channel replay onto `config:reload`, and `pubsub_signing.py` neither supports `${VAR}_FILE` secrets nor runs with `/config/proxy.yml` mounted in `Dockerfile.management`!
  2. **Broken Left-to-Right Redis ACLs (`redis_acl.conf.template:75,82`):**
     - `user management ... +@read +@write +ping -@admin` lacks `+publish`, `&*` channel permissions, and `+info` — every `redis.publish(...)` and `GDPRPurge` `redis.info()` fails with `NOPERM`.
     - `user exporter ... +@read +config|get +client|list +ping -@admin` has `+config|get` and `+client|list` **revoked** by trailing `-@admin` and lacks `+info`, breaking `redis-exporter`.
  3. **`allkeys-lru` Evicts `config:dial` & `ja4:blacklist` (`docker-compose.prod.yml:186`):** With `--maxmemory 512mb --maxmemory-policy allkeys-lru` and `--save ""` (no persistence), an attacker generating 512 MiB of ephemeral rate-limit/stream/DNS keys causes Redis LRU to evict no-TTL keys (`config:dial`, `ja4:blacklist`, `mgmt:totp:*`), silently dropping `GetDial()` to **`0` (monitor mode)**!
  4. **Dead Signed Dial (`client.go:145`):** `redis.New` initializes `c := &Client{rdb: rdb, log: log, integrityKeyFile: ""}`, discarding `cfg.IntegrityKeyFile` (which was also miswired to Ed25519 `cfg.Sync.IntegrityKeyFile`, while `SeedDialIfAbsent`, `SyncAgent`, `dial_revert.py`, and `attack_mode.py` never update `config:dial:sig`, and `dial_revert.py:28` closes the shared singleton Redis client via `async with redis_factory()`!).
- **Impact on Invariants:** Compromises **State Consistency**, **Security**, and **Failback**.
- **Actionable Remediation:**
  1. Instantiate and run `PubSubHandler` in `Server.Serve` (with `env.Type == channel`, ±60s timestamp anti-replay, jittered reconnects, and an immediate post-reconnect `LoadSecurityLists` + cache-fence refresh), mount `/app/config/proxy.yml` into `management`, and add `_FILE` support to `pubsub_signing.py`.
  2. Fix `redis_acl.conf.template`: put `-@admin` *before* `+config|get +client|list +info` on `exporter`, and add `+publish +info &config:* &ja4:* &geoip:*` on `management`.
  3. Switch Redis to `--maxmemory-policy volatile-lru` + `--appendonly yes` (`appendfsync everysec`).
  4. Wire a dedicated in-memory cached `DialHMACSecret` in `redis.New`, update `config:dial` + `config:dial:sig` atomically across all writers, and remove `async with` on the shared client in `dial_revert.py`.
  - **Verification Gate:** End-to-end integration test against real Redis 7.4 with `redis_acl.conf.template` verifying `POST /api/v1/blocklist` and `PUT /api/v1/dial` in `management` propagate to `ja4pd` within `< 1s` without `SIGHUP`.

---

#### `[STATE-03]` Cross-DC `SyncAgent` Infinite Replication Ping-Pong Loop, Permanent PEL Blackhole, and Unsigned `TTLMS` / Replay Gaps
- **Severity & Likelihood:** **High** (Certain when multi-DC `SyncAgent` is enabled — every replicated mutation bounces infinitely between DCs, while transient WAN drops permanently lose messages in the PEL).
- **Location:** [agent.go](../../internal/cluster/sync/agent.go#L180-L447), [agent.go](../../internal/cluster/sync/agent.go#L602-L675), [client.go](../../internal/redis/client.go#L164-L299).
- **Failure / Exploit Scenario:**
  1. **Infinite Replication Storm:** Inbound `SyncAgent.processInbound` ([agent.go](../../internal/cluster/sync/agent.go#L311-L333)) applies replicated mutations by calling `a.rc.Set`, `a.rc.SAdd`, `a.rc.SRem`, and `a.rc.ZAdd`—each of which unconditionally calls `c.maybeSync(...)` ([client.go](../../internal/redis/client.go#L240)), re-appending the inbound mutation to the local DC's outbound `ja4proxy:dc:<local>:sync:out` stream under `OriginDC = localDC` and ping-ponging every ban/list change between DCs forever!
  2. **Permanent PEL Blackhole:** `runPeerReplicationLoop` reads batches of 10 with `">"` (entering Redis PEL). If `deliverToPeer` fails on message `k`, `goto retry` calls `handlePendingMessages` ([agent.go](../../internal/cluster/sync/agent.go#L435-L447)), which reads 1 message with `"0"`, **neither delivers nor ACKs it**, and returns to the outer `">"` loop—permanently stranding messages `k..9` in the PEL!
  3. **Unsigned `TTLMS`, Infinite Historical Replay & Test Key:** `signEvent` omits `TTLMS` from the Ed25519 signed struct (allowing TTL tampering to `0` permanent or `1ms`); `verifyInboundEvent` enforces no lower-bound age on `OriginTS` (`handleDialRPC` checks no timestamp at all, allowing replay of old `Dial: 0` RPCs); `processInbound` allows `event.Key == "test-zset"` and drops `:removals` TTLs; `loadIntegrityKeys` generates an unshared random keypair if `IntegrityKeyFile == ""`.
- **Impact on Invariants:** Violates **Invariant #3 (Infinite Stream Growth)**, **State Consistency**, and **Security**.
- **Actionable Remediation:** Add non-syncing `SetRaw`/`SAddRaw`/`SRemRaw`/`ZAddRaw` methods on `redis.Client` for `processInbound`; drain and deliver+`XAck` all `"0"` PEL messages in a loop until empty before resuming `">"`; include `TTLMS` in `sigData`, enforce `|now - OriginTS| <= 60_000` + recent event-ID LRU dedup on both streams and Dial RPC, load per-peer public keys, and remove `"test-zset"`.
  - **Verification Gate:** Two-node `SyncAgent` integration test asserting a single `ban:1.2.3.4` produces exactly 1 stream write on DC-A and 0 outbound echo writes on DC-B, and recovers 100% of queued bans after a 10-second simulated WAN outage.

---

#### `[STATE-04]` `LoadSecurityLists` Wipes In-Memory JA4 Blacklists & Blocked CIDRs to Empty on Transient Redis Failure, Plus Ghost Expired Canonical Rules
- **Severity & Likelihood:** **High** (High likelihood — any Redis timeout during `SIGHUP` reload wipes all static and dynamic blacklists; expired UI allowlists stay active forever).
- **Location:** [pipeline_helpers.go](../../internal/server/pipeline_helpers.go#L164-L191) (`LoadSecurityLists`), [server.go](../../internal/server/server.go#L149-L154), [server.go](../../internal/server/server.go#L752-L757), [canonical_lists.py](../../management/api/routes/canonical_lists.py#L254-L309).
- **Failure / Exploit Scenario:**
  1. On `Server.Reload()`, `ReplaceConfig` loads static `proxy.yml` JA4 lists, and then `LoadSecurityLists` immediately calls `rc.SMembers` on `ja4:whitelist`, `ja4:blacklist`, and `geoip:blocked_cidrs`. If Redis is unreachable or times out (`5s`), `rc.SMembers` swallows the error and returns `nil`, and `LoadSecurityLists` calls `p.UpdateSets(empty, empty)` and `p.UpdateDynamicCIDRs(nil)`—**wiping 100% of static `proxy.yml` and previously loaded Redis blacklists/CIDRs from memory**! Even when Redis is healthy, `Reload()` overwrites static `proxy.yml` JA4 edits because `SeedSecurityLists` is not run and static lists aren't unioned.
  2. In `canonical_lists.py`, when an entry's `expires_at` passes, `_get_all_entries()` hides it from `GET /api/v1/allowlist` (`404` by ID), **but never executes `SREM` on `ja4:whitelist`, `ja4:blacklist`, or `static:allowlist`**, turning temporary allowlists into permanent, invisible ghost bypasses (and re-POSTing returns the expired record with `200 OK` without updating `expires_at`).
- **Impact on Invariants:** Violates **Invariant #1 (Accuracy)**, **Invariant #2 (Predictable Degradation)**, and **Security**.
- **Actionable Remediation:** Use error-returning `SMembersErr` in `LoadSecurityLists` so Redis errors retain last-known-good sets (incrementing a reload-error metric) and always union Redis dynamic sets with `cfg.Security.Whitelist`/`Blacklist` (and also load `static:allowlist`); add a periodic reaper in `management` (plus lazy cleanup on read/create) that atomically `SREM`s expired entries from `cfg["proxy_set"]`.
  - **Verification Gate:** Unit test running `Server.Reload()` while Redis is down and asserting static + prior dynamic `Blacklist` entries remain active in `Pipeline`; management test asserting an entry with `expires_at` in the past is removed from `ja4:whitelist`.

---

#### `[STATE-05]` Rate-Limiter `NOSCRIPT` Permanent Outage on Failover, Zero-TTL Self-Deletion, Unbounded ZSET Growth, `OffenseCounter` Full-Keyspace `SCAN` Storm, and Uncached RDAP Loop
- **Severity & Likelihood:** **High** (High likelihood during DDoS attacks or Redis failover).
- **Location:** [client.go](../../internal/redis/client.go#L394-L482), [sliding_window.lua](../../internal/redis/scripts/sliding_window.lua#L30-L45), [offense_counter.go](../../internal/security/offense_counter.go#L44-L66), [offense_counter.go](../../internal/security/offense_counter.go#L129-L135), [rdap_enrichment.go](../../internal/security/rdap_enrichment.go#L236-L289).
- **Failure / Exploit Scenario:**
  1. **`NOSCRIPT` Permanent Death:** After a Redis restart or Sentinel failover to a fresh replica, `c.slidingWinSHA` is non-empty so `EvalSha` fails forever with `NOSCRIPT` (`HealthCheck()` has 0 callers and only reloads if `c.slidingWinSHA == ""`).
  2. **Zero-TTL Self-Deletion & Unbounded ZSET + `CROSSSLOT`:** In `sliding_window.lua`, `ttl == 0` runs `EXPIRE key 0` (immediately deleting the key!), `KEYS[1]`/`KEYS[2]` lack `{...}` Cluster hash tags, and `ZADD` has no cardinality cap (100k RPS on one JA4 grows a multi-million member ZSET).
  3. **`OffenseCounter` `O(N_keyspace)` `SCAN` Storm:** On every rate-limit hit, `OffenseCounter.Increment` calls `CountKeys("offense:203.0.113.*")`, issuing a full-database `SCAN 0 MATCH ...` across millions of Redis keys per offending connection during an active botnet flood, uses non-atomic `INCR` + `EXPIRE` (leaving `TTL=-1` immortal keys if `EXPIRE` fails), and `pipeline.go:1198` immediately makes a redundant `GET` in `EscalatedAction`.
  4. **Uncached RDAP Outbound Loop & Dead `ban_cidr:*`:** `RDAPEnricher.enrich` (`rdap_enrichment.go:236`) queries `https://rdap.arin.net/registry/ip/<ip>`, reads top-level `result["name"]` (netblock handle, not RFC 9083 `vcardArray` org name), **never writes `rdap:ip:<ip>` back to Redis** (re-querying ARIN on every connection!), and writes `ban_cidr:<cidr>` keys that nothing in Go ever reads.
- **Impact on Invariants:** Violates **Invariant #2 (Graceful Degradation)**, **Invariant #3 (Bounded Redis Memory/CPU)**, and **State Consistency**.
- **Actionable Remediation:** Auto-reload `sliding_window.lua` on `NOSCRIPT` in `SlidingWindowCount` + wire a 30s `HealthCheck` ticker; add `{...}` hash tags, require `Window > 0` and `TTL > 0`, and skip `ZADD` once `ZCARD >= ban_threshold * 2`; replace `CountKeys("offense:...")` with a per-subnet `SADD offense:subnet:<cidr> <ip>` + `SCARD` Lua script (atomic with `INCR`+`EXPIRE`); cache `rdapResult` JSON (including negative/unknown results) in `rdap:ip:<ip>` with TTL and write block expansions to `geoip:blocked_cidrs` + Pub/Sub.
  - **Verification Gate:** Test executing `SCRIPT FLUSH` on Redis mid-traffic and asserting `SlidingWindowCount` recovers automatically on the very next call; benchmark asserting `OffenseCounter.Increment` executes in `O(1)` Redis commands regardless of total DB key count.

---

#### `[STATE-06]` HAProxy Production Healthcheck Mismatch (`"healthy"` vs `"ok"` on Loopback `:9090`) & Kubernetes Liveness Probe Cascade-Kill on Redis Blip
- **Severity & Likelihood:** **High** (Certain — `ja4proxy_workers` is permanently `DOWN` in `docker-compose.prod.yml`, and Kubernetes pods mass-restart on any single Redis ping failure).
- **Location:** [haproxy.cfg](../../config/haproxy.cfg#L66-L76), [health.go](../../internal/server/health.go#L16-L45), [values.yaml](../../deploy/charts/ja4proxy/values.yaml#L60-L76).
- **Failure / Exploit Scenario:**
  1. `config/haproxy.cfg:71` expects `\"status\":\ \"healthy\"` from `proxy:9090/health`, whereas `HandleHealth` (`health.go:34-40`) returns `{"redis":"ok","status":"ok"}` AND binds `127.0.0.1:9090` by default (refusing HAProxy's Docker-bridge probe). Thus `ja4proxy_workers` permanently fails healthchecks (`nbsrv == 0`), dumping all traffic onto unchecked `backend emergency`.
  2. In Helm (`values.yaml:60-76`), `livenessProbe` targets `/health:9090`. Besides failing against loopback `127.0.0.1` / `MetricsAuthMiddleware`, `HandleHealth` bypasses `s.HealthState` (`FailThreshold: 3`) and returns `HTTP 503` on a **single** Redis `Ping` error—causing kubelet to kill and `CrashLoopBackOff`-restart every proxy pod simultaneously during a transient Redis failover!
- **Impact on Invariants:** Violates **Invariant #2 (Graceful Fail-Open Degradation without Dropping Traffic)** and **Redundancy**.
- **Actionable Remediation:** Split health endpoints into `/livez` (process & accept-loop alive; **never** depends on Redis; exempt from `MetricsAuthMiddleware` or served on a dedicated health port) and `/readyz` (uses `s.HealthState` hysteresis; returns `200` when `fail_open: true` and listener is healthy, `503` only when draining or fail-closed with open breaker); point K8s `livenessProbe` at `/livez` and update `haproxy.cfg` to expect `"status":"ok"` on `/livez`.
  - **Verification Gate:** Compose + Helm integration test stopping Redis for 30s and asserting HAProxy keeps `worker1` `UP` and Kubernetes triggers zero container restarts while `fail_open: true`.

---

#### `[STATE-07]` `cache.LRU` Treats Negative TTLs as Immortal and Exposes No Invalidation API
- **Severity & Likelihood:** **Low** (Low likelihood — latent bug if negative config TTL reaches `LRU.Set`, and prevents DSAR/reload cache clearing on per-IP signal caches).
- **Location:** [local.go](../../internal/cache/local.go#L40-L47).
- **Failure / Exploit Scenario:** `LRU.Set` sets `expires = time.Now().Add(ttl)` only `if ttl > 0`. A negative `ttl` leaves `expires` at `time.Time{}` (`IsZero() == true`), which `Get` (line 75) treats as **never expiring**. `LRU` also lacks `Clear()`, leaving stale IP entries in `TapConsumer`, `JA4TConsumer`, and `AbuseIPDB` across reloads and GDPR erasures.
- **Impact on Invariants:** Minor **State Consistency** & **Privacy** hygiene gap.
- **Actionable Remediation:** Treat `ttl < 0` in `LRU.Set` as an immediate `Delete(key)` / no-op and add `Clear()` + `DeletePrefix(ip)` methods.
  - **Verification Gate:** Unit test calling `lru.Set("k", "v", -1*time.Second)` and asserting `lru.Get("k")` returns `(nil, false)`.

---

### Domain 5: Observability & Silent-Failure Blind Spots

#### `[OBS-01]` Zero Connection Events Emitted to `events:connection` Under Default Config, Dead `Dispatcher.Run` (200ms Exit & HMAC Mismatch), and 100% Drop of New Analytics Findings
- **Severity & Likelihood:** **Critical** (Certain — 100% of Redis Stream telemetry, webhook deliveries, and Phase 826/827 analytics findings are silently dropped in standard deployments).
- **Location:** [events.go](../../internal/server/events.go#L63) (`EmitConnectionEvent`), [server.go](../../internal/server/server.go#L161-L189), [delivery.go](../../internal/webhook/delivery.go#L242-L255), [delivery.go](../../internal/webhook/delivery.go#L371-L388), [output_writer.py](../../src/analytics/output_writer.py#L55), [partials.py](../../management/api/routes/partials.py#L1283-L1340).
- **Failure / Exploit Scenario:**
  1. `EmitConnectionEvent` ([events.go](../../internal/server/events.go#L63)) begins with `if s.Dispatcher == nil || connCtx == nil || result == nil { return }`. Because `s.Dispatcher` is only constructed when `cfg.Webhooks.Enabled == true` (default `false`), **zero connection events ever reach `StreamEventQueue` or `events:connection`**, silently starving Analytics, Management Live Feed, DSAR exports, and PCI-DSS packs while every health check stays green!
  2. Even if `webhooks.enabled: true`: (a) `s.Dispatcher.Run(ctx)` is never invoked in `Server.Serve`; (b) `Dispatcher.Run` ([delivery.go](../../internal/webhook/delivery.go#L386)) exits permanently on `err == redis.Nil` after the first 200ms idle `XRead` poll (and spin-loops at 100% CPU on transient Redis errors, or replays 100k events from `"0"` on restart); and (c) `deliverToEndpoint` (lines 242–255) signs `payloadMap` *before* inserting `"signature": sig`, so `X-JA4Proxy-Signature` never matches the transmitted HTTP body `payloadBytes`!
  3. In Analytics -> Management UI, `stream_consumer.py:675,719` emits `type="ja4_intelligence"` and `type="distributed_client"`, which are missing from `FINDING_SCHEMA["type"]["enum"]` in both `output_writer.py:55` and `partials.py:1283`—causing `_validate_finding()` to **silently discard 100% of both finding types**! (Also `stream_consumer.py` never `XACK`s invalid-HMAC events, leaking PEL entries forever.)
- **Impact on Invariants:** Direct violation of **Invariant #2 (Observable, Graceful Degradation — Silent Failures Unacceptable)**.
- **Actionable Remediation:** Gate `EmitConnectionEvent` on `s.StreamEventQueue == nil` instead of `s.Dispatcher == nil`; start `go s.Dispatcher.Run(ctx)` when `s.Dispatcher != nil`, `continue` on `redis.Nil`, add backoff + `XReadGroup` consumer groups, and compute `X-JA4Proxy-Signature` over the exact `payloadBytes` sent on the wire; add `"ja4_intelligence"` and `"distributed_client"` to `FINDING_SCHEMA` and `XACK` rejected poison-pill stream entries after dead-lettering/counting.
  - **Verification Gate:** Integration test with `webhooks.enabled: false` sending 5 TLS connections through `ja4pd` and asserting `XLEN events:connection >= 5`; webhook unit test verifying `HMAC(secret, receivedHTTPBody) == X-JA4Proxy-Signature` and asserting `Dispatcher.Run` survives a 500ms idle gap before delivering an event.

---

#### `[OBS-02]` `/health/deep` & Management `/api/v1/health` Trigger Unthrottled Redis Keyspace Scans While Reporting `200 OK` Under Saturation
- **Severity & Likelihood:** **High** (High likelihood — dashboard/probe polling degrades single-threaded Redis under high key counts, while saturated/misconfigured proxies report healthy).
- **Location:** [health.go](../../internal/server/health.go#L47-L214) (`HandleHealthDeep`), [metrics_middleware.go](../../internal/server/metrics_middleware.go#L16-L129), [server.go](../../internal/server/server.go#L294-L298), [health.py](../../management/api/routes/health.py#L36-L55).
- **Failure / Exploit Scenario:**
  1. `HandleHealthDeep` (and `/metrics/summary`) executes `s.Redis.CountKeys(ctx, "ban:*")` (`SCAN 0 MATCH ban:* COUNT 0`, ~10 keys/RPC across the entire Redis keyspace) and calls `prometheus.DefaultGatherer.Gather()` twice per request. Even worse, `management`'s unauthenticated `GET /api/v1/health` (`health.py:55`) executes blocking `await redis.keys("proxy:heartbeat:*")` (`O(N)` full Redis freeze!).
  2. In `server.go:294-298`, `MetricsAuthMiddleware` wraps `MetricsRateLimitMiddleware` (allowing unthrottled remote auth brute-force), while `MetricsRateLimiter` performs an `O(4096)` linear map scan under mutex on IP churn and logs an unthrottled `WARN` on every 429.
  3. `/health/deep` returns `HTTP 200 OK` even when `AcceptSem` is 100% saturated (`accept_overflow`), `workChan` is dropping scoring jobs, `slidingWinSHA == ""`, or the TLS certificate is expired (`certDaysRemaining` clamped to `0`).
- **Impact on Invariants:** Compromises **Invariant #2 (Observable Degradation)** and **Redis Latency Stability**.
- **Actionable Remediation:** Maintain active ban count via a background 60s sampler (`SCAN ... COUNT 1000`) cached in an atomic gauge; replace `redis.keys("proxy:heartbeat:*")` in `health.py` with a `proxy:nodes` SET/ZSET or `SCAN`; place `MetricsRateLimitMiddleware` *outside* `MetricsAuthMiddleware` with 1/sec rate-limited logging; surface `AcceptSem` utilization, `workChan` utilization, `CircuitBreaker` state, and Lua SHA health in `/health/deep`.
  - **Verification Gate:** Benchmark `/health/deep` and `/api/v1/health` against a Redis instance populated with 200,000 keys and assert `< 5ms` response time and zero `KEYS` commands in `MONITOR`.

---

#### `[OBS-03]` Synchronous Mutex-Locked `os.Stdout` Logging + Per-Connection `os.Hostname()` Syscall on Hot Path & Silent TLS Parse / Tarpit Drop Blind Spots
- **Severity & Likelihood:** **Medium** (High likelihood under high RPS or container log backpressure).
- **Location:** [server.go](../../internal/server/server.go#L572-L576), [server.go](../../internal/server/server.go#L596-L614), [ecs_formatter.go](../../internal/logging/ecs_formatter.go#L41-L70), [tarpit.go](../../internal/server/tarpit.go#L71-L80), [blocklists.go](../../internal/security/blocklists.go#L191-L195).
- **Failure / Exploit Scenario:**
  1. `HandleConn` logs an `INFO` JSON line synchronously **before** `s.Forward()` on 100% of connections. All connection goroutines contend on `logrus.Logger`'s single mutex writing unbuffered `os.Stdout` (stalling TLS forwarding if the container log driver blocks), while `ECSFormatter.doECS` calls `os.Hostname()` (`uname` syscall) on **every log entry** and `doLegacy` allocates a new `logrus.JSONFormatter` per entry.
  2. When `tlsparse.ParseClientHello(data)` fails (`server.go:573`), **zero metric and zero log** are recorded—ClientHello parse drift or mass truncation is completely invisible! Likewise, when `tarpitConn` dial/write fails (`tarpit.go:71-80`), it logs only at `Debug` and increments **no error counter** (and `BlocklistManager.Check` at `blocklists.go:193` erroneously records its sub-microsecond trie lookup into `ja4proxy_pipeline_duration_seconds`, skewing pipeline latency histograms by 2× and skipping `BlocklistMatchesTotal` on hard-block returns at line 209!).
- **Impact on Invariants:** Violates **Invariant #2 (No Silent Failures)** and degrades **Hot-Path Throughput**.
- **Actionable Remediation:** Cache `hostname` and `JSONFormatter` at `ECSFormatter` construction; move per-connection access logging to an async bounded ring-buffer writer with a `ja4proxy_log_drops_total` counter; add `ja4proxy_tls_parse_errors_total{reason}` in `HandleConn` and `ConnectionErrorsTotal.WithLabelValues("tarpit_dial")` in `Tarpit()`; remove `PipelineDurationSeconds.Observe` from `BlocklistManager.Check` and increment `BlocklistMatchesTotal` before the `isBypass` return.
  - **Verification Gate:** Unit test asserting `ParseClientHello` errors increment `ja4proxy_tls_parse_errors_total`, failed tarpit dials increment `ja4proxy_connection_errors_total`, and `PipelineDurationSeconds` records exactly 1 sample per `HandleConn`.

---

#### `[OBS-04]` Unvalidated Prometheus Label Injection in `SyncAgent`, Dead Registered Collectors, and Unused/Poisonable `CardinalityGuard`
- **Severity & Likelihood:** **Medium** (Medium likelihood — dead metrics blind alerting rules; compromised WAN peer can explode Prometheus TSDB memory).
- **Location:** [agent.go](../../internal/cluster/sync/agent.go#L177), [agent.go](../../internal/cluster/sync/agent.go#L425), [metrics.go](../../internal/metrics/metrics.go#L26-L32), [metrics.go](../../internal/metrics/metrics.go#L56), [metrics.go](../../internal/metrics/metrics.go#L108-L112), [metrics.go](../../internal/metrics/metrics.go#L337-L350), [metrics.go](../../internal/metrics/metrics.go#L558-L588).
- **Failure / Exploit Scenario:**
  1. `SyncAgent.handleInbound` (`agent.go:177`) calls `metrics.SyncEventsProcessedTotal.WithLabelValues(event.Op, event.OriginDC).Inc()` using unvalidated `event.Op` from the network payload, allowing unbounded label cardinality if a peer key is compromised.
  2. Seven registered Prometheus metrics (`ja4proxy_security_events_total`, `ja4proxy_signal_total`, `ja4proxy_dial_changes_total`, `ja4proxy_write_buffer_queue_depth`, `ja4proxy_write_buffer_dropped_total`, `ja4proxy_redis_health`, `ja4proxy_redis_script_reloads_total`) are never updated in live Go daemon paths, causing Alertmanager rules watching them to stay permanently green. Meanwhile `SNIGuard` and `JA4Guard` (`metrics.go:586-587`) are unused and lack TTL/LRU eviction (1,000 attacker inputs permanently collapse all future values to `"other"`).
- **Impact on Invariants:** Compromises **Invariant #2 (Observability Integrity)** and **Invariant #3 (Bounded Metric Memory)**.
- **Actionable Remediation:** Restrict `event.Op` labels to the closed enum `{"set","sadd","srem","zadd"}`; wire `SignalTotal`, `SecurityEventsTotal`, `DialChangesTotal`, and `Redis.HealthCheck` (and remove obsolete `WriteBuffer*` aliases for `StreamEventQueue*`).
  - **Verification Gate:** Automated metric-liveness test verifying every collector registered in `metrics.Collectors()` has at least one non-test caller in `cmd/` or `internal/`.

---

#### `[OBS-05]` Broken Management Audit, Changes, Snapshot, and Compliance Evidence Views (`WRONGTYPE`, Schema Field Mismatches, Truncated Historical Queries)
- **Severity & Likelihood:** **Medium** (Certain — SOC UI panels and PCI-DSS v4.0 evidence ZIPs render empty/corrupt outputs against the Go proxy).
- **Location:** [partials.py](../../management/api/routes/partials.py#L394-L396), [partials.py](../../management/api/routes/partials.py#L1029), [snapshots.py](../../management/api/routes/snapshots.py#L94-L97), [pack_builder.py](../../management/compliance/pack_builder.py#L175-L215), [pack_builder.py](../../management/compliance/pack_builder.py#L414), [classifier.go](../../internal/compliance/classifier.go#L20-L33), [classifier.go](../../internal/compliance/classifier.go#L105), [pagination.go](../../internal/compliance/pagination.go#L95-L102).
- **Failure / Exploit Scenario:**
  1. `panel5_changes_partial` (`partials.py:1029`) executes `XREVRANGE` on `management:audit_log` (a Redis `LIST`), raising `WRONGTYPE` every 30s; `audit_partial` (`partials.py:394`) reads `"user"`/`"action"` instead of `write_audit`'s `"actor_id"`/`"action_type"`; `snapshots.py:94` reads legacy `fields["client_ip"]` instead of ECS JSON `fields["event"]`.
  2. `PciDssPackBuilder` (`pack_builder.py:175,213,414`) checks `fields.get("action_taken") != "blocked"` (producing 0 events for Go ECS `"event.action": "block"`), aborts `_query_audit_entries` on index 0 whenever any newer `LPUSH` audit entry exists (`return entries` instead of `continue`), and exports blank `"identity"`/`"details"` columns.
  3. Go's `SignalClassifier` (`classifier.go:20-33,105`) expects Python signal names (`tor_exit`, `spamhaus_drop`, `sni_missing`) as `[]string`, while Go emits `asn_tor`, `blocklist_spamhaus_drop`, `missing_sni` inside structured `"ja4proxy.signals"` maps; `PageIterator.Next` (`pagination.go:95`) truncates early on empty filtered pages and lacks cycle detection.
- **Impact on Invariants:** Compromises **Observability** and **Audit/Compliance Evidence Accuracy**.
- **Actionable Remediation:** Align `partials.py`, `snapshots.py`, `pack_builder.py`, and `classifier.go` to the canonical ECS JSON (`fields["event"]`) and `write_audit` (`actor_id`, `action_type`, `LPUSH` `LRANGE` with `continue` for `ts > to_dt`), and fix `PageIterator.Next` to advance across empty pages while guarding seen `NextPageToken`s.
  - **Verification Gate:** Integration test feeding real Go `EmitConnectionEvent` payloads and `write_audit` records into Redis and asserting non-empty, accurately attributed outputs from `PciDssPackBuilder.build()`, `snapshots`, and `partials`.

---

#### `[OBS-06]` Unmapped `ClassifyConnError` Sources and ECS `"rate_limited"` vs `"rate_limit"` Severity Key Mismatch
- **Severity & Likelihood:** **Low** (Certain — minor metric/ECS classification loss).
- **Location:** [pipeline_helpers.go](../../internal/server/pipeline_helpers.go#L246-L268) (`ClassifyConnError`), [ecs_formatter.go](../../internal/logging/ecs_formatter.go#L23-L30) (`severityMap`).
- **Failure / Exploit Scenario:** `server.go:520` calls `ClassifyConnError("client_read_post_proxy_hdr", err)` and `forward.go:61` calls `ClassifyConnError("backend_proxy_header", err)`, neither of which has a `case` in `ClassifyConnError`, collapsing into `"timeout"`/`"unknown"`. In `ecs_formatter.go:26`, `severityMap` keys `"rate_limited": 3`, whereas `PipelineResult.Action` is `"rate_limit"`, omitting `event.severity` on rate-limited ECS logs.
- **Impact on Invariants:** Minor **Observability** fidelity loss.
- **Actionable Remediation:** Add `"client_read_post_proxy_hdr"` and `"backend_proxy_header"` cases to `ClassifyConnError` and map `"rate_limit": 3` in `severityMap`.
  - **Verification Gate:** Table-driven unit test asserting every `ClassifyConnError` call site in `internal/server/` maps to a dedicated non-`"unknown"` label and all 6 pipeline actions emit `event.severity` `1..6`.

---

### Domain 6: Privacy, Data Protection & Compliance Risk (GDPR / EU Context)

#### `[PRIV-01]` GDPR Art. 17 DSAR Erasure (`DELETE /api/v1/compliance/dsar/{ip}`) Fails to Erase `events:connection`, 15+ Per-IP Redis Stores, and `management:gdpr_erasure_log` Tombstones
- **Severity & Likelihood:** **Critical** (Certain — every Art. 17 erasure request returns `200 OK` while retaining the subject's full connection/SNI/fingerprint history in Redis and allowing backups to resurrect deleted keys).
- **Location:** [compliance.py](../../management/api/routes/compliance.py#L387-L648) (`dsar_export` vs `dsar_erase`), [restore.go](../../internal/backup/restore.go#L20), [restore.go](../../internal/backup/restore.go#L232-L265).
- **Failure / Exploit Scenario:**
  1. `GET /api/v1/compliance/dsar/{ip}` exports `connection_history` and `fingerprint_associations` from `events:connection`. Yet `DELETE /api/v1/compliance/dsar/{ip}` (`dsar_erase`) **never deletes matching entries from `events:connection`**! Calling `GET /dsar/{ip}` 1 second after `DELETE /dsar/{ip}` still returns 100% of the subject's connection history.
  2. `dsar_erase` deletes legacy `rv:{ip}` instead of Go's `return_visitor:{ip}`, and completely omits `webhooks:dlq`, `ja4proxy:dc:*:sync:out`, `beacon:suspects` (`{ip}:{ja4}` ZSET members), `fp:os:ip:{ip}`, `fp:ja4t:ip:{ip}`, `fp:ja4q:ip:{ip}`, `fp:ban_intent:ip:{ip}`, `dns:fcrdns:{ip}`, `abuseipdb:{ip}`, `rdap:ip:{ip}`, `offense:{ip}`, `ratelimit:ip:{ip}`, `ratelimit:ip_ja4:{ip}:*`, `audit:last_score:{ip}`, `mgmt:auth:login_failures:{ip}`, `mgmt:auth:login_lockout:{ip}`, and `ja4:watchlist` (`SREM` missed on watchlist deletion), nor does it canonicalize IPv6 / IPv4-mapped IPv6 addresses.
  3. `dsar_erase` writes only to `management:audit_log` and **never pushes a tombstone to `management:gdpr_erasure_log`**, which is the exact key `ja4p restore` (`restore.go:20,241`) reads to prevent backup resurrection!
- **Impact on Invariants:** Direct **GDPR Art. 17 Non-Compliance / Legal & Privacy Liability**.
- **Actionable Remediation:** Unify `dsar_erase` and `scripts/gdpr_delete.py` onto a single canonical IP-erasure engine (`canonical_ip` with IPv4-in-IPv6 unmapping) that `XDEL`s matching entries across `events:connection`, `webhooks:dlq`, and `ja4proxy:dc:*:sync:out`, removes `{ip}:*` members from `beacon:suspects`, deletes all 18+ per-IP Redis keys, purges in-process proxy caches via Pub/Sub, and records a durable salted-hash (or tombstone) entry in `management:gdpr_erasure_log`.
  - **Verification Gate:** End-to-end DSAR invariant test populating every Redis key family for an IP (including IPv6 compressed/expanded forms and `events:connection`), running `DELETE /api/v1/compliance/dsar/{ip}`, and asserting `GET /api/v1/compliance/dsar/{ip}` returns zero records across all categories and `SCAN` finds zero non-exempt keys containing the IP.

---

#### `[PRIV-02]` `ja4p restore` Resurrects GDPR-Erased Subjects, Destroys Its Own Lock on `--force`, and Makes Expiring PII Keys Immortal
- **Severity & Likelihood:** **High** (High likelihood during disaster recovery).
- **Location:** [restore.go](../../internal/backup/restore.go#L119-L265), [classify.go](../../internal/backup/classify.go#L79-L99), [defaults.go](../../internal/backup/defaults.go#L8-L22), [canonicalip.go](../../internal/fingerprint/canonicalip.go#L28-L39).
- **Failure / Exploit Scenario:**
  1. **Resurrection Paths:** (a) `SubjectIP("beacon:suspects")` and `SubjectIP("ip:whitelist")` return `("", false)`, so `RestoreReplace` restores composite PII sets wholesale without scrubbing erased IP members; (b) `snap.Manifest.CreatedAt` is stamped *before* multi-minute `collect()` runs, and `loadTombstones` skips any tombstone with `!ts.After(backupCreatedAt)` (dropping erasures that occurred during `collect()` or within the same RFC3339 second); (c) `loadTombstones` fails open on `LRange` errors; (d) `management:gdpr_erasure_log` itself stores plaintext erased IPs (backed up in `DefaultKeyPrefixes`!), is capped at 1,000 entries, and is polluted by `dry_run` runs; (e) `CanonicalIP` / `SubjectIP` do not `Unmap()` `::ffff:x.x.x.x`.
  2. **Self-Deleted Lock & Immortalized Volatile Keys:** Step 4 acquires `backup:operation_lock`, then Step 7 (`restore.go:166`) runs `FlushDB` on `--force`, deleting its own lock mid-restore! In `restoreBatch` (`restore.go:219-223`), `PTTL` values of `0` or `-2` (expiring/expired during `dumpBatch`) map to `ttl = 0` (`RESTORE` immortal / no expiry!), and positive `TTLMillis` is not reduced by `now - CreatedAt`.
- **Impact on Invariants:** Compromises **Privacy (GDPR Art. 17 Resurrection & Retention Extension)** and **State Consistency**.
- **Actionable Remediation:** Re-acquire `backup:operation_lock` with an owner UUID token immediately after `FlushDB` (releasing via Lua compare-and-delete); store keyed HMAC-SHA256 IP tokens in tombstones instead of plaintext IPs, fail **closed** if tombstone loading fails, apply all tombstones regardless of `CreatedAt` (including post-restore `ZREM`/`SREM` on composite sets), call `addr.Unmap()`, and compute `remainingTTL = ent.TTLMillis - elapsedMs` (skipping expired entries when `ent.TTLMillis != -1 && remainingTTL <= 0`).
  - **Verification Gate:** Unit test backing up a key with `TTLMillis = 500`, advancing injectable clock by `1s`, and asserting `Restore` skips the expired key rather than restoring it with `PTTL == -1`, plus a test asserting erased members inside `beacon:suspects` are stripped on restore.

---

#### `[PRIV-03]` GDPR Art. 5(1)(e) Retention Purge Scheduler Unwired, Seconds-vs-Milliseconds Bug Wipes Live Beaconing Data, and `rv:*`/Stream Retention Gaps Leave Expired PII Indefinitely
- **Severity & Likelihood:** **High** (Certain — automatic retention never runs; manual runs wipe active C2 detections while leaving `return_visitor:*`, `webhooks:dlq`, and `ja4proxy:dc:dc-a:sync:out` untouched).
- **Location:** [purge.py](../../management/compliance/purge.py#L147-L152), [purge.py](../../management/compliance/purge.py#L248-L291), [compliance.py](../../management/api/routes/compliance.py#L665), [server.go](../../internal/server/server.go#L125-L128), [beaconing_detector.go](../../internal/security/beaconing_detector.go#L127).
- **Failure / Exploit Scenario:**
  1. No background task in `management/api/main.py` ever invokes `GDPRPurge.run()` on schedule, and `POST /api/v1/compliance/purge-expired` (`compliance.py:665`) constructs `GDPRPurge(redis)` with no config dict (while `proxy.yml:956` uses `retention_days` / `beaconing_retention_days` vs `purge.py`'s `connection_log_retention_days` / `analytics_retention_days`).
  2. **1000× Unit Mismatch Wipes Live Beaconing:** Go's `BeaconingDetector` ([beaconing_detector.go](../../internal/security/beaconing_detector.go#L164)) scores `beacon:*` ZSETs in **Unix seconds** (`~1.79e9`), whereas `GDPRPurge.run()` ([purge.py](../../management/compliance/purge.py#L150-L152)) passes **milliseconds** (`cutoff_ms ~ 1.79e12`) into `zremrangebyscore(key, "-inf", cutoff_ms - 1)`—deleting **100% of live active beaconing state** on every purge!
  3. **Orphaned PII Stores:** `_purge_rv_hashes` scans `rv:*` (ISO strings) instead of Go's `return_visitor:*` (epoch ints); `beacon:suspects` has no `EXPIRE`; `webhooks:dlq` is never trimmed by age; and `DefaultConfig()` sets `Sync.DCID = "dc-a"`, causing every single-node proxy (`server.go:125`) to append every `ban:<ip>` to an unconsumed, untrimmed `ja4proxy:dc:dc-a:sync:out` stream!
- **Impact on Invariants:** Violates **Invariant #1 (Destroys Live Beaconing Detections)**, **Invariant #3 (Unbounded/Unpurged Streams)**, and **GDPR Art. 5(1)(e) Storage Limitation**.
- **Actionable Remediation:** Wire an async scheduled `GDPRPurge` task in `main.py:_lifespan` reading `proxy.yml`'s `gdpr:` keys; pass **Unix seconds** (`cutoff_s`) to `_purge_beaconing`; scan `return_visitor:*` parsing integer epoch timestamps (and set Redis `EXPIRE` at write time on `return_visitor:*` and `beacon:suspects`); trim `webhooks:dlq` and `ja4proxy:dc:*:sync:out` with `XTRIM MINID`; and only call `rc.EnableSync` when `len(cfg.Sync.RemotePeers) > 0`.
  - **Verification Gate:** Cross-language integration test where Go `BeaconingDetector.MaybeRecord` writes both a 40-day-old and a 5-minute-old observation, `GDPRPurge.run()` executes, and the 5-minute-old observation survives while the 40-day-old one and `return_visitor:*` are purged.

---

#### `[PRIV-04]` `SensitiveFieldRedactor` Hook Unwired in Production + Fail-Open `ENVIRONMENT` Check + Non-String `error` Bypass + Unconfigurable IP/SNI Pseudonymization
- **Severity & Likelihood:** **High** (Certain — `NewSensitiveFieldRedactor()` has 0 production callers, and every connection logs raw client IP + SNI + backend host at `INFO`).
- **Location:** [redactor.go](../../internal/logging/redactor.go#L32-L104), [pipeline_helpers.go](../../internal/server/pipeline_helpers.go#L23-L48) (`NewLogger`), [server.go](../../internal/server/server.go#L596-L614) (`HandleConn`), [main.go](../../cmd/ja4-tap/main.go#L539-L574).
- **Failure / Exploit Scenario:**
  1. `server.NewLogger` never calls `log.AddHook(jalogger.NewSensitiveFieldRedactor())` (regressing `JA4PROXY-2026-0048`), while `config/loader.go` and `netbox.go` log directly to `logrus.StandardLogger()`.
  2. Even when attached: (a) `NewSensitiveFieldRedactor` fails open (`Enabled: false`) if `ENVIRONMENT` is unset or `"staging"` (inconsistent with `JA4PROXY-2026-0093`); (b) `Fire()` skips non-`string` values (`v.(string)`), leaving `entry.Data["error"]` (`*os.PathError`, `*net.OpError`, `*url.Error`) unredacted; (c) `addrFields` misses `"dst_ip"`, `"host"`, and `"remote_addr"`; and (d) there is no configurable IP truncation/HMAC pseudonymization or SNI hashing option for EU deployments where logging 100% of allowed user `(client_ip, sni)` pairs at `INFO` (`server.go:596`, `ja4-tap/main.go:539`) exceeds GDPR Art. 5(1)(c) data minimization.
- **Impact on Invariants:** Compromises **Privacy (GDPR Data Minimization)** and **Topology Confidentiality**.
- **Actionable Remediation:** Attach `SensitiveFieldRedactor` in `NewLogger` and `logrus.StandardLogger()`, default `Enabled: true` outside explicit dev/test environments, redact `error`/`fmt.Stringer` fields and `"dst_ip"`/`"host"`/`"remote_addr"`, and add `gdpr.anonymize_allowed_logs` / `gdpr.ip_pseudonymization_salt` controls to omit or keyed-HMAC client IPs/SNIs on `action == "allow"` logs.
  - **Verification Gate:** Unit test logging `log.WithError(&os.PathError{Path: "/etc/secret/tls.key"}).WithField("dst_ip", "10.20.30.40:443").Info("test")` via `server.NewLogger(cfg)` with `ENVIRONMENT=""` and asserting neither `/etc/secret` nor `10.20.30.40` appears in output.

---

#### `[PRIV-05]` Cleartext PII Transmission, CEF/LEEF/CSV Delimiter Injection, and Fallible VRL Drops in SIEM / Vector Integrations
- **Severity & Likelihood:** **Medium** (Medium likelihood when deploying shipped SIEM templates).
- **Location:** [vector-interlink.yaml](../../config/integrations/vector-interlink.yaml#L36-L54), [vector-qradar-leef.yaml](../../config/integrations/vector-qradar-leef.yaml#L98-L120), [vector-splunk-hec.yaml](../../config/integrations/vector-splunk-hec.yaml#L33-L45), [pack_builder.py](../../management/compliance/pack_builder.py#L331), [audit.py](../../management/api/routes/audit.py#L131).
- **Failure / Exploit Scenario:** `vector-qradar-leef.yaml` ships raw `source.ip` and `ja4proxy.sni` over cleartext UDP/514 without escaping LEEF `\t`/`=` delimiters (and checks `"blocked"`/`"banned"` instead of `"block"`/`"ban"`); `vector-interlink.yaml` writes `.cef` instead of `.message` without escaping CEF `|`/`=`/`\`; all 5 Vector configs use fallible `parse_json!` on `stdin` (crashing/dropping non-JSON startup lines); and compliance CSV exports in `pack_builder.py` / `audit.py` do not sanitize leading `=`, `+`, `-`, `@` spreadsheet formulas (CWE-1236).
- **Impact on Invariants:** Compromises **Privacy (Cleartext PII in Transit)** and **Telemetry Integrity**.
- **Actionable Remediation:** Default QRadar/Interlink sinks to TLS (`mode: tcp` + `tls.verify_certificate: true`), escape CEF/LEEF delimiters, use non-aborting `parsed, err = parse_json(.message)` in VRL, prefix CSV cells starting with `[=+-@\t\r]` with `'`, and document external SIEM retention alignment in GDPR runbooks.
  - **Verification Gate:** `vector validate` + VRL unit fixtures feeding non-JSON lines and SNIs containing `|src=1.1.1.1\t` across all 5 `config/integrations/vector-*.yaml` files.

---

### Domain 7: Testing, Verification & Operational Readiness Gaps

#### `[TEST-01]` Missing End-to-End Config-to-Pipeline & Production-Compose Boot Gates Allowed 14+ Dead Subsystems and Unbootable Seccomp/HAProxy Configs to Ship Green
- **Severity & Likelihood:** **Critical** (Proven — `[SEC-01]`, `[STATE-01]`, `[STATE-02]`, `[STATE-06]`, `[SEC-08]`, and `[OBS-01]` all passed CI undetected).
- **Location:** [proxy_coverage_test.go](../../cmd/ja4pd/proxy_coverage_test.go#L22-L170), [server_test.go](../../internal/server/server_test.go#L764-L810), [loader.go](../../internal/config/loader.go#L1966) (`Config.Validate` — uncalled by `ja4pd`), [test_pentest_seccomp_prod_compose_regression.py](../../tests/unit/test_pentest_seccomp_prod_compose_regression.py).
- **Failure / Exploit Scenario:** Unit tests tested `config.Load`, `BuildBlocklistFeeds`, `PubSubHandler`, `CircuitBreaker`, `SensitiveFieldRedactor`, and `security.Pipeline` **in isolation** (constructing `&security.PipelineConfig{...}` by hand or mutating private fields like `c.integrityKeyFile`), while compose regression tests checked static YAML regexes without booting `docker-compose.prod.yml`. Consequently, the severed `config/proxy.yml -> BuildPipelineConfig -> Server.Serve` production wiring and broken `seccomp/proxy.json` + `haproxy.cfg` healthcheck shipped with 100% green CI.
- **Impact on Invariants:** Undermines **every Core System Invariant** by allowing dead security/telemetry controls into production.
- **Actionable Remediation:**
  1. Add a mandatory Go wiring-completeness test using `reflect` to assert `BuildPipelineConfig` populates every field of `security.PipelineConfig` from `config/proxy.yml`, and assert `Server.Serve` registers `SensitiveFieldRedactor`, `PubSubHandler`, `Redis.HealthCheck`, and emits to `events:connection` under default `config/proxy.yml`.
  2. Add a CI smoke job that boots `docker-compose.prod.yml` (with its real `seccomp/proxy.json`, `haproxy.cfg`, and `redis_acl.conf.template`), asserts HAProxy marks `ja4proxy_workers` `UP`, forwards a TLS handshake, verifies an event lands in `events:connection` and is ingested by `analytics`, and applies a live blocklist update from `management`.
  - **Verification Gate:** CI fails immediately if any new `PipelineConfig` field is added without a corresponding mapping in `BuildPipelineConfig` or if `docker-compose.prod.yml` fails an end-to-end TLS + telemetry + Pub/Sub round-trip.

---

#### `[TEST-02]` Vacuous Fuzzing & Differential Harnesses (`FuzzProtocolSmuggling` Always-False Assertion, Single-Record/No-Oracle `FuzzFragmentation`, Incomplete `FuzzDifferentialClientHello`, Broken Hypothesis Payload)
- **Severity & Likelihood:** **High** (Certain — fuzz targets execute in CI without testing their stated security invariants).
- **Location:** [fuzz_test.go](../../cmd/ja4pd/fuzz_test.go#L97-L252), [splice_invariant_test.go](../../cmd/ja4pd/splice_invariant_test.go#L55-L140), [differential_fuzz_test.go](../../internal/tls/differential_fuzz_test.go#L136-L210), [test_api_contract_fuzz.py](../../management/tests/test_api_contract_fuzz.py#L90-L141), [fuzzing.yml](../../.github/workflows/fuzzing.yml).
- **Failure / Exploit Scenario:**
  1. `FuzzProtocolSmuggling` ([fuzz_test.go](../../cmd/ja4pd/fuzz_test.go#L183-L246)) sets `no := false; cfg.Security.EnforceTLSRecord = &no` (line 184), then guards its sole failure check with `if data[0] != 0x16 && p.cfg.Security.ProtocolLockdownEnabled()` (line 237)—evaluating to **`false` on 100% of fuzz executions**!
  2. `FuzzFragmentation` (lines 97–168) caps input at `4096` bytes (never reaching 16 KiB multi-record or 32 KiB pool boundaries), disables `EnforceTLSRecord`, immediately calls `c.Close()` on the backend without reading forwarded bytes or checking `JA4`, and opens 2 real TCP listeners + `time.Sleep(1ms)` per iteration (leaking background `handleConn` goroutines).
  3. `FuzzDifferentialClientHello` (`differential_fuzz_test.go:138`) checks SNI parity **only** when `crypto/tls` extracts a non-empty `ServerName`, ignoring cases where `crypto/tls` aborts the handshake (`record_overflow`, zero-length fragment) yet `ParseClientHello` succeeds (or vice versa on ALPN/versions), and `TestFragmentedMultiRecordEphemeralHeapSafety` never overwrites `wire` before reading `info.SNI`.
  4. `test_fuzz_canonical_lists_crud` (`test_api_contract_fuzz.py:138`) sends `{"entries": ...}` instead of `{"entry": ...}` (hitting `422` on 100% of runs), skips `POST /api/v1/bans`, `ExtractJA4X` has no fuzz target, and `fuzzing.yml` has no failure alerting.
- **Impact on Invariants:** Allowed `[TLS-01]`, `[TLS-02]`, and `[SEC-04]` to pass fuzzing undetected.
- **Actionable Remediation:** Set `EnforceTLSRecord = true` in `FuzzProtocolSmuggling`; rewrite `FuzzFragmentation` over deterministic in-memory `net.Pipe` / chunked `net.Conn` up to `70000` bytes asserting `forwardedBytes == inputBytes` and `JA4(chunked) == JA4(unchunked)`; make `FuzzDifferentialClientHello` assert bidirectional acceptance/version/ALPN/SNI parity; add `FuzzExtractJA4X`; fix `test_api_contract_fuzz.py` schemas and add `POST /api/v1/bans`.
  - **Verification Gate:** Deliberately reverting protocol lockdown or introducing a 1-byte drop in `ReassembleClientHello` causes `FuzzProtocolSmuggling` and `FuzzFragmentation` to fail within `< 2s`.

---

#### `[TEST-03]` Goroutine Leak Soak Test Masks 100% of Network Socket & Timer Leaks (`IgnoreTopFunction("internal/poll.runtime_pollWait")`) and Never Runs in CI
- **Severity & Likelihood:** **High** (Certain — any leaked socket reader/writer or sleeping goroutine passes `goleak.VerifyNone`).
- **Location:** [soak_leak_test.go](../../cmd/ja4pd/soak_leak_test.go#L1-L32), [ci.yml](../../.github/workflows/ci.yml).
- **Failure / Exploit Scenario:** `TestSoak_ProxyGoroutineLeakUnderAbruptRST` is excluded from CI via `//go:build soak` and passes `goleak.IgnoreTopFunction("internal/poll.runtime_pollWait")` and `goleak.IgnoreTopFunction("time.Sleep")` (lines 26–27). Because every leaked network socket goroutine in Go (`Forward`, `Tarpit`, `HandleConn`) parks in `internal/poll.runtime_pollWait`, the leak detector ignores the exact leaks it was written to catch.
- **Impact on Invariants:** Blinds verification of **Invariant #3 (Zero Goroutine / FD Leaks)**.
- **Actionable Remediation:** Close the test listener and `prx.Redis.Close()` cleanly at test teardown, **remove `IgnoreTopFunction("internal/poll.runtime_pollWait")` and `IgnoreTopFunction("time.Sleep")`** (snapshotting pre-existing goroutines solely via `goleak.IgnoreCurrent()` taken at test entry), expand soak scenarios to cover stalled backends and trickling tarpit clients, and run `go test -tags=soak -race ./cmd/ja4pd/...` in CI.
  - **Verification Gate:** Injecting a deliberate leaked `go func() { _, _ = conn.Read(buf) }()` in `Forward` causes `TestSoak_ProxyGoroutineLeakUnderAbruptRST` to fail in CI.

---

#### `[TEST-04]` Entire `management/`, `src/tarpit/`, and `management/requirements.txt` Omitted from CI SAST (`bandit`), Typecheck (`mypy`), Lint (`ruff`), and Blocking `pip-audit` Gates
- **Severity & Likelihood:** **High** (Certain — the entire enterprise authentication, OIDC/SAML/MFA, RBAC, and compliance surface bypasses Python SAST, type-checking, and CVE gates; test packages ship in production images).
- **Location:** [Makefile](../../Makefile#L365-L397), [Makefile](../../Makefile#L907-L914), [ci.yml](../../.github/workflows/ci.yml#L413-L434), [requirements.txt](../../management/requirements.txt#L25-L27), [ui_health.py](../../management/api/routes/ui_health.py#L157), [Dockerfile](../../src/tarpit/Dockerfile#L13).
- **Failure / Exploit Scenario:** `make lint-static` runs `mypy`, `bandit`, and `ruff` only on `src/analytics/`; `ci.yml`'s required `dependency-audit-python` job audits only root `requirements.txt` (missing `management/requirements.txt` carrying `python3-saml`, `authlib`, `webauthn`, `passlib`, `httpx`, `uvicorn`, while `Makefile:913` appends `|| true`!). Additionally, `management/requirements.txt:25-27` installs `pytest`, `pytest-asyncio`, and `fakeredis` into the production management container (`ui_health.py:157` imports `management.tests.hx_targets` at runtime), and `src/tarpit/Dockerfile:13` runs unpinned `pip install prometheus_client`.
- **Impact on Invariants:** Compromises **Supply-Chain Security** and **Static Verification Coverage**.
- **Actionable Remediation:** Expand `mypy`, `bandit`, and `ruff` targets to `src/ management/`; audit `requirements.txt`, `requirements-analytics.txt`, `management/requirements.txt`, and a pinned `src/tarpit/requirements.txt` without `|| true` in CI; split `management/requirements-dev.txt` out of `management/requirements.txt` and move `hx_targets.py` out of `management/tests/`.
  - **Verification Gate:** `make lint-static` and CI `dependency-audit-python` fail on an injected `bandit` finding in `management/api/` or a known vulnerable pin in `management/requirements.txt`.

---

#### `[TEST-05]` Chaos & Benchmark Blind Spots (Instant-RST vs Blackholed Redis, `assert ... or True` Tautology, Silent `pytest.skip`, Unstarted Workers in Micro-Benchmarks)
- **Severity & Likelihood:** **Medium** (Certain — chaos tests pass without forwarding TLS bytes or testing slow Redis; benchmarks measure cache hits/drops instead of scoring).
- **Location:** [test_go_proxy_chaos.py](../../tests/chaos/test_go_proxy_chaos.py#L38-L44), [test_go_proxy_chaos.py](../../tests/chaos/test_go_proxy_chaos.py#L191), [test_go_proxy_chaos.py](../../tests/chaos/test_go_proxy_chaos.py#L204-L252), [bench_test.go](../../cmd/ja4pd/bench_test.go#L63-L111), [pentest_tarpit_slot_exhaustion_regression_test.go](../../cmd/ja4pd/pentest_tarpit_slot_exhaustion_regression_test.go#L32-L130).
- **Failure / Exploit Scenario:**
  1. `test_go_proxy_chaos.py` is skipped completely if `bin/ja4pd` is absent (`pytestmark`), uses `assert _wait_for_port(...) or True` (line 191, always `True`!), and `test_go_proxy_redis_fail_open` points at a closed port (`ECONNREFUSED` in `< 1ms` rather than a hanging blackhole) while calling `_check_port` (bare kernel TCP SYN/ACK without sending a ClientHello or verifying backend forwarding!).
  2. `pentest_tarpit_slot_exhaustion_regression_test.go` tests only a silent `startBlackholeTarpit` (missing `[MEM-01]`'s trickling `MaxLifetimeSeconds` overwrite).
  3. `BenchmarkPipeline_Score` (`bench_test.go:99`) never starts background workers and reuses one `(IP, JA4)`, benchmarking saturated `workChan` drops rather than real pipeline scoring, while `make test-race-stress` omits `./internal/server/...` and `./internal/redis/...`.
- **Impact on Invariants:** Masks **Failback**, **Latency Amplification (`[STATE-01]`)**, and **Throughput** regressions.
- **Actionable Remediation:** Remove `or True` and `pytest.skip` fallbacks in chaos tests (run `tests/chaos/` in CI against a built `ja4pd`), test end-to-end TLS ClientHello -> backend echo latency against both dead (`ECONNREFUSED`) and blackholed (accepted-but-frozen TCP socket) Redis mocks, start workers with unique IPs in `BenchmarkPipeline_Score`, and include `./internal/server/... ./internal/redis/...` in `test-race-stress`.
  - **Verification Gate:** CI chaos gate asserting end-to-end ClientHello forwarding succeeds in `< 250ms` while Redis is frozen on an unresponsive TCP listener.

---

## 3. Unknowns & Assumptions

The following external topology and operational controls cannot be verified from the repository alone and must be confirmed prior to production cutover:

1. **Upstream L4 Load Balancer & SNAT Topology:** Whether external ingress arrives directly at `haproxy` / `ja4pd` with preserved client source IPs (DSR / `externalTrafficPolicy: Local` / AWS NLB client-IP preservation) or via SNAT in `10.0.0.0/8` + PROXY protocol v2. (Directly governs `[SEC-02]` remediation and whether `haproxy.cfg` must terminate/originate `accept-proxy` / `send-proxy-v2`.)
2. **Host Kernel & `nftables`/`iptables` Posture:** Despite architectural references to kernel/network tarpitting, **no kernel-level tarpit (`xt_TARPIT`, `nftables` stateless zero-window trap, or eBPF `TCP_WINDOW_CLAMP`) exists anywhere in the repository**—tarpitting is currently 100% userspace TCP proxying (`ja4pd` -> Python `tarpit-server.py`). Host `nf_conntrack_max`, `nf_conntrack_tcp_timeout_established`, `net.ipv4.ip_local_port_range`, `RLIMIT_NOFILE`, and SYN-cookie settings on the target Linux hosts are external to the repo.
3. **Production TLS Terminator Implementation(s):** Which exact TLS stack(s) sit behind `BackendHost` (e.g., Envoy/BoringSSL, Nginx/OpenSSL 3.x, Go `crypto/tls`, F5 TMOS) and whether they accept post-quantum >16 KiB ClientHellos, TLS 1.2, or mTLS client certificates (note `ja4pd` is a TCP passthrough proxy and cannot inspect encrypted TLS 1.3 `Certificate` records for `MTLSVerifier` / `JA4X` unless populated out-of-band).
4. **Production Redis Topology & Sizing:** Whether production runs the single non-persistent `redis` container from `docker-compose.prod.yml` (`512mb`, `--save ""`), an external Redis Sentinel deployment, or Redis Cluster (which currently breaks `sliding_window.lua` with `CROSSSLOT` per `[STATE-05]`).
5. **External GeoIP / MaxMind Provisioning:** Where valid `GeoLite2-Country.mmdb` and `GeoLite2-ASN.mmdb` databases are provisioned in production (`data/geoip/` in the repo contains only `IP2LOCATION-LITE-DB1.BIN`, which `geoip2-golang` cannot read).
6. **EU / GDPR Controller Lawful Basis & SIEM Retention Contracts:** Whether the deployment's Record of Processing Activities (RoPA) relies on GDPR Art. 6(1)(f) legitimate interest for retaining raw `(source.ip, ja4proxy.sni)` on *allowed* connections for 90 days, and how downstream Splunk/Elastic/QRadar indexes handle Art. 17 erasure requests.

---

## 4. Prioritized Action Plan

### Phase 1: Immediate Stop-Ship / Correctness & Leak Fixes *(Block Production Cutover Until Green)*
1. **Fix TLS Stream Framing & `PolicyEngine` Correctness (`[TLS-01]`, `[TLS-02]`, `[TLS-03]`):** Rewrite `ReassembleClientHello` as a lossless single-buffer record walker handling 1–3 byte record-fragmented handshake headers and coalesced multi-record reads up to 64 KiB without dropping bytes; enforce `0 < recLen <= 16384` and remove `unsafeString` aliasing in `ParseClientHello`; evaluate `n.preds` across all `PolicyEngine` node kinds and fix `validatePolicyMatch` De Morgan country negation.
2. **Restore Severed Data-Plane, Control-Plane, and Telemetry Wiring (`[SEC-01]`, `[SEC-02]`, `[OBS-01]`, `[STATE-02]`):** Complete `BuildPipelineConfig` for all 14+ dropped modules and reconcile `config/proxy.yml` schema keys (`rate_limiter`, `tcp_analyzer`, MaxMind `.mmdb`, `cfg.Validate()`); gate PROXY header trust on `upstream_trust.enabled` with empty default CIDRs; decouple `EmitConnectionEvent` from `s.Dispatcher == nil`; start `PubSubHandler` and `Dispatcher.Run` (fixing `redis.Nil` exit and webhook body HMAC); fix `redis_acl.conf.template` (`+publish`, `+info`, `-@admin` ordering) and switch Redis from `allkeys-lru` to `volatile-lru` + AOF.
3. **Eliminate `DecisionCache` Security Bypasses (`[SEC-03]`):** Evaluate `ban:{ip}` and blocklists *ahead* of `DecisionCache`, stop bypassing `RateLimiter`/`SNIAnalyzer`/`BeaconingDetector` behind 30-minute `(IP, JA4)` allow cache entries, and wire Pub/Sub ban invalidation.
4. **Close Resource-Exhaustion & Auth/MFA Stop-Ships (`[MEM-01]`, `[MEM-02]`, `[SEC-04]`, `[SEC-05]`, `[SEC-08]`):** Clamp tarpit I/O deadlines to `min(now+inactivity, deadline)` and decouple tarpit slots from starving `AcceptSem`; reject overflow sockets immediately in `tarpit-server.py`; replace IPv6 per-host expansion in `POST /api/v1/bans` with CIDR-trie storage; fix the 3 MFA bypasses and `O(1)` bearer-token lookup in `management`; replace `distroless:debug` with `nonroot` and fix `config/seccomp/proxy.json` for Go 1.27.
5. **Lock In Stop-Ship CI Gates (`[TEST-01]`, `[TEST-02]`, `[TEST-03]`):** Enable `EnforceTLSRecord` in `FuzzProtocolSmuggling`, add multi-record byte+JA4 parity assertions to `FuzzFragmentation`, remove `IgnoreTopFunction("internal/poll.runtime_pollWait")` from `soak_leak_test.go`, and add a reflection wiring test + `docker-compose.prod.yml` end-to-end boot test.

### Phase 2: Resilience, Failback & Observability Hardening
1. **Eliminate Redis Hot-Path Tail-Latency Amplification (`[STATE-01]`, `[STATE-04]`, `[STATE-05]`):** Cache `config:dial` in an atomic background-refreshed register (zero hot-path `GetDial` RPCs), wire `CircuitBreaker.RecordFailure()` with `50ms` hot-path timeouts and `MaxRetries: -1`, preserve in-memory security lists on Redis `SMembers` errors, auto-reload `sliding_window.lua` on `NOSCRIPT` with `{...}` hash tags and ZSET caps, replace `OffenseCounter`'s full-keyspace `SCAN` with `O(1)` subnet sets, and cache RDAP responses in Redis.
2. **Fix Health Probes & Load-Balancer Failback (`[STATE-06]`, `[OBS-02]`):** Split `/livez` (process-only, no Redis dependency, unauthenticated) from `/readyz` (`HealthState` hysteresis), update `haproxy.cfg` and Helm probes so Redis blips never mass-restart proxy pods or drop HAProxy backends, and remove live `SCAN`/`KEYS` calls from `/health/deep` and `/api/v1/health`.
3. **Harden Forwarder, Management API, Cross-DC Sync, and Telemetry Pipelines (`[MEM-03]`, `[MEM-04]`, `[MEM-05]`, `[MEM-06]`, `[STATE-03]`, `[OBS-03]`, `[OBS-04]`, `[OBS-05]`):** Add initial write deadlines + `CloseWrite()` half-close + `io.Copy` `splice(2)` in `Forward()`; batch all 6 remaining `XRANGE` endpoints and fan out SSE `/api/v1/events`; fix `SyncAgent` inbound echo loop, PEL drain, and signed `TTLMS`/timestamps; make hot-path connection logging asynchronous with cached `hostname`; align `FINDING_SCHEMA`, `PciDssPackBuilder`, and UI partials; and bring `management/` and `src/tarpit/` under CI `mypy`/`bandit`/`ruff`/`pip-audit` (`[TEST-04]`, `[TEST-05]`).

### Phase 3: Adversarial, Privacy & High-Throughput Tuning
1. **Close GDPR Art. 17 / Art. 5 Compliance & Redaction Gaps (`[PRIV-01]`, `[PRIV-02]`, `[PRIV-03]`, `[PRIV-04]`, `[PRIV-05]`):** Expand `dsar_erase` to scrub `events:connection`, `webhooks:dlq`, `beacon:suspects`, all 18+ Go per-IP keys, and write salted tombstones to `management:gdpr_erasure_log`; fix `ja4p restore` lock preservation after `FlushDB`, elapsed-TTL deduction, and composite-set tombstone scrubbing; schedule `GDPRPurge` with Unix-second beaconing cutoffs and `return_visitor:*` support; wire `SensitiveFieldRedactor` (including `error` fields and configurable IP/SNI pseudonymization on `allow` traffic); and enforce TLS + delimiter/formula escaping across Vector SIEM and CSV exports.
2. **Eliminate Cross-Parser Differentials, Outbound SSRF, and Broken QUIC Decryption (`[TLS-04]`, `[TLS-05]`, `[SEC-06]`, `[SEC-07]`):** Unify `internal/tls` and `internal/tap` record framing, fix `SNIAnalyzer` IPv6/FQDN/underscore false bans, implement RFC 9001 DCID-based QUIC Initial decryption + GREASE-filtered canonical `q13...` JA4 without `QUIC_SECRET_LOG`, HTML-escape SSE rows under nonce-based CSP, and harden `AbuseIPDB`, `NetBox`, `FeedDownloader`, `SafeResolver`, `webhook`, and `MTLSVerifier`.
3. **High-Throughput Kernel & Socket Scaling (`[MEM-01]`, `[MEM-03]`):** Replace userspace TCP-proxied tarpitting (`ja4pd -> tarpit-server.py`) with in-process zero-copy socket window clamping (`TCP_WINDOW_CLAMP` / single timer wheel) or host `nftables` integration, and add multi-IP egress source binding (`IP_BIND_ADDRESS_NO_PORT`) to eliminate the ~470 conn/s single-backend `TIME_WAIT` ceiling.

---

## 5. Remediation Phase Cross-Reference Matrix

All 42 findings (`13 Critical`, `20 High`, `7 Medium`, `2 Low`) are decomposed into **8 phase documents** comprising **33 `SMALL` junior-engineer sub-phases** (`877a`–`884c`), registered as `status: PROPOSED` / `size: SMALL` in [manifest.yaml](../phases/manifest.yaml).

| Finding ID | Domain | Severity | Sub-Phase(s) | Phase Document |
| :--- | :--- | :--- | :--- | :--- |
| `[TLS-01]` | 1. TLS Parsing | **Critical** | `877a` | [PHASE_877.md](../phases/complete/PHASE_877.md) |
| `[TLS-02]` | 1. TLS Parsing | **High** | `877b` | [PHASE_877.md](../phases/complete/PHASE_877.md) |
| `[TLS-03]` | 1. TLS Parsing | **Critical** | `877c` | [PHASE_877.md](../phases/complete/PHASE_877.md) |
| `[TLS-04]` | 1. TLS Parsing | **High** | `877d` | [PHASE_877.md](../phases/complete/PHASE_877.md) |
| `[TLS-05]` | 1. TLS Parsing | **High** | `877e` | [PHASE_877.md](../phases/complete/PHASE_877.md) |
| `[MEM-01]` | 2. Memory & Concurrency | **Critical** | `880a` | [PHASE_880.md](../phases/complete/PHASE_880.md) |
| `[MEM-02]` | 2. Memory & Concurrency | **High** | `880b` | [PHASE_880.md](../phases/complete/PHASE_880.md) |
| `[MEM-03]` | 2. Memory & Concurrency | **High** | `880c` | [PHASE_880.md](../phases/complete/PHASE_880.md) |
| `[MEM-04]` | 2. Memory & Concurrency | **High** | `881d` | [PHASE_881.md](../phases/complete/PHASE_881.md) |
| `[MEM-05]` | 2. Memory & Concurrency | **Medium** | `879d`, `880d` | [PHASE_879.md](../phases/complete/PHASE_879.md), [PHASE_880.md](../phases/complete/PHASE_880.md) |
| `[MEM-06]` | 2. Memory & Concurrency | **Medium** | `877a` | [PHASE_877.md](../phases/complete/PHASE_877.md) |
| `[SEC-01]` | 3. Cybersecurity | **Critical** | `878a`, `878b` | [PHASE_878.md](../phases/complete/PHASE_878.md) |
| `[SEC-02]` | 3. Cybersecurity | **Critical** | `878c` | [PHASE_878.md](../phases/complete/PHASE_878.md) |
| `[SEC-03]` | 3. Cybersecurity | **Critical** | `878d` | [PHASE_878.md](../phases/complete/PHASE_878.md) |
| `[SEC-04]` | 3. Cybersecurity | **Critical** | `881a` | [PHASE_881.md](../phases/complete/PHASE_881.md) |
| `[SEC-05]` | 3. Cybersecurity | **Critical** | `881b` | [PHASE_881.md](../phases/complete/PHASE_881.md) |
| `[SEC-06]` | 3. Cybersecurity | **High** | `881c` | [PHASE_881.md](../phases/complete/PHASE_881.md) |
| `[SEC-07]` | 3. Cybersecurity | **High** | `880d`, `881e` | [PHASE_880.md](../phases/complete/PHASE_880.md), [PHASE_881.md](../phases/complete/PHASE_881.md) |
| `[SEC-08]` | 3. Cybersecurity | **High** | `878b`, `882e` | [PHASE_878.md](../phases/complete/PHASE_878.md), [PHASE_882.md](../phases/complete/PHASE_882.md) |
| `[STATE-01]` | 4. Redundancy & State | **Critical** | `879a` | [PHASE_879.md](../phases/complete/PHASE_879.md) |
| `[STATE-02]` | 4. Redundancy & State | **Critical** | `879b`, `882e` | [PHASE_879.md](../phases/complete/PHASE_879.md), [PHASE_882.md](../phases/complete/PHASE_882.md) |
| `[STATE-03]` | 4. Redundancy & State | **High** | `879d` | [PHASE_879.md](../phases/complete/PHASE_879.md) |
| `[STATE-04]` | 4. Redundancy & State | **High** | `879c`, `881c` | [PHASE_879.md](../phases/complete/PHASE_879.md), [PHASE_881.md](../phases/complete/PHASE_881.md) |
| `[STATE-05]` | 4. Redundancy & State | **High** | `879c` | [PHASE_879.md](../phases/complete/PHASE_879.md) |
| `[STATE-06]` | 4. Redundancy & State | **High** | `882b` | [PHASE_882.md](../phases/complete/PHASE_882.md) |
| `[STATE-07]` | 4. Redundancy & State | **Low** | `879c` | [PHASE_879.md](../phases/complete/PHASE_879.md) |
| `[OBS-01]` | 5. Observability | **Critical** | `882a` | [PHASE_882.md](../phases/complete/PHASE_882.md) |
| `[OBS-02]` | 5. Observability | **High** | `882b` | [PHASE_882.md](../phases/complete/PHASE_882.md) |
| `[OBS-03]` | 5. Observability | **Medium** | `880a`, `882c` | [PHASE_880.md](../phases/complete/PHASE_880.md), [PHASE_882.md](../phases/complete/PHASE_882.md) |
| `[OBS-04]` | 5. Observability | **Medium** | `882c` | [PHASE_882.md](../phases/complete/PHASE_882.md) |
| `[OBS-05]` | 5. Observability | **Medium** | `882d` | [PHASE_882.md](../phases/complete/PHASE_882.md) |
| `[OBS-06]` | 5. Observability | **Low** | `882c` | [PHASE_882.md](../phases/complete/PHASE_882.md) |
| `[PRIV-01]` | 6. Privacy & GDPR | **Critical** | `883a` | [PHASE_883.md](../phases/complete/PHASE_883.md) |
| `[PRIV-02]` | 6. Privacy & GDPR | **High** | `883b` | [PHASE_883.md](../phases/complete/PHASE_883.md) |
| `[PRIV-03]` | 6. Privacy & GDPR | **High** | `883c` | [PHASE_883.md](../phases/complete/PHASE_883.md) |
| `[PRIV-04]` | 6. Privacy & GDPR | **High** | `883c` | [PHASE_883.md](../phases/complete/PHASE_883.md) |
| `[PRIV-05]` | 6. Privacy & GDPR | **Medium** | `883c` | [PHASE_883.md](../phases/complete/PHASE_883.md) |
| `[TEST-01]` | 7. Testing & Ops | **Critical** | `878a`, `878b`, `884c` | [PHASE_878.md](../phases/complete/PHASE_878.md), [PHASE_884.md](../phases/complete/PHASE_884.md) |
| `[TEST-02]` | 7. Testing & Ops | **High** | `884a` | [PHASE_884.md](../phases/complete/PHASE_884.md) |
| `[TEST-03]` | 7. Testing & Ops | **High** | `884b` | [PHASE_884.md](../phases/complete/PHASE_884.md) |
| `[TEST-04]` | 7. Testing & Ops | **High** | `880b`, `884c` | [PHASE_880.md](../phases/complete/PHASE_880.md), [PHASE_884.md](../phases/complete/PHASE_884.md) |
| `[TEST-05]` | 7. Testing & Ops | **Medium** | `884b` | [PHASE_884.md](../phases/complete/PHASE_884.md) |
