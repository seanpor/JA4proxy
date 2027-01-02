# JA4proxy Findings Register

> **Source of truth:** [`findings.yaml`](findings.yaml). This markdown file is
> a generated human-readable view. Regenerate with
> `python3 scripts/findings_register.py render`.

The findings register is the single canonical list of every security finding
the project has ever acknowledged — whether discovered by an internal pentest
campaign, an external red team, a vendor audit, or a routine code review. A
finding is opened once, fixed once, tested once, and closed once.

## Why this exists

Between April 2026 pentest campaigns and red team assessments, roughly 98
sub-phase entries accumulated across 13 separate phase documents with no
shared IDs and heavy duplication (see `docs/phases/complete/PHASE_121.md` §1 for the
full context). The register collapses that pile into a managed backlog with
canonical IDs, unambiguous severity, SLA tracking, and a regression-test
requirement for closure.

## ID scheme

`JA4PROXY-YYYY-NNNN` where `YYYY` is the calendar year the canonical ID was
allocated (not the year of discovery — a finding discovered in 2024 and
canonicalised in 2026 is a 2026 ID). `NNNN` is a zero-padded monotonic
counter, never reused. IDs are allocated by `scripts/findings_register.py add`;
never assigned by hand.

## Workflow

```
           ┌──────┐ add       ┌─────────────┐ PR opened  ┌───────┐
report ──▶ │ OPEN │ ────────▶ │IN_PROGRESS  │ ─────────▶ │ FIXED │
           └──────┘           └─────────────┘            └───┬───┘
                                                             │ reviewer
                                                             │ verifies
                                                             ▼
                            ┌────────┐  14 days no    ┌──────────┐
                            │ CLOSED │◀───regression──│ VERIFIED │
                            └────────┘                └──────────┘
```

Promotion rules live in `docs/security/CLOSURE_VERIFICATION.md`. The key
enforcement rule is: **a finding cannot reach `CLOSED` without a populated
`regression_test` that exists and is green** (checked by `make verify-findings`).

## Severity and SLA

Severity labels are assigned per `docs/security/SEVERITY_RUBRIC.md`, not
copied from external CVSS scores. Each level carries an SLA measured from the
earliest `discovered` date across the finding's `source_refs`:

| Severity | SLA (fix → verified) |
|----------|----------------------|
| CRITICAL | 7 days fix / 14 days verified |
| HIGH     | 30 days |
| MEDIUM   | 60 days |
| LOW      | 120 days |

`scripts/findings_register.py list --sla-breach` returns all entries past
their `due` date.

## Lanes (owner split)

Findings are assigned to one of three lanes for ownership purposes, even
while a single engineer may hold all three hats:

| Lane | Scope |
|------|-------|
| `go-proxy` | Everything under `cmd/proxy/`, `cmd/syncagent/`, `cmd/ja4check/`, `cmd/ja4proxy-cli/`, `internal/` |
| `python-management` | `management/`, `src/analytics/`, `src/security/`, `src/tap/`, `src/tls/` |
| `infrastructure` | `Dockerfile*`, `docker-compose*.yml`, `deploy/`, `scripts/`, `.github/`, Jenkins, Redis config, HAProxy config |

Full ownership policy in `docs/security/OWNERSHIP.md`.

## Intake

When a new report arrives, follow `docs/security/INTAKE_RUNBOOK.md`. The
short version: run `dedup-hint` against each reported finding, append to an
existing canonical entry via `source_refs` if it's a duplicate, or `add` a
new canonical ID if it's novel.

## Schema

See header comments at the top of [`findings.yaml`](findings.yaml) for the
authoritative schema. Minimum required fields at creation time: `id`,
`title`, `severity`, `severity_rationale`, `source_refs`, `discovered`,
`due`, `status`, `lane`. Other fields populate as the finding moves
through the workflow.

## Migration plan

Markdown + YAML is fine up to ~100 canonical entries. When the register
exceeds 100 entries, migrate to a GitHub Projects board with custom fields
matching this schema and regenerate this markdown from the Projects API.
The migration trigger is documented in `INTAKE_RUNBOOK.md` so it does not
get forgotten.

---

<!-- BEGIN GENERATED: findings_register.py render -->

## Register snapshot (2027-01-02)

**Total:** 182 canonical finding(s).

| Severity | Count | Status | Count |
|----------|-------|--------|-------|
| CRITICAL | 28 | OPEN | 0 |
| HIGH | 62 | IN_PROGRESS | 0 |
| MEDIUM | 62 | FIXED | 117 |
| LOW | 30 | VERIFIED | 65 |
|  |  | CLOSED | 0 |
|  |  | DUPLICATE | 0 |

### SLA breaches (127)

| ID | Severity | Due | Title |
|----|----------|-----|-------|
| JA4PROXY-2026-0001 | CRITICAL | 2026-04-16 | PROXY Protocol v2 Spoofing from Untrusted Source |
| JA4PROXY-2026-0002 | CRITICAL | 2026-04-16 | PROXY Protocol v2 Smuggling via Double Header Injection |
| JA4PROXY-2026-0003 | CRITICAL | 2026-04-16 | TLS ClientHello Fragmentation Bypass |
| JA4PROXY-2026-0004 | CRITICAL | 2026-04-24 | ALPN Browser Bypass Trusts Attacker-Controlled Signal |
| JA4PROXY-2026-0005 | CRITICAL | 2026-04-24 | X-JA4-Fingerprint HTTP Header Injection Bypass |
| JA4PROXY-2026-0006 | CRITICAL | 2026-04-16 | X-Forwarded-For Header IP Spoofing (Python Proxy) |
| JA4PROXY-2026-0007 | CRITICAL | 2026-04-16 | Webhook URL SSRF (Management API) |
| JA4PROXY-2026-0008 | CRITICAL | 2026-04-24 | Unauthenticated /metrics and /health/deep Endpoints |
| JA4PROXY-2026-0009 | CRITICAL | 2026-04-24 | Goroutine Leak in forward() and tarpit() |
| JA4PROXY-2026-0010 | CRITICAL | 2026-04-24 | Redis Fail-Open Masks Misconfiguration |
| JA4PROXY-2026-0011 | HIGH | 2026-05-17 | TLS Record Reassembly and Protocol Lockdown |
| JA4PROXY-2026-0012 | HIGH | 2026-05-17 | Unbounded Goroutines from Accept Loop |
| JA4PROXY-2026-0013 | HIGH | 2026-05-17 | Tarpit Slot Exhaustion via Timeout-Free Connections |
| JA4PROXY-2026-0015 | HIGH | 2026-05-17 | HAProxy Stats Default Credentials |
| JA4PROXY-2026-0016 | HIGH | 2026-05-17 | Privileged cAdvisor Container |
| JA4PROXY-2026-0017 | HIGH | 2026-05-17 | Docker Socket Exposed to Promtail |
| JA4PROXY-2026-0018 | HIGH | 2026-05-17 | CI/CD Token Exposed on Command Line |
| JA4PROXY-2026-0019 | HIGH | 2026-05-17 | Redis PubSub Poisoning (No HMAC on Critical Channels) |
| JA4PROXY-2026-0020 | HIGH | 2026-05-17 | Stored XSS in Management UI (Ban IP in Alpine.js) |
| JA4PROXY-2026-0021 | HIGH | 2026-05-17 | In-Memory Rate Limiting Bypass (Management API) |
| JA4PROXY-2026-0022 | HIGH | 2026-05-17 | Trusted CIDR /0 Acceptance (Python Proxy) |
| JA4PROXY-2026-0023 | HIGH | 2026-05-17 | Test Secret Fallback in Production Path |
| JA4PROXY-2026-0024 | HIGH | 2026-05-17 | JWT Cookie Secure Flag Not Gated to Production |
| JA4PROXY-2026-0025 | MEDIUM | 2026-06-16 | Committed .env With Real Credentials |
| JA4PROXY-2026-0026 | MEDIUM | 2026-06-16 | Unauthenticated Health/Metrics Endpoints Missing Rate Limiting |
| JA4PROXY-2026-0027 | MEDIUM | 2026-06-16 | Redis Key Injection via SNI Hostnames |
| JA4PROXY-2026-0028 | MEDIUM | 2026-06-16 | Python Backend Connection Timeout Missing |
| JA4PROXY-2026-0029 | MEDIUM | 2026-06-16 | Log Sanitisation Incomplete (Control Characters, ANSI Escapes) |
| JA4PROXY-2026-0030 | MEDIUM | 2026-06-16 | Unbounded behavioral:known_ja4 Redis SET |
| JA4PROXY-2026-0031 | MEDIUM | 2026-06-16 | XADD Fire-and-Forget Without Backpressure (Go) |
| JA4PROXY-2026-0032 | MEDIUM | 2026-06-16 | OIDC Token Signature Not Verified |
| JA4PROXY-2026-0033 | MEDIUM | 2026-06-16 | Python TLS Parser Runs in ThreadPool Without Memory Isolation |
| JA4PROXY-2026-0034 | MEDIUM | 2026-06-16 | Invalid JWT Role Defaults to Admin |
| JA4PROXY-2026-0035 | MEDIUM | 2026-06-16 | DSAR Export Reads Entire Redis Stream Into Memory |
| JA4PROXY-2026-0036 | MEDIUM | 2026-06-16 | IPv6 Burst Detection Parsing Bug |
| JA4PROXY-2026-0037 | MEDIUM | 2026-06-16 | Blocklist Double-Check with Stale Signals |
| JA4PROXY-2026-0038 | MEDIUM | 2026-06-16 | Rate Limit TOCTOU Race (INCR/EXPIRE Non-Atomic) |
| JA4PROXY-2026-0039 | LOW | 2026-08-15 | Sensitive Data Filter Matches Timestamps (False Positive) |
| JA4PROXY-2026-0040 | LOW | 2026-08-15 | start-poc.sh Echoes Passwords to Console |
| JA4PROXY-2026-0041 | LOW | 2026-08-15 | Config Reload Path Hardcoded (Ignores CONFIG_PATH) |
| JA4PROXY-2026-0042 | LOW | 2026-08-15 | Redis Unix Socket Permissions 777 |
| JA4PROXY-2026-0043 | LOW | 2026-08-15 | Redis ACL Users All Share Same Password |
| JA4PROXY-2026-0044 | LOW | 2026-08-15 | Unpinned Python Dependencies (Management API) |
| JA4PROXY-2026-0045 | LOW | 2026-08-15 | Grafana Bound to All Interfaces in Monitoring Stack |
| JA4PROXY-2026-0046 | LOW | 2026-08-15 | K8s DaemonSet Missing Probes and NetworkPolicy |
| JA4PROXY-2026-0047 | MEDIUM | 2026-06-16 | Redis TLS Binds to All Interfaces (Duplicate/Related to 0015) |
| JA4PROXY-2026-0048 | HIGH | 2026-05-17 | Verbose Error Logging Exposes Internals |
| JA4PROXY-2026-0049 | MEDIUM | 2026-06-16 | Weak AbuseIPDB API Key Handling |
| JA4PROXY-2026-0050 | MEDIUM | 2026-06-16 | Redis ACLs Disabled by Default |
| JA4PROXY-2026-0051 | MEDIUM | 2026-06-16 | Webhook Secrets in Memory |
| JA4PROXY-2026-0052 | MEDIUM | 2026-06-16 | No Per-Service Redis User Enforcement |
| JA4PROXY-2026-0053 | LOW | 2026-08-15 | Redis Password in Log Messages (Partial) |
| JA4PROXY-2026-0054 | MEDIUM | 2026-06-16 | Configuration Path Traversal Prevention |
| JA4PROXY-2026-0055 | MEDIUM | 2026-06-16 | Integration TLS Verification Missing |
| JA4PROXY-2026-0056 | CRITICAL | 2026-06-10 | No Panic Recovery in Connection Handler Goroutine |
| JA4PROXY-2026-0057 | HIGH | 2026-07-03 | Unbounded Beaconing Goroutine per Connection |
| JA4PROXY-2026-0058 | MEDIUM | 2026-08-02 | BlacklistBypass Flag Naming is Inverted |
| JA4PROXY-2026-0059 | MEDIUM | 2026-08-02 | TLS Record Reassembly Allocates Per-Fragment Buffers |
| JA4PROXY-2026-0060 | LOW | 2026-10-01 | Reassembly Buffer Purging Logged Inconsistently |
| JA4PROXY-2026-0061 | LOW | 2026-10-01 | Active Connection Gauge May Overcount After Handler Panic |
| JA4PROXY-2026-0062 | LOW | 2026-10-01 | Config MaxConnectionLimit Field Not Implemented in Production Path |
| JA4PROXY-2026-0063 | HIGH | 2026-07-22 | Reassembled TLS Handshake >16KB Bypasses JA4 Fingerprinting |
| JA4PROXY-2026-0064 | LOW | 2026-10-20 | GetDial HMAC Signature Comparison Uses Non-Constant-Time String Compare |
| JA4PROXY-2026-0065 | MEDIUM | 2026-08-21 | GetDial Log Message Leaks Expected HMAC Signature |
| JA4PROXY-2026-0066 | LOW | 2026-10-20 | Webhook URL Validation TOCTOU — DNS Rebinding Between Validation and Delivery |
| JA4PROXY-2026-0067 | HIGH | 2026-07-22 | Unbounded Fire-and-Forget Goroutines for Mesh Drift Audit |
| JA4PROXY-2026-0068 | HIGH | 2026-07-22 | forward() Copy Goroutines Read Config Without Lock |
| JA4PROXY-2026-0069 | MEDIUM | 2026-08-21 | processInternal Reads PipelineConfig Fields Outside Lock |
| JA4PROXY-2026-0070 | MEDIUM | 2026-08-23 | Integrity Key File Read Without Permission Check |
| JA4PROXY-2026-0071 | MEDIUM | 2026-08-23 | Ed25519 Private Key File Read Without Permission Check or Length Validation |
| JA4PROXY-2026-0072 | LOW | 2026-10-22 | RDAP and AbuseIPDB Response Bodies Not Size-Limited |
| JA4PROXY-2026-0073 | LOW | 2026-10-22 | Async Scoring Channel Drops Are Not Observable |
| JA4PROXY-2026-0074 | LOW | 2026-10-22 | PubSub Debug Log Includes Full HMAC-Signed Payload |
| JA4PROXY-2026-0075 | LOW | 2026-10-22 | Dial Signature Mismatch Log Includes Tampered Signature |
| JA4PROXY-2026-0077 | LOW | 2026-10-22 | Management Service Missing read_only and tmpfs in PoC Compose |
| JA4PROXY-2026-0078 | LOW | 2026-10-22 | Entrypoint Logs Full Command Arguments to Docker Logs |
| JA4PROXY-2026-0079 | LOW | 2026-10-22 | Redis Password Exposed on Command Line in PoC Compose |
| JA4PROXY-2026-0080 | LOW | 2026-10-22 | pubsub_hmac_secret Absent from Default Config |
| JA4PROXY-2026-0081 | MEDIUM | 2026-08-21 | LoadSeccomp Is a Placeholder — TAP Sensor Runs With Full Syscall Access |
| JA4PROXY-2026-0082 | LOW | 2026-10-20 | NTP Drift Monitor Silently Degrades When chronyc/ntpstat Missing |
| JA4PROXY-2026-0083 | LOW | 2026-10-20 | CountKeys Uses O(N) KEYS Command in Health Endpoint |
| JA4PROXY-2026-0084 | CRITICAL | 2026-07-01 | Capability Drop Ordering Inverted (sensor unusable in live mode) |
| JA4PROXY-2026-0085 | CRITICAL | 2026-07-01 | BPF Port Filter Jump Offset Wrong for Multi-Port Configurations (silent packet loss) |
| JA4PROXY-2026-0086 | CRITICAL | 2026-07-01 | Double-close of events channel on sensor panic (process crash) |
| JA4PROXY-2026-0087 | HIGH | 2026-08-01 | Decision cache keyed on shared JA4 leaks per-IP decisions across clients (no TTL) |
| JA4PROXY-2026-0088 | MEDIUM | 2026-08-31 | Data race: processInternal reads p.cfg and sub-analyzers unlocked while ReplaceConfig swaps them on hot reload |
| JA4PROXY-2026-0089 | MEDIUM | 2026-08-31 | Hot config reload orphans async enrichment workers (DNS/AbuseIPDB/RDAP/feed) — enrichment silently degrades after SIGHUP |
| JA4PROXY-2026-0090 | MEDIUM | 2026-08-31 | beaconing/audit workers started at construction with no stop path leak goroutines per Pipeline |
| JA4PROXY-2026-0091 | LOW | 2026-10-30 | BlocklistManager nil-Ranger could panic in Check() (ReplaceFeed nil); already guarded, read-side hardened |
| JA4PROXY-2026-0092 | MEDIUM | 2026-08-31 | connCtx SNI/ALPN alias the pooled read buffer and escape to async scorer (use-after-return, cross-connection bleed) |
| JA4PROXY-2026-0093 | HIGH | 2026-08-01 | Security escape-hatches (TEST_MODE hardcoded JWT secret, CSRF disable, SAML strict-off) fail open when ENVIRONMENT is not exactly 'production' |
| JA4PROXY-2026-0094 | MEDIUM | 2026-08-31 | Manual ban (ban:{ip}) and Spamhaus blocklist bypassed when the async scoring queue (workChan) is saturated |
| JA4PROXY-2026-0095 | MEDIUM | 2026-08-31 | Insecure role defaults in token issuance/validation contradict the JA4PROXY-2026-0034 least-privilege posture (bearer->operator, create->admin, rotate->operator) |
| JA4PROXY-2026-0096 | MEDIUM | 2026-08-31 | Quickstart docker-compose ships a known-value MANAGEMENT_JWT_SECRET / admin password with no guard rejecting the committed default |
| JA4PROXY-2026-0097 | MEDIUM | 2026-10-04 | Analytics node crash-loops on startup — src/utils omitted from image (ModuleNotFoundError) |
| JA4PROXY-2026-0098 | HIGH | 2026-09-08 | Redis ACL: analytics user cannot read the connection event stream it must consume (device-dead in production posture) |
| JA4PROXY-2026-0099 | HIGH | 2026-09-08 | Redis ACL: proxy user under-scoped — rate limiting, audit trail, and event stream silently dead |
| JA4PROXY-2026-0100 | MEDIUM | 2026-10-08 | Stream-key drift: analytics consumes retired ja4proxy:events; Go proxy writes events:connection |
| JA4PROXY-2026-0101 | HIGH | 2026-09-08 | GDPR purge targets the wrong stream — retention/erasure never applied to the stream holding connection PII |
| JA4PROXY-2026-0103 | HIGH | 2026-11-10 | OIDC ID token claim extraction fails to validate aud and iss claims |
| JA4PROXY-2026-0104 | MEDIUM | 2026-12-10 | CSRF middleware scopes enforcement to /api/v1/ prefix, exposing non-API mutating MFA and WebAuthn routes |
| JA4PROXY-2026-0106 | HIGH | 2026-11-10 | maintainer-automerge workflow on pull_request_target allows arbitrary fork PRs to trigger auto-merge via head_ref name |
| JA4PROXY-2026-0108 | HIGH | 2026-11-10 | ParseClientHello unsafeString zero-copy points to transient heap slice during multi-record reassembly |
| JA4PROXY-2026-0109 | MEDIUM | 2026-12-10 | parseSNI and parseALPN permit embedded NUL bytes and control characters causing log and event stream injection |
| JA4PROXY-2026-0110 | CRITICAL | 2026-10-18 | Multi-packet PROXY protocol smuggling bypasses secondary read anti-smuggling check |
| JA4PROXY-2026-0111 | HIGH | 2026-11-10 | Fragmented PROXY protocol header prematurely dropped by TLS protocol lockdown causing false positive denial of service |
| JA4PROXY-2026-0112 | HIGH | 2026-11-10 | Management API auth client IP extraction trusts leftmost X-Forwarded-For header allowing rate limit and lockout bypass |
| JA4PROXY-2026-0113 | MEDIUM | 2026-12-10 | PROXY protocol v1 and v2 parsers accept out-of-spec lines, tokens, and fail to discard LOCAL command headers |
| JA4PROXY-2026-0114 | HIGH | 2026-11-11 | HandleConn retains 32KB BufferPool allocation for entire connection lifespan across Forward |
| JA4PROXY-2026-0115 | HIGH | 2026-11-11 | workChan saturation forces fail-open bypass of TLS version and cipher suite enforcement |
| JA4PROXY-2026-0116 | MEDIUM | 2026-12-11 | Tarpit copyOne missing write deadline enables zero-window connection and goroutine leak |
| JA4PROXY-2026-0117 | MEDIUM | 2026-12-11 | Unbounded Redis structures in beaconing ZSET (missing TTL) and webhook DLQ stream (missing MaxLen) |
| JA4PROXY-2026-0118 | MEDIUM | 2026-12-11 | Management API normalise_path passes arbitrary path segments allowing Prometheus cardinality DoS |
| JA4PROXY-2026-0119 | MEDIUM | 2026-12-11 | AdmitConn synchronous warning log on accept overflow stalls listener loop under connection flood |
| JA4PROXY-2026-0120 | HIGH | 2026-11-10 | Missing CODEOWNERS and instruction file review gates permit agent prompt poisoning via untrusted PRs |
| JA4PROXY-2026-0121 | HIGH | 2026-11-11 | Unauthenticated control-plane Pub/Sub message forgery when HMAC secret is unconfigured |
| JA4PROXY-2026-0122 | HIGH | 2026-11-11 | GDPR Right-to-Erasure resurrection during backup restore due to incomplete perIPExtractors coverage |
| JA4PROXY-2026-0123 | MEDIUM | 2026-12-11 | GDPR deletion script omits rate-limiting and offense counter namespaces |
| JA4PROXY-2026-0124 | HIGH | 2026-11-11 | SAML Assertion Replay Vulnerability in Management API ACS Endpoint |
| JA4PROXY-2026-0125 | HIGH | 2026-11-11 | Committed-Default Secrets Permitted by Production Boot Guard and Remote Redis Validation |
| JA4PROXY-2026-0126 | MEDIUM | 2026-12-11 | Non-Atomic Single-Use Nonce and Challenge Verification Race Condition |
| JA4PROXY-2026-0127 | HIGH | 2026-11-11 | TAP sensor fails open without seccomp filtering due to missing PR_SET_NO_NEW_PRIVS and default non-enforcement |
| JA4PROXY-2026-0128 | HIGH | 2026-11-11 | Unrestricted 0.0.0.0 host port bindings in multi-process scale compose bypass HAProxy ingress and expose internal worker and stats ports |
| JA4PROXY-2026-0129 | MEDIUM | 2026-12-11 | Read-only root filesystem and capability drop omissions in production and monitoring compose files (CIS Docker Benchmark 5.12 & 5.27) |
| JA4PROXY-2026-0130 | HIGH | 2026-11-11 | HAProxy stats dashboard exposed without authentication |
| JA4PROXY-2026-0131 | HIGH | 2026-11-11 | Unverified remote binary download in Ansible ja4proxy role |
| JA4PROXY-2026-0132 | MEDIUM | 2026-12-11 | Downstream telemetry injection in ServiceNow SIR incident integration |

### All findings

| ID | Severity | Status | Lane | Due | Title |
|----|----------|--------|------|-----|-------|
| JA4PROXY-2026-0001 | CRITICAL | VERIFIED | go-proxy | 2026-04-16 | PROXY Protocol v2 Spoofing from Untrusted Source |
| JA4PROXY-2026-0002 | CRITICAL | VERIFIED | go-proxy | 2026-04-16 | PROXY Protocol v2 Smuggling via Double Header Injection |
| JA4PROXY-2026-0003 | CRITICAL | VERIFIED | go-proxy | 2026-04-16 | TLS ClientHello Fragmentation Bypass |
| JA4PROXY-2026-0004 | CRITICAL | VERIFIED | go-proxy | 2026-04-24 | ALPN Browser Bypass Trusts Attacker-Controlled Signal |
| JA4PROXY-2026-0005 | CRITICAL | VERIFIED | go-proxy | 2026-04-24 | X-JA4-Fingerprint HTTP Header Injection Bypass |
| JA4PROXY-2026-0006 | CRITICAL | VERIFIED | python-management | 2026-04-16 | X-Forwarded-For Header IP Spoofing (Python Proxy) |
| JA4PROXY-2026-0007 | CRITICAL | VERIFIED | python-management | 2026-04-16 | Webhook URL SSRF (Management API) |
| JA4PROXY-2026-0008 | CRITICAL | VERIFIED | go-proxy | 2026-04-24 | Unauthenticated /metrics and /health/deep Endpoints |
| JA4PROXY-2026-0009 | CRITICAL | VERIFIED | go-proxy | 2026-04-24 | Goroutine Leak in forward() and tarpit() |
| JA4PROXY-2026-0010 | CRITICAL | VERIFIED | go-proxy | 2026-04-24 | Redis Fail-Open Masks Misconfiguration |
| JA4PROXY-2026-0011 | HIGH | VERIFIED | go-proxy | 2026-05-17 | TLS Record Reassembly and Protocol Lockdown |
| JA4PROXY-2026-0012 | HIGH | VERIFIED | go-proxy | 2026-05-17 | Unbounded Goroutines from Accept Loop |
| JA4PROXY-2026-0013 | HIGH | VERIFIED | go-proxy | 2026-05-17 | Tarpit Slot Exhaustion via Timeout-Free Connections |
| JA4PROXY-2026-0015 | HIGH | VERIFIED | infrastructure | 2026-05-17 | HAProxy Stats Default Credentials |
| JA4PROXY-2026-0016 | HIGH | VERIFIED | infrastructure | 2026-05-17 | Privileged cAdvisor Container |
| JA4PROXY-2026-0017 | HIGH | VERIFIED | infrastructure | 2026-05-17 | Docker Socket Exposed to Promtail |
| JA4PROXY-2026-0018 | HIGH | VERIFIED | infrastructure | 2026-05-17 | CI/CD Token Exposed on Command Line |
| JA4PROXY-2026-0019 | HIGH | VERIFIED | go-proxy | 2026-05-17 | Redis PubSub Poisoning (No HMAC on Critical Channels) |
| JA4PROXY-2026-0020 | HIGH | VERIFIED | python-management | 2026-05-17 | Stored XSS in Management UI (Ban IP in Alpine.js) |
| JA4PROXY-2026-0021 | HIGH | VERIFIED | python-management | 2026-05-17 | In-Memory Rate Limiting Bypass (Management API) |
| JA4PROXY-2026-0022 | HIGH | FIXED | python-management | 2026-05-17 | Trusted CIDR /0 Acceptance (Python Proxy) |
| JA4PROXY-2026-0023 | HIGH | VERIFIED | python-management | 2026-05-17 | Test Secret Fallback in Production Path |
| JA4PROXY-2026-0024 | HIGH | VERIFIED | python-management | 2026-05-17 | JWT Cookie Secure Flag Not Gated to Production |
| JA4PROXY-2026-0025 | MEDIUM | FIXED | infrastructure | 2026-06-16 | Committed .env With Real Credentials |
| JA4PROXY-2026-0026 | MEDIUM | FIXED | go-proxy | 2026-06-16 | Unauthenticated Health/Metrics Endpoints Missing Rate Limiting |
| JA4PROXY-2026-0027 | MEDIUM | FIXED | python-management | 2026-06-16 | Redis Key Injection via SNI Hostnames |
| JA4PROXY-2026-0028 | MEDIUM | FIXED | python-management | 2026-06-16 | Python Backend Connection Timeout Missing |
| JA4PROXY-2026-0029 | MEDIUM | FIXED | python-management | 2026-06-16 | Log Sanitisation Incomplete (Control Characters, ANSI Escapes) |
| JA4PROXY-2026-0030 | MEDIUM | FIXED | python-management | 2026-06-16 | Unbounded behavioral:known_ja4 Redis SET |
| JA4PROXY-2026-0031 | MEDIUM | FIXED | go-proxy | 2026-06-16 | XADD Fire-and-Forget Without Backpressure (Go) |
| JA4PROXY-2026-0032 | MEDIUM | FIXED | python-management | 2026-06-16 | OIDC Token Signature Not Verified |
| JA4PROXY-2026-0033 | MEDIUM | FIXED | python-management | 2026-06-16 | Python TLS Parser Runs in ThreadPool Without Memory Isolation |
| JA4PROXY-2026-0034 | MEDIUM | FIXED | python-management | 2026-06-16 | Invalid JWT Role Defaults to Admin |
| JA4PROXY-2026-0035 | MEDIUM | FIXED | python-management | 2026-06-16 | DSAR Export Reads Entire Redis Stream Into Memory |
| JA4PROXY-2026-0036 | MEDIUM | FIXED | python-management | 2026-06-16 | IPv6 Burst Detection Parsing Bug |
| JA4PROXY-2026-0037 | MEDIUM | FIXED | go-proxy | 2026-06-16 | Blocklist Double-Check with Stale Signals |
| JA4PROXY-2026-0038 | MEDIUM | FIXED | python-management | 2026-06-16 | Rate Limit TOCTOU Race (INCR/EXPIRE Non-Atomic) |
| JA4PROXY-2026-0039 | LOW | FIXED | python-management | 2026-08-15 | Sensitive Data Filter Matches Timestamps (False Positive) |
| JA4PROXY-2026-0040 | LOW | FIXED | infrastructure | 2026-08-15 | start-poc.sh Echoes Passwords to Console |
| JA4PROXY-2026-0041 | LOW | FIXED | go-proxy | 2026-08-15 | Config Reload Path Hardcoded (Ignores CONFIG_PATH) |
| JA4PROXY-2026-0042 | LOW | FIXED | infrastructure | 2026-08-15 | Redis Unix Socket Permissions 777 |
| JA4PROXY-2026-0043 | LOW | FIXED | infrastructure | 2026-08-15 | Redis ACL Users All Share Same Password |
| JA4PROXY-2026-0044 | LOW | FIXED | python-management | 2026-08-15 | Unpinned Python Dependencies (Management API) |
| JA4PROXY-2026-0045 | LOW | FIXED | infrastructure | 2026-08-15 | Grafana Bound to All Interfaces in Monitoring Stack |
| JA4PROXY-2026-0046 | LOW | FIXED | infrastructure | 2026-08-15 | K8s DaemonSet Missing Probes and NetworkPolicy |
| JA4PROXY-2026-0047 | MEDIUM | FIXED | infrastructure | 2026-06-16 | Redis TLS Binds to All Interfaces (Duplicate/Related to 0015) |
| JA4PROXY-2026-0048 | HIGH | VERIFIED | go-proxy | 2026-05-17 | Verbose Error Logging Exposes Internals |
| JA4PROXY-2026-0049 | MEDIUM | FIXED | go-proxy | 2026-06-16 | Weak AbuseIPDB API Key Handling |
| JA4PROXY-2026-0050 | MEDIUM | FIXED | infrastructure | 2026-06-16 | Redis ACLs Disabled by Default |
| JA4PROXY-2026-0051 | MEDIUM | FIXED | go-proxy | 2026-06-16 | Webhook Secrets in Memory |
| JA4PROXY-2026-0052 | MEDIUM | FIXED | infrastructure | 2026-06-16 | No Per-Service Redis User Enforcement |
| JA4PROXY-2026-0053 | LOW | FIXED | python-management | 2026-08-15 | Redis Password in Log Messages (Partial) |
| JA4PROXY-2026-0054 | MEDIUM | FIXED | python-management | 2026-06-16 | Configuration Path Traversal Prevention |
| JA4PROXY-2026-0055 | MEDIUM | FIXED | infrastructure | 2026-06-16 | Integration TLS Verification Missing |
| JA4PROXY-2026-0056 | CRITICAL | FIXED | go-proxy | 2026-06-10 | No Panic Recovery in Connection Handler Goroutine |
| JA4PROXY-2026-0057 | HIGH | FIXED | go-proxy | 2026-07-03 | Unbounded Beaconing Goroutine per Connection |
| JA4PROXY-2026-0058 | MEDIUM | FIXED | go-proxy | 2026-08-02 | BlacklistBypass Flag Naming is Inverted |
| JA4PROXY-2026-0059 | MEDIUM | FIXED | go-proxy | 2026-08-02 | TLS Record Reassembly Allocates Per-Fragment Buffers |
| JA4PROXY-2026-0060 | LOW | FIXED | go-proxy | 2026-10-01 | Reassembly Buffer Purging Logged Inconsistently |
| JA4PROXY-2026-0061 | LOW | FIXED | go-proxy | 2026-10-01 | Active Connection Gauge May Overcount After Handler Panic |
| JA4PROXY-2026-0062 | LOW | FIXED | go-proxy | 2026-10-01 | Config MaxConnectionLimit Field Not Implemented in Production Path |
| JA4PROXY-2026-0063 | HIGH | FIXED | go-proxy | 2026-07-22 | Reassembled TLS Handshake >16KB Bypasses JA4 Fingerprinting |
| JA4PROXY-2026-0064 | LOW | FIXED | go-proxy | 2026-10-20 | GetDial HMAC Signature Comparison Uses Non-Constant-Time String Compare |
| JA4PROXY-2026-0065 | MEDIUM | FIXED | go-proxy | 2026-08-21 | GetDial Log Message Leaks Expected HMAC Signature |
| JA4PROXY-2026-0066 | LOW | FIXED | python-management | 2026-10-20 | Webhook URL Validation TOCTOU — DNS Rebinding Between Validation and Delivery |
| JA4PROXY-2026-0067 | HIGH | FIXED | go-proxy | 2026-07-22 | Unbounded Fire-and-Forget Goroutines for Mesh Drift Audit |
| JA4PROXY-2026-0068 | HIGH | FIXED | go-proxy | 2026-07-22 | forward() Copy Goroutines Read Config Without Lock |
| JA4PROXY-2026-0069 | MEDIUM | FIXED | go-proxy | 2026-08-21 | processInternal Reads PipelineConfig Fields Outside Lock |
| JA4PROXY-2026-0070 | MEDIUM | FIXED | go-proxy | 2026-08-23 | Integrity Key File Read Without Permission Check |
| JA4PROXY-2026-0071 | MEDIUM | FIXED | go-proxy | 2026-08-23 | Ed25519 Private Key File Read Without Permission Check or Length Validation |
| JA4PROXY-2026-0072 | LOW | FIXED | go-proxy | 2026-10-22 | RDAP and AbuseIPDB Response Bodies Not Size-Limited |
| JA4PROXY-2026-0073 | LOW | FIXED | go-proxy | 2026-10-22 | Async Scoring Channel Drops Are Not Observable |
| JA4PROXY-2026-0074 | LOW | VERIFIED | go-proxy | 2026-10-22 | PubSub Debug Log Includes Full HMAC-Signed Payload |
| JA4PROXY-2026-0075 | LOW | FIXED | go-proxy | 2026-10-22 | Dial Signature Mismatch Log Includes Tampered Signature |
| JA4PROXY-2026-0077 | LOW | FIXED | infrastructure | 2026-10-22 | Management Service Missing read_only and tmpfs in PoC Compose |
| JA4PROXY-2026-0078 | LOW | FIXED | infrastructure | 2026-10-22 | Entrypoint Logs Full Command Arguments to Docker Logs |
| JA4PROXY-2026-0079 | LOW | FIXED | infrastructure | 2026-10-22 | Redis Password Exposed on Command Line in PoC Compose |
| JA4PROXY-2026-0080 | LOW | FIXED | infrastructure | 2026-10-22 | pubsub_hmac_secret Absent from Default Config |
| JA4PROXY-2026-0081 | MEDIUM | FIXED | go-proxy | 2026-08-21 | LoadSeccomp Is a Placeholder — TAP Sensor Runs With Full Syscall Access |
| JA4PROXY-2026-0082 | LOW | FIXED | go-proxy | 2026-10-20 | NTP Drift Monitor Silently Degrades When chronyc/ntpstat Missing |
| JA4PROXY-2026-0083 | LOW | FIXED | go-proxy | 2026-10-20 | CountKeys Uses O(N) KEYS Command in Health Endpoint |
| JA4PROXY-2026-0084 | CRITICAL | VERIFIED | go-proxy | 2026-07-01 | Capability Drop Ordering Inverted (sensor unusable in live mode) |
| JA4PROXY-2026-0085 | CRITICAL | VERIFIED | go-proxy | 2026-07-01 | BPF Port Filter Jump Offset Wrong for Multi-Port Configurations (silent packet loss) |
| JA4PROXY-2026-0086 | CRITICAL | VERIFIED | go-proxy | 2026-07-01 | Double-close of events channel on sensor panic (process crash) |
| JA4PROXY-2026-0087 | HIGH | VERIFIED | go-proxy | 2026-08-01 | Decision cache keyed on shared JA4 leaks per-IP decisions across clients (no TTL) |
| JA4PROXY-2026-0088 | MEDIUM | FIXED | go-proxy | 2026-08-31 | Data race: processInternal reads p.cfg and sub-analyzers unlocked while ReplaceConfig swaps them on hot reload |
| JA4PROXY-2026-0089 | MEDIUM | VERIFIED | go-proxy | 2026-08-31 | Hot config reload orphans async enrichment workers (DNS/AbuseIPDB/RDAP/feed) — enrichment silently degrades after SIGHUP |
| JA4PROXY-2026-0090 | MEDIUM | FIXED | go-proxy | 2026-08-31 | beaconing/audit workers started at construction with no stop path leak goroutines per Pipeline |
| JA4PROXY-2026-0091 | LOW | FIXED | go-proxy | 2026-10-30 | BlocklistManager nil-Ranger could panic in Check() (ReplaceFeed nil); already guarded, read-side hardened |
| JA4PROXY-2026-0092 | MEDIUM | FIXED | go-proxy | 2026-08-31 | connCtx SNI/ALPN alias the pooled read buffer and escape to async scorer (use-after-return, cross-connection bleed) |
| JA4PROXY-2026-0093 | HIGH | VERIFIED | python-management | 2026-08-01 | Security escape-hatches (TEST_MODE hardcoded JWT secret, CSRF disable, SAML strict-off) fail open when ENVIRONMENT is not exactly 'production' |
| JA4PROXY-2026-0094 | MEDIUM | FIXED | go-proxy | 2026-08-31 | Manual ban (ban:{ip}) and Spamhaus blocklist bypassed when the async scoring queue (workChan) is saturated |
| JA4PROXY-2026-0095 | MEDIUM | FIXED | python-management | 2026-08-31 | Insecure role defaults in token issuance/validation contradict the JA4PROXY-2026-0034 least-privilege posture (bearer->operator, create->admin, rotate->operator) |
| JA4PROXY-2026-0096 | MEDIUM | FIXED | infrastructure | 2026-08-31 | Quickstart docker-compose ships a known-value MANAGEMENT_JWT_SECRET / admin password with no guard rejecting the committed default |
| JA4PROXY-2026-0097 | MEDIUM | FIXED | infrastructure | 2026-10-04 | Analytics node crash-loops on startup — src/utils omitted from image (ModuleNotFoundError) |
| JA4PROXY-2026-0098 | HIGH | VERIFIED | infrastructure | 2026-09-08 | Redis ACL: analytics user cannot read the connection event stream it must consume (device-dead in production posture) |
| JA4PROXY-2026-0099 | HIGH | VERIFIED | go-proxy | 2026-09-08 | Redis ACL: proxy user under-scoped — rate limiting, audit trail, and event stream silently dead |
| JA4PROXY-2026-0100 | MEDIUM | VERIFIED | infrastructure | 2026-10-08 | Stream-key drift: analytics consumes retired ja4proxy:events; Go proxy writes events:connection |
| JA4PROXY-2026-0101 | HIGH | VERIFIED | python-management | 2026-09-08 | GDPR purge targets the wrong stream — retention/erasure never applied to the stream holding connection PII |
| JA4PROXY-2026-0102 | LOW | VERIFIED | go-proxy | 2027-02-08 | Silent fail-open drops on beaconing and RDAP worker saturation lack metric counters |
| JA4PROXY-2026-0103 | HIGH | VERIFIED | python-management | 2026-11-10 | OIDC ID token claim extraction fails to validate aud and iss claims |
| JA4PROXY-2026-0104 | MEDIUM | VERIFIED | python-management | 2026-12-10 | CSRF middleware scopes enforcement to /api/v1/ prefix, exposing non-API mutating MFA and WebAuthn routes |
| JA4PROXY-2026-0105 | LOW | VERIFIED | python-management | 2027-02-08 | Missing HTTP security response headers across management API and Web UI (CSP, HSTS, X-Content-Type-Options, Frame-Ancestors) |
| JA4PROXY-2026-0106 | HIGH | VERIFIED | infrastructure | 2026-11-10 | maintainer-automerge workflow on pull_request_target allows arbitrary fork PRs to trigger auto-merge via head_ref name |
| JA4PROXY-2026-0107 | LOW | VERIFIED | infrastructure | 2027-02-08 | pin_table_autofix.py ACTION_NAME_RE regex permits leading dashes causing potential flag injection in git ls-remote |
| JA4PROXY-2026-0108 | HIGH | VERIFIED | go-proxy | 2026-11-10 | ParseClientHello unsafeString zero-copy points to transient heap slice during multi-record reassembly |
| JA4PROXY-2026-0109 | MEDIUM | VERIFIED | go-proxy | 2026-12-10 | parseSNI and parseALPN permit embedded NUL bytes and control characters causing log and event stream injection |
| JA4PROXY-2026-0110 | CRITICAL | VERIFIED | go-proxy | 2026-10-18 | Multi-packet PROXY protocol smuggling bypasses secondary read anti-smuggling check |
| JA4PROXY-2026-0111 | HIGH | VERIFIED | go-proxy | 2026-11-10 | Fragmented PROXY protocol header prematurely dropped by TLS protocol lockdown causing false positive denial of service |
| JA4PROXY-2026-0112 | HIGH | VERIFIED | python-management | 2026-11-10 | Management API auth client IP extraction trusts leftmost X-Forwarded-For header allowing rate limit and lockout bypass |
| JA4PROXY-2026-0113 | MEDIUM | VERIFIED | go-proxy | 2026-12-10 | PROXY protocol v1 and v2 parsers accept out-of-spec lines, tokens, and fail to discard LOCAL command headers |
| JA4PROXY-2026-0114 | HIGH | VERIFIED | go-proxy | 2026-11-11 | HandleConn retains 32KB BufferPool allocation for entire connection lifespan across Forward |
| JA4PROXY-2026-0115 | HIGH | VERIFIED | go-proxy | 2026-11-11 | workChan saturation forces fail-open bypass of TLS version and cipher suite enforcement |
| JA4PROXY-2026-0116 | MEDIUM | VERIFIED | go-proxy | 2026-12-11 | Tarpit copyOne missing write deadline enables zero-window connection and goroutine leak |
| JA4PROXY-2026-0117 | MEDIUM | VERIFIED | go-proxy | 2026-12-11 | Unbounded Redis structures in beaconing ZSET (missing TTL) and webhook DLQ stream (missing MaxLen) |
| JA4PROXY-2026-0118 | MEDIUM | VERIFIED | python-management | 2026-12-11 | Management API normalise_path passes arbitrary path segments allowing Prometheus cardinality DoS |
| JA4PROXY-2026-0119 | MEDIUM | VERIFIED | go-proxy | 2026-12-11 | AdmitConn synchronous warning log on accept overflow stalls listener loop under connection flood |
| JA4PROXY-2026-0120 | HIGH | VERIFIED | infrastructure | 2026-11-10 | Missing CODEOWNERS and instruction file review gates permit agent prompt poisoning via untrusted PRs |
| JA4PROXY-2026-0121 | HIGH | VERIFIED | go-proxy | 2026-11-11 | Unauthenticated control-plane Pub/Sub message forgery when HMAC secret is unconfigured |
| JA4PROXY-2026-0122 | HIGH | VERIFIED | go-proxy | 2026-11-11 | GDPR Right-to-Erasure resurrection during backup restore due to incomplete perIPExtractors coverage |
| JA4PROXY-2026-0123 | MEDIUM | VERIFIED | infrastructure | 2026-12-11 | GDPR deletion script omits rate-limiting and offense counter namespaces |
| JA4PROXY-2026-0124 | HIGH | VERIFIED | python-management | 2026-11-11 | SAML Assertion Replay Vulnerability in Management API ACS Endpoint |
| JA4PROXY-2026-0125 | HIGH | VERIFIED | python-management | 2026-11-11 | Committed-Default Secrets Permitted by Production Boot Guard and Remote Redis Validation |
| JA4PROXY-2026-0126 | MEDIUM | VERIFIED | python-management | 2026-12-11 | Non-Atomic Single-Use Nonce and Challenge Verification Race Condition |
| JA4PROXY-2026-0127 | HIGH | VERIFIED | go-proxy | 2026-11-11 | TAP sensor fails open without seccomp filtering due to missing PR_SET_NO_NEW_PRIVS and default non-enforcement |
| JA4PROXY-2026-0128 | HIGH | VERIFIED | infrastructure | 2026-11-11 | Unrestricted 0.0.0.0 host port bindings in multi-process scale compose bypass HAProxy ingress and expose internal worker and stats ports |
| JA4PROXY-2026-0129 | MEDIUM | VERIFIED | infrastructure | 2026-12-11 | Read-only root filesystem and capability drop omissions in production and monitoring compose files (CIS Docker Benchmark 5.12 & 5.27) |
| JA4PROXY-2026-0130 | HIGH | VERIFIED | infrastructure | 2026-11-11 | HAProxy stats dashboard exposed without authentication |
| JA4PROXY-2026-0131 | HIGH | VERIFIED | infrastructure | 2026-11-11 | Unverified remote binary download in Ansible ja4proxy role |
| JA4PROXY-2026-0132 | MEDIUM | VERIFIED | infrastructure | 2026-12-11 | Downstream telemetry injection in ServiceNow SIR incident integration |
| JA4PROXY-2026-0133 | MEDIUM | FIXED | go-proxy | 2027-01-08 | Unbounded context.Background in AbuseIPDB GetSignal blocks request evaluation loop under Redis stall |
| JA4PROXY-2026-0134 | HIGH | FIXED | go-proxy | 2027-01-25 | RFC 8446 effective-version bug mis-scores and bypasses TLS enforcement |
| JA4PROXY-2026-0135 | HIGH | FIXED | go-proxy | 2027-01-25 | ClientHello reassembly prepends stripped PROXY header and drops short record reads |
| JA4PROXY-2026-0136 | MEDIUM | FIXED | go-proxy | 2027-02-24 | Unparseable ClientHello fails open silently; extension anomaly blind spots in parser |
| JA4PROXY-2026-0137 | MEDIUM | FIXED | go-proxy | 2027-02-24 | GeoIP skipped on parse failure; ClientAddr unpopulated; health hardcoded; async workers unwired |
| JA4PROXY-2026-0138 | HIGH | FIXED | go-proxy | 2027-01-25 | DecisionCache Dial data race and stale-snapshot unguarded cache writes |
| JA4PROXY-2026-0139 | MEDIUM | FIXED | go-proxy | 2027-02-24 | ConnectionContext telemetry fields mutated across workChan without synchronisation |
| JA4PROXY-2026-0140 | MEDIUM | FIXED | go-proxy | 2027-02-24 | proxy.yml indents tcp_analyzer, mtls and asn_classifier under tls_enforcer |
| JA4PROXY-2026-0141 | MEDIUM | FIXED | go-proxy | 2027-02-24 | TLSEnforcerConfigYAML silently drops enabled, block_ssl3, score and weak_ciphers keys |
| JA4PROXY-2026-0142 | MEDIUM | FIXED | go-proxy | 2027-02-24 | TLSEnforcer.Check early-returns on TLS 1.0/1.1 before weak-cipher evaluation |
| JA4PROXY-2027-0143 | CRITICAL | FIXED | go-proxy | 2027-01-09 | Multi-record ReassembleClientHello TCP-coalescing framing desync, mid-stream byte loss, and 1-3 byte handshake-header fragmentation evasion |
| JA4PROXY-2027-0144 | MEDIUM | FIXED | go-proxy | 2027-03-03 | Data races on Server.Cfg in ReassembleClientHello and Server.StreamHMACSecret during Server.Reload() |
| JA4PROXY-2027-0145 | HIGH | FIXED | go-proxy | 2027-02-01 | ParseClientHello multi-record coalescing bypasses RFC 8446 16 KiB and zero-length record bounds and aliases caller buffer via unsafe.String |
| JA4PROXY-2027-0146 | CRITICAL | FIXED | go-proxy | 2027-01-09 | Declarative PolicyEngine drops sibling leaf predicates on combinator nodes and enforces inverted De Morgan country negation |
| JA4PROXY-2027-0147 | HIGH | FIXED | go-proxy | 2027-02-01 | Cross-component TLS parser differentials between ja4pd, ja4-tap, and SNIAnalyzer (0x0304, >16 KiB PQ ClientHellos, IPv6/FQDN/SRV SNIs) |
| JA4PROXY-2027-0148 | HIGH | FIXED | go-proxy | 2027-02-01 | QUIC Initial decryption and ComputeJA4Q violate RFC 9001 and FoxIO JA4 specification and allow 4096-packet UDP table exhaustion |
| JA4PROXY-2027-0149 | CRITICAL | FIXED | go-proxy | 2027-01-09 | Truncated BuildPipelineConfig wiring, proxy.yml schema split-brain, and GeoIP .BIN/.mmdb mismatch |
| JA4PROXY-2027-0150 | CRITICAL | FIXED | go-proxy | 2027-01-09 | Unconditional PROXY protocol trust on 10.0.0.0/8 ignoring upstream_trust.enabled and missing HAProxy send-proxy-v2 |
| JA4PROXY-2027-0151 | CRITICAL | FIXED | go-proxy | 2027-01-09 | DecisionCache evaluated ahead of ban/blocklist checks and bypassing SNI, rate limiter, and beaconing |
| JA4PROXY-2027-0152 | CRITICAL | FIXED | go-proxy | 2027-01-09 | Unwired CircuitBreaker, go-redis 3x/5s retries, and synchronous hot-path dial/ban Redis RTTs |
| JA4PROXY-2027-0153 | CRITICAL | FIXED | go-proxy | 2027-01-09 | Unstarted PubSubHandler, channel-unbound replayable HMAC, missing _FILE expansion, unwired IntegrityKeyFile, and dial_revert defects |
| JA4PROXY-2027-0154 | HIGH | FIXED | go-proxy | 2027-02-01 | SyncAgent inbound echo replication loop, discarded PEL 0 messages, unsigned TTLMS, and test-zset backdoor |
| JA4PROXY-2027-0155 | HIGH | FIXED | go-proxy | 2027-02-01 | LoadSecurityLists wipes in-memory JA4/CIDR sets on transient Redis error and drops static proxy.yml entries |
| JA4PROXY-2027-0156 | HIGH | FIXED | go-proxy | 2027-02-01 | SlidingWindow NOSCRIPT failure, unbounded ZSET/TTL=0/no hash tags, O(N) SCAN OffenseCounter, and uncached RDAP |
| JA4PROXY-2027-0157 | LOW | FIXED | go-proxy | 2027-05-02 | cache.LRU treats negative TTL as immortal and lacks Clear() |
| JA4PROXY-2027-0158 | CRITICAL | FIXED | go-proxy | 2027-01-09 | Server.Tarpit overwrites hard MaxLifetime deadline on every trickle read/write and pins 50% of AcceptSem |
| JA4PROXY-2027-0159 | HIGH | FIXED | infrastructure | 2027-02-01 | Python tarpit-server.py accepts unlimited sockets before semaphore, leaks RCVBUF, exposes unauth :9099, and lacks nofile |
| JA4PROXY-2027-0160 | HIGH | FIXED | go-proxy | 2027-02-01 | Server.Forward lacks initial write deadlines, truncates half-closed streams, double-buffers 64 KiB/conn, and lacks multi-IP egress |
| JA4PROXY-2027-0161 | MEDIUM | FIXED | go-proxy | 2027-03-03 | DNSEnrichment uses unbounded net.LookupAddr/LookupHost and SyncAgent mTLS lacks deadlines/semaphores/LimitReader |
| JA4PROXY-2027-0162 | CRITICAL | FIXED | python-management | 2027-01-09 | Management API POST /api/v1/bans expands IPv6 CIDRs synchronously and skips /bans/{ip} validation |
| JA4PROXY-2027-0163 | CRITICAL | FIXED | python-management | 2027-01-09 | Multi-path Management MFA bypasses and unauthenticated O(N) bcrypt bearer DoS |
| JA4PROXY-2027-0164 | HIGH | FIXED | python-management | 2027-02-01 | Live-feed SSE stored XSS under unsafe-inline CSP and auditor RBAC bypass on finding dismissal |
| JA4PROXY-2027-0165 | HIGH | FIXED | python-management | 2027-02-01 | Unbounded XRANGE OOM across six Management endpoints and Redis pool starvation via SSE |
| JA4PROXY-2027-0166 | HIGH | FIXED | go-proxy | 2027-02-01 | Outbound SSRF, credential exfiltration, and cache/trie poisoning across AbuseIPDB, NetBox, feeds, webhooks, and TI clients |
| JA4PROXY-2027-0167 | CRITICAL | FIXED | go-proxy | 2027-01-09 | events:connection telemetry blackout, dead Webhook Dispatcher, and missing FINDING_SCHEMA types |
| JA4PROXY-2027-0168 | HIGH | FIXED | infrastructure | 2027-02-01 | Coupled liveness/readiness probes cause HAProxy permanent DOWN and Redis-blip pod restart cascades |
| JA4PROXY-2027-0169 | HIGH | FIXED | go-proxy | 2027-02-01 | /health/deep SCAN/double-Gather storm, unauth Management KEYS, and inverted MetricsAuthMiddleware |
| JA4PROXY-2027-0170 | MEDIUM | FIXED | go-proxy | 2027-03-03 | Synchronous hot-path stdout logging, per-line os.Hostname(), and missing TLS parse/blocklist metrics |
| JA4PROXY-2027-0171 | MEDIUM | FIXED | go-proxy | 2027-03-03 | Unbounded SyncAgent event.Op Prometheus label cardinality and dead/unused collectors |
| JA4PROXY-2027-0172 | MEDIUM | FIXED | python-management | 2027-03-03 | Audit-log XREVRANGE WRONGTYPE, legacy event field mismatches, SignalClassifier drift, and PageIterator bug |
| JA4PROXY-2027-0173 | LOW | FIXED | go-proxy | 2027-05-02 | Missing ClassifyConnError mappings and rate_limit severityMap key mismatch |
| JA4PROXY-2027-0174 | HIGH | FIXED | infrastructure | 2027-02-01 | Container/seccomp/Redis-ACL/Helm hardening gaps (distroless:debug, broken proxy.json, allkeys-lru, CONTAINERS=1) |
| JA4PROXY-2027-0175 | CRITICAL | FIXED | python-management | 2027-01-09 | GDPR Art. 17 dsar_erase misses events:connection, 15+ Go per-IP keys, IPv6 forms, and erasure tombstones |
| JA4PROXY-2027-0176 | HIGH | FIXED | go-proxy | 2027-02-01 | ja4p restore --force deletes its own lock, fails open on tombstone error, misses composite sets, and immortalizes volatile TTLs |
| JA4PROXY-2027-0177 | HIGH | FIXED | python-management | 2027-02-01 | Unscheduled GDPRPurge wipes live beaconing ZSETs (ms vs s) and leaves return_visitor/DLQ/sync:out unbounded |
| JA4PROXY-2027-0178 | HIGH | FIXED | go-proxy | 2027-02-01 | SensitiveFieldRedactor unwired in ja4pd/ja4-tap, fails open when ENVIRONMENT unset, and skips error strings |
| JA4PROXY-2027-0179 | MEDIUM | FIXED | infrastructure | 2027-03-03 | Vector cleartext UDP/514 QRadar export, unescaped CEF/LEEF, fallible VRL parse_json!, and CSV formula injection |
| JA4PROXY-2027-0180 | CRITICAL | FIXED | infrastructure | 2027-01-09 | No CI end-to-end boot gate for docker-compose.prod.yml with seccomp, HAProxy, Redis ACLs, and TLS forwarding |
| JA4PROXY-2027-0181 | HIGH | FIXED | go-proxy | 2027-02-01 | Vacuous fuzzing assertions in FuzzProtocolSmuggling, FuzzFragmentation, FuzzDifferentialClientHello, and Hypothesis tests |
| JA4PROXY-2027-0182 | HIGH | FIXED | go-proxy | 2027-02-01 | soak_leak_test.go masks socket/timer goroutine leaks behind build tag and goleak exclusions |
| JA4PROXY-2027-0183 | HIGH | FIXED | python-management | 2027-02-01 | management/ and src/tarpit/ excluded from CI mypy/bandit/ruff/pip-audit and dev deps shipped in prod image |
| JA4PROXY-2027-0184 | MEDIUM | FIXED | go-proxy | 2027-03-03 | Tautological Go proxy chaos assertions and worker-less BenchmarkPipeline_Score |

<!-- END GENERATED -->
