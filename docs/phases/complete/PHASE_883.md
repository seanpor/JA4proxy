# Privacy, GDPR Art. 17 Erasure, Backup Tombstones & SIEM Data Protection

## Goal

Close every GDPR Art. 17 erasure and Art. 5(1)(e) retention gap across `dsar_erase`, `ja4p restore`, and `GDPRPurge`, stop accidental resurrection or immortalization of personal data on backup restore, replace plaintext erasure-log IPs with peppered HMAC tombstones, wire `SensitiveFieldRedactor` (default-redact, inspecting `error` strings, with configurable IP/SNI pseudonymization on allowed traffic), and harden Vector SIEM and CSV exports against cleartext transmission, delimiter/formula injection, and fallible VRL drops. This phase enforces **Privacy by Design** and **Observable, Graceful Degradation**.

---

## Junior Engineer Workflow & TDD Rules (Read Before Coding)

1. **Claim Lease:** Sync `main`, verify `git ls-remote --heads origin 'phase-883a*'`, push empty lease commit on `phase-883a-<slug>`, then flip `status: IN_PROGRESS` in `docs/phases/manifest.yaml` in your first real commit.
2. **Findings Register:** Register findings via `docker run --rm -v "$PWD":/src -w /src ja4proxy-tools python3 scripts/findings_register.py add ...` **before** editing code; complete the 5-point HIGH/CRITICAL Security-Fix Self-Review Checklist in PR descriptions.
3. **Strict TDD & Language Rules:** Red-Green-Refactor; Python strictly via `ja4proxy-tools` container (never host Python!), Go via `GOROOT=/snap/go/current /snap/go/current/bin/go`. Note `tests/test_compliance_language.py`: avoid claiming products are "certified" or "compliant" in `docs/compliance/` (use "aligned with" / "self-assessed"). Use `vi` for edits, add `docs/fragments/phase-883x-<slug>.md`, sign commits `Co-Authored-By: Gemini <noreply@google.com>`, and pass `make preflight`.

---

## Sub-Phase Decomposition

```mermaid
flowchart TD
    A["883a: Complete DSAR Art. 17 Erasure & HMAC Tombstones"] --> B["883b: Harden ja4p restore Lock, Tombstones & TTL Decay"]
    B --> C["883c: GDPRPurge Scheduler, Redactor & SIEM/CSV Hardening"]
```

---

## Sub-Phase 883a: Complete GDPR Art. 17 `dsar_erase` Coverage (`events:connection` `XDEL`, All 18+ Go Keys, IPv6 Canonicalization & HMAC Tombstones) (SMALL)

### Findings Closed & Invariant Impact
- **`[PRIV-01]` (Critical)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Privacy / Data Minimization (Art. 17 erasure must erase **all** personal data stores, not return `200 OK` while retaining full browsing history).

### Files & Symbols Touch List
- Modify: [compliance.py](../../../management/api/routes/compliance.py#L387-L648) (`dsar_erase`, `dsar_export`)
- Modify: [REDIS_SCHEMA.md](../../reference/REDIS_SCHEMA.md) (document erasure tombstone HMAC format)
- Create: `management/tests/test_dsar_complete_erasure.py`

### Root Cause Walk-Through
`DELETE /api/v1/compliance/dsar/{ip}` returns `200 OK` while leaving behind:
- 100% of `events:connection` stream entries (full IP + SNI + JA4 history!).
- 15+ live Go per-IP keys (including `return_visitor:*` — code deletes legacy `rv:*` instead! — plus `fp:*`, `dns:*`, `beacon:suspects`, `rdap:ip:*`, `abuseipdb:*`, `lifespan:*`, `concurrent:*`, `tls_alerts:*`, `session:ip:*`, `offense:*`).
- IPv6 spelling variants (`2001:0db8::1` vs `2001:db8::1` vs `::ffff:203.0.113.5`).
- `management:gdpr_erasure_log` tombstones (so backups resurrect erased users!).

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `management/tests/test_dsar_complete_erasure.py`:
1. Seed fake Redis with entries for IPv4 `203.0.113.5` (plus `::ffff:203.0.113.5` variant) and IPv6 `2001:0db8:0000::1` across **every** key family: `events:connection`, `ban:*`, `return_visitor:*`, `rate:*`, `lifespan:*`, `concurrent:*`, `tls_alerts:*`, `session:ip:*`, `beacon:*`, `beacon:suspects` (ZSET), `rdap:ip:*`, `abuseipdb:*`, `fp:*`, `dns:*`, `offense:*`, `webhooks:dlq`.
2. Call `DELETE /api/v1/compliance/dsar/203.0.113.5` and `DELETE /api/v1/compliance/dsar/2001:db8::1`.
3. Assert: (a) **0** matching entries remain in `events:connection`, `beacon:suspects`, or any per-IP key family, (b) `management:gdpr_erasure_log` contains peppered `HMAC-SHA256` tombstone entries with UTC timestamp, and (c) the **plaintext IP string** does **not** appear inside `management:gdpr_erasure_log`!

Run to confirm RED:
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_dsar_complete_erasure.py -v
```

#### Step 2 (GREEN — Code Fix Blueprint)
1. Canonicalize input IP via `ip_obj = ipaddress.ip_address(ip)`; compute `canon = ip_obj.ipv4_mapped.compressed if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped else ip_obj.compressed` (match both `canon` and `::ffff:{canon}` variants when scanning keys).
2. Paginate `events:connection` with `count=1000` (using helper from `881d`), collect IDs matching `client_ip`/`ip`, and issue batched `XDEL`.
3. Enumerate and delete/scrub all 18+ Go & Python per-IP keys (`return_visitor:{ip}`, `ban:{ip}`, `rate:{ip}*`, `lifespan:{ip}`, `concurrent:{ip}`, `tls_alerts:{ip}`, `session:ip:{ip}:*`, `beacon:{ip}:*`, `ZREM beacon:suspects` matching member prefix, `rdap:ip:{ip}`, `abuseipdb:{ip}*`, `fp:{ip}*`, `dns:{ip}*`, `offense:*{ip}*`, `webhooks:dlq` matching payloads). Use `SCAN` with `count=200` (never `KEYS`!).
4. Compute `tombstone = hmac.new(erasure_pepper_bytes, canon.encode(), "sha256").hexdigest()` (requiring `GDPR_ERASURE_PEPPER` / `_FILE` env secret; fail loudly if missing in production!). Store JSON `{"hmac": tombstone, "ts": int(time.time())}` in `management:gdpr_erasure_log` (never plaintext IP!).

#### Step 3 (REFACTOR — Schema Sync & Docs)
- Update `docs/reference/REDIS_SCHEMA.md` documenting all erased key families and tombstone JSON shape.
- Write `docs/fragments/phase-883a-dsar-complete-erasure.md`.

### Verification Commands
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_dsar_complete_erasure.py management/tests/ -k compliance -v
```

### Junior-Engineer Pitfalls
- **Never** write plaintext erased IPs into `management:gdpr_erasure_log` — that turns the erasure log itself into a retained PII dataset violating Art. 17!
- Never call `KEYS *` during DSAR erasure; use bounded `SCAN` (`count=200`) and paginated `XRANGE` (`count=1000`).

### Acceptance Criteria
- [ ] `dsar_erase` scrubs `events:connection` (`XDEL`), `beacon:suspects`, `return_visitor:*`, and all 18+ Go/Python per-IP stores.
- [ ] IPv6 non-canonical spellings and `::ffff:` mapped IPv4 forms are handled identically.
- [ ] `management:gdpr_erasure_log` stores peppered `HMAC-SHA256` + timestamp only (zero plaintext IPs).

### Out of Scope
- Filtering tombstones during `ja4p restore` (`883b`).

---

## Sub-Phase 883b: Harden `ja4p restore` Lock Isolation, Composite-Set Tombstone Filtering & Archive-Age TTL Decay (SMALL)

### Findings Closed & Invariant Impact
- **`[PRIV-02]` (High)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Privacy / Data Minimization (never resurrect erased subjects or turn expiring PII immortal), Observable Graceful Degradation (fail closed on tombstone read error).

### Files & Symbols Touch List
- Modify: [restore.go](../../../internal/backup/restore.go#L119-L265)
- Modify: [classify.go](../../../internal/backup/classify.go#L79-L99)
- Modify: [defaults.go](../../../internal/backup/defaults.go#L8-L22)
- Modify: [canonicalip.go](../../../internal/fingerprint/canonicalip.go#L28-L39)
- Create: `internal/backup/restore_gdpr_test.go`

### Root Cause Walk-Through
1. `ja4p restore --force` acquires a distributed restore lock inside Redis, then executes `FlushDB` — **deleting its own lock** and permitting concurrent restores to corrupt Redis!
2. If reading `management:gdpr_erasure_log` (`LRange`) errors, restore continues silently without filtering tombstones — resurrecting erased subjects!
3. Restore fails to scrub composite structures (`beacon:suspects`, `offense:subnet:*`, `events:connection`), ignores same-second collection windows, misses `::ffff:` IPv4-mapped keys, and expects plaintext IPs instead of peppered HMAC tombstones (`883a`).
4. Keys captured with `PTTL == 0` or `-2` are restored with `ttl=0` (**immortal**!), and archive age (`now - backupCreatedAt`) is never subtracted from remaining TTLs.

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
Create `internal/backup/restore_gdpr_test.go`:
1. `TestRestoreForce_PreservesLock`: run restore with `--force` and verify lock key remains held throughout execution (re-acquired atomically / stored out-of-band).
2. `TestRestore_FailsClosedOnTombstoneReadError`: inject error on `LRange("management:gdpr_erasure_log")` -> assert restore aborts with error and writes **0** keys.
3. `TestRestore_FiltersHMACTombstonesInCompositeSetsAndStreams`: seed backup containing `beacon:suspects` member, `events:connection` entry, `::ffff:203.0.113.5` key, and `return_visitor:203.0.113.5` with timestamp `<= tombstone_ts`. Assert all erased references are dropped while newer unrelated keys restore cleanly.
4. `TestRestore_DecaysTTLsAndSkipsExpiredVolatileKeys`: backup created `120s` ago with a key at `PTTL=60000ms` (already expired!) and a key at `PTTL=300000ms` (`180s` left), plus a key with `PTTL=0`. Assert: `60s` and `0ms` keys are skipped; `300s` key restores with `TTL <= 180s` (never immortal!).

#### Step 2 (GREEN — Code Fix Blueprint)
1. Re-acquire lock immediately via atomic Lua / out-of-band lock DB/file (or delete non-lock keys / backup-and-restore lock safely) so `--force` never leaves Redis unlocked during restore.
2. On `LRange("management:gdpr_erasure_log")` error: return error immediately (fail closed!).
3. Match peppered `HMAC-SHA256(GDPR_ERASURE_PEPPER, canonicalIP)` using shared `canonicalip.go` (calling `addr.Unmap()` so `::ffff:` matches IPv4!) against both standalone key names AND parsed IP fields inside `beacon:suspects`, `offense:subnet:*`, and `events:connection`, dropping any item whose `backupCreatedAt <= tombstone_ts` (inclusive `<=` closes same-second race!).
4. Compute `elapsed := time.Since(backupCreatedAt)`: for any key originally volatile (`hasTTL || pttl == 0 || pttl == -2`): if `pttl <= 0` or `time.Duration(pttl)*time.Millisecond <= elapsed`, **skip** restoring it; otherwise set remaining TTL to `pttl_dur - elapsed`.

#### Step 3 (REFACTOR — Verification & Docs)
- Run `internal/backup/...` and `internal/fingerprint/...` tests under `-race`.
- Write `docs/fragments/phase-883b-restore-gdpr-ttl.md`.

### Verification Commands
```bash
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/backup/... ./internal/fingerprint/...
```

### Junior-Engineer Pitfalls
- **Inclusive timestamp comparison (`<=`):** Using `<` lets an IP erased in the exact same Unix second as the backup snapshot sneak back in during restore. Always use `<=` (fail toward erasure!).
- **Do not** decay TTLs on intentionally persistent configuration keys (`config:dial`, `ja4:blacklist`, `ja4proxy:ban_cidrs`) that Redis reported with `PTTL == -1` (no expiry).

### Acceptance Criteria
- [ ] `--force` restore preserves lock exclusivity throughout restore.
- [ ] `LRange` failure on `management:gdpr_erasure_log` aborts restore (fail closed).
- [ ] HMAC tombstones scrub standalone keys, `::ffff:` variants, `beacon:suspects`, `offense:subnet:*`, and `events:connection`.
- [ ] Already-expired keys and `PTTL=0/-2` volatile keys are skipped; remaining TTLs subtract archive age.

### Out of Scope
- Changing backup archive compression format.

---

## Sub-Phase 883c: Wire Scheduled `GDPRPurge`, `SensitiveFieldRedactor` (Errors + IP/SNI Pseudonymization) & Escaped TLS SIEM/CSV Exports (SMALL)

### Findings Closed & Invariant Impact
- **`[PRIV-03]` (High)**, **`[PRIV-04]` (High)**, **`[PRIV-05]` (Medium)** — [ZERO_TRUST_RISK_AUDIT_2027-01-02.md](../../security/ZERO_TRUST_RISK_AUDIT_2027-01-02.md)
- **Invariants:** Privacy / Data Minimization (Art. 5(1)(e) retention, log redaction, encrypted/escaped SIEM exports), Accuracy Over Throughput (stop wiping live beaconing data!).

### Files & Symbols Touch List
- Modify: [purge.py](../../../management/compliance/purge.py#L147-L152), [purge.py](../../../management/compliance/purge.py#L248-L291)
- Modify: [compliance.py](../../../management/api/routes/compliance.py#L665)
- Modify: [main.py](../../../management/api/main.py) (schedule `GDPRPurge` in lifespan)
- Modify: [server.go](../../../internal/server/server.go#L125-L128), [server.go](../../../internal/server/server.go#L596-L614)
- Modify: [beaconing_detector.go](../../../internal/security/beaconing_detector.go#L127) (TTL on `beacon:suspects`)
- Modify: [redactor.go](../../../internal/logging/redactor.go#L32-L104)
- Modify: [pipeline_helpers.go](../../../internal/server/pipeline_helpers.go#L23-L48) (`NewLogger`)
- Modify: [main.go](../../../cmd/ja4-tap/main.go#L539-L574)
- Modify: [vector-interlink.yaml](../../../config/integrations/vector-interlink.yaml#L36-L54), [vector-qradar-leef.yaml](../../../config/integrations/vector-qradar-leef.yaml#L98-L120), [vector-splunk-hec.yaml](../../../config/integrations/vector-splunk-hec.yaml#L33-L45)
- Modify: [pack_builder.py](../../../management/compliance/pack_builder.py#L331)
- Modify: [audit.py](../../../management/api/routes/audit.py#L131)

### Root Cause Walk-Through
1. **`[PRIV-03]`** `GDPRPurge` is never scheduled in Management API `lifespan` and reads mismatched config keys. Worse, `_purge_beaconing` passes **milliseconds** into Unix-**second** `beacon:*` ZSETs (wiping **100%** of live C2 beaconing detections on every manual run!), scans `rv:*` instead of `return_visitor:*`, never trims `webhooks:dlq` or default-on `ja4proxy:dc:dc-a:sync:out`, and `beacon:suspects` has no TTL.
2. **`[PRIV-04]`** `NewSensitiveFieldRedactor()` has **0** production callers, fails open when `ENVIRONMENT` is unset, skips `error` values and `"dst_ip"`/`"host"`/`"remote_addr"`, and lacks configurable IP/SNI pseudonymization for `allow` traffic.
3. **`[PRIV-05]`** `vector-qradar-leef.yaml` transmits PII over cleartext UDP/514; CEF/LEEF templates lack delimiter escaping (`|`, `=`, `\r`, `\n`); `vector-interlink.yaml` references `.cef` instead of `.message`; `vector-splunk-hec.yaml` uses crashing `parse_json!`; CSV exports in `pack_builder.py` and `audit.py` allow spreadsheet formula injection (`=`, `+`, `-`, `@`).

### Step-by-Step TDD Implementation Plan

#### Step 1 (RED — Failing Regression Test)
1. `management/tests/test_gdpr_purge_and_csv.py`:
   - Seed `beacon:203.0.113.5:t13` with Unix-second timestamp `now - 60` (live!) and `now - 40*86400` (expired!). Run `_purge_beaconing(retention_days=30)` -> assert live entry **kept**, expired entry **removed**.
   - Assert `return_visitor:*` purged, `webhooks:dlq` trimmed, and `pack_builder.py` / `audit.py` CSV export prefixes `=cmd|...`, `+1`, `-1`, `@SUM` with `'`.
2. `internal/logging/redactor_test.go`:
   - Unset `ENVIRONMENT` -> assert redactor **enables** (fail-closed default!).
   - Log struct with `error: errors.New("dial 10.0.0.5: token=secret")` + `"dst_ip"`, `"host"`, `"remote_addr"` -> all redacted!
   - Enable `pseudonymize_allowed_pii: true` with HMAC key -> assert `allow` logs emit deterministic keyed-HMAC tokens instead of raw IP/SNI.
3. Config test in `tests/unit/test_vector_integrations.py`: assert `vector-qradar-leef.yaml` uses TLS TCP (`6514` + `tls.enabled: true`), `vector-interlink.yaml` uses `.message` (not `.cef`), escaping present, and no fallible `parse_json!`.

#### Step 2 (GREEN — Code Fix Blueprint)
1. **`purge.py` & `main.py` & `beaconing_detector.go`:**
   - Schedule `GDPRPurge` background task in `main.py` lifespan (configurable interval, graceful cancel on shutdown).
   - Fix `_purge_beaconing` cutoff to `int(time.time()) - retention_days * 86400` (**seconds**, not milliseconds!).
   - Replace `rv:*` with `return_visitor:*`, trim `webhooks:dlq` & `ja4proxy:dc:*:sync:out`, set bounded TTL on `beacon:suspects` in `beaconing_detector.go:127`, and gate `sync:out` creation on `sync.enabled: true` in `server.go:125-128`.
2. **`redactor.go`, `pipeline_helpers.go`, `cmd/ja4-tap/main.go`:**
   - Default redaction **ON** unless `ENVIRONMENT == "development"`.
   - Inspect `error` values (`val.Error()`) and add `"dst_ip"`, `"host"`, `"remote_addr"` to sensitive field keys.
   - Add optional keyed-HMAC pseudonymizer (`log_pseudonymize_allow_pii` + `log_hmac_key`) for `allow` connection logs; wire `NewSensitiveFieldRedactor` into both `NewLogger` (`ja4pd`) and `ja4-tap/main.go`.
3. **Vector & CSV:**
   - Switch `vector-qradar-leef.yaml` to TCP/6514 with TLS enabled.
   - Escape `\`, `|`, `=`, `\r`, `\n` in VRL CEF/LEEF formatters; change `.cef` -> `.message` in `vector-interlink.yaml`; replace `parse_json!` with safe `parsed, err = parse_json(...)`.
   - Add shared `sanitize_csv_cell(val)` prefixing leading `=`, `+`, `-`, `@`, `\t`, `\r` with `'` in `pack_builder.py:331` and `audit.py:131`.

#### Step 3 (REFACTOR — Verification & Docs)
- Run `make lint-yaml` and `docs/fragments/phase-883c-purge-redactor-siem.md`.

### Verification Commands
```bash
docker run --rm -v "$PWD":/src -w /src ja4proxy-tools pytest management/tests/test_gdpr_purge_and_csv.py tests/unit/test_vector_integrations.py -v
GOROOT=/snap/go/current /snap/go/current/bin/go test -race -count=1 ./internal/logging/... ./internal/security/... ./cmd/ja4-tap/...
```

### Junior-Engineer Pitfalls
- **Seconds vs milliseconds:** Redis ZSET scores in `beaconing_detector.go` are **Unix seconds** (`float64(time.Now().Unix())`). Always confirm score units from the writer before running `ZREMRANGEBYSCORE`!
- Keep `sanitize_csv_cell` applied *after* converting values to strings and avoid corrupting legitimate negative integers only when clearly numeric? No — standard OWASP guidance prefixes `'` on all untrusted string cells starting with `=+-@\t\r`.

### Acceptance Criteria
- [ ] `GDPRPurge` runs automatically in Management API lifespan and preserves live Unix-second `beacon:*` records.
- [ ] `return_visitor:*`, `beacon:suspects`, `webhooks:dlq`, and `ja4proxy:dc:*:sync:out` are bounded; `sync:out` disabled when `sync.enabled: false`.
- [ ] `SensitiveFieldRedactor` is wired into both `ja4pd` and `ja4-tap`, defaults ON, redacts `error` strings + `"dst_ip"`/`"host"`/`"remote_addr"`, and supports HMAC IP/SNI pseudonymization.
- [ ] Vector QRadar uses TLS TCP/6514, CEF/LEEF escapes delimiters, Interlink uses `.message`, VRL avoids panicking `parse_json!`, and CSV exports neutralize formulas.

### Out of Scope
- Migrating `events:connection` to external encrypted blob storage.

---

## Files to Modify

| File | Sub-Phase | Action |
| :--- | :--- | :--- |
| `management/api/routes/compliance.py` | `883a`, `883c` | Complete DSAR `XDEL`/18+ keys/HMAC tombstones; purge config alignment |
| `docs/reference/REDIS_SCHEMA.md` | `883a` | Document HMAC erasure tombstone format & key inventory |
| `management/tests/test_dsar_complete_erasure.py` | `883a` | Create full DSAR erasure & IPv6 canonicalization tests |
| `internal/backup/restore.go` | `883b` | Lock isolation, fail-closed `LRange`, composite tombstone filter, TTL decay |
| `internal/backup/classify.go` | `883b` | Classify composite PII structures |
| `internal/backup/defaults.go` | `883b` | Volatile/persistent defaults |
| `internal/fingerprint/canonicalip.go` | `883b` | Unmap `::ffff:` for tombstone matching |
| `internal/backup/restore_gdpr_test.go` | `883b` | Create restore lock, tombstone, and TTL decay tests |
| `management/compliance/purge.py` | `883c` | Fix seconds cutoff, `return_visitor:*`, DLQ/sync trimming |
| `management/api/main.py` | `883c` | Schedule `GDPRPurge` in lifespan |
| `internal/server/server.go` | `883c` | Gate `sync:out` on `sync.enabled`, wire redactor |
| `internal/security/beaconing_detector.go` | `883c` | Set bounded TTL on `beacon:suspects` |
| `internal/logging/redactor.go` | `883c` | Default-ON, `error` values, extra keys, HMAC pseudonymizer |
| `internal/server/pipeline_helpers.go` | `883c` | Wire `NewSensitiveFieldRedactor` into `NewLogger` |
| `cmd/ja4-tap/main.go` | `883c` | Wire `NewSensitiveFieldRedactor` |
| `config/integrations/vector-interlink.yaml` | `883c` | Fix `.cef` -> `.message`, escaping, fallible `parse_json` |
| `config/integrations/vector-qradar-leef.yaml` | `883c` | TLS TCP/6514, LEEF escaping, fallible `parse_json` |
| `config/integrations/vector-splunk-hec.yaml` | `883c` | Safe fallible `parse_json` |
| `management/compliance/pack_builder.py` | `883c` | CSV formula neutralization |
| `management/api/routes/audit.py` | `883c` | CSV formula neutralization |
