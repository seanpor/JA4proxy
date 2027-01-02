package backup

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

// erasureLogKey is the GDPR Right-to-Erasure audit list written by
// scripts/gdpr_delete.py (LPUSH, last 1000). Each entry is JSON
// {timestamp, ip, dry_run, ...}. The restore reads it to build the tombstone set.
const erasureLogKey = "management:gdpr_erasure_log"

// policyAuditKey records every policy change; a restore is a big one.
const policyAuditKey = "management:policy_audit"

// RestoreOptions controls a restore run. The zero value is the safe default:
// allow-state only, no clobber, write for real.
type RestoreOptions struct {
	Passphrase    string
	IncludeBlocks bool   // also restore block-state (bans, blacklists, dial)
	Force         bool   // FLUSHDB a non-empty target before restoring
	DryRun        bool   // report only; write nothing
	TombstoneFile string // host-mounted file of IPs that must never be resurrected
	Actor         string // who ran the restore (for the audit trail)
	ProxyVersion  string // current build, for the config-divergence warning
	ConfigHash    string // current config hash, for the config-divergence warning
}

// RestoreResult summarises a completed restore.
type RestoreResult struct {
	SourcePath    string
	Restored      int
	SkippedBlocks int
	SkippedErased int
	DryRun        bool
	StartedAt     time.Time
	FinishedAt    time.Time
}

// Duration returns the wall-clock restore duration.
func (r *RestoreResult) Duration() time.Duration { return r.FinishedAt.Sub(r.StartedAt) }

// RestoreMetrics is the engine's view of the restore Prometheus series.
type RestoreMetrics interface {
	SetRunning(running bool)
	IncOperation(success bool)
	ObserveDuration(d time.Duration)
	IncSkipped(reason string)
}

// NopRestoreMetrics records nothing.
type NopRestoreMetrics struct{}

func (NopRestoreMetrics) SetRunning(bool)               {}
func (NopRestoreMetrics) IncOperation(bool)             {}
func (NopRestoreMetrics) ObserveDuration(time.Duration) {}
func (NopRestoreMetrics) IncSkipped(string)             {}

// tombstones holds canonical plaintext IPs (legacy / file) and peppered
// HMAC-SHA256 digests (Phase 883a/883b) that must never be resurrected.
type tombstones struct {
	ips    map[string]struct{}
	hmacs  map[string]struct{}
	pepper []byte
}

func (t tombstones) erased(canonIP string) bool {
	if _, ok := t.ips[canonIP]; ok {
		return true
	}
	if len(t.hmacs) > 0 && len(t.pepper) > 0 {
		mac := hmac.New(sha256.New, t.pepper)
		mac.Write([]byte(canonIP))
		if _, ok := t.hmacs[hex.EncodeToString(mac.Sum(nil))]; ok {
			return true
		}
	}
	return false
}

func loadErasurePepper() []byte {
	if v := strings.TrimSpace(os.Getenv("GDPR_ERASURE_PEPPER")); v != "" {
		return []byte(v)
	}
	if p := strings.TrimSpace(os.Getenv("GDPR_ERASURE_PEPPER_FILE")); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return []byte(s)
			}
		}
	}
	return nil
}

// Restore loads a 315a artifact back into Redis with the safety guard-rails:
// allow-state by default (block-state only with IncludeBlocks), never resurrects
// a GDPR-erased subject, integrity-verified, audited, locked. A failure is
// fail-safe (logs, counts failure, releases the lock, returns an error).
func (e *Engine) Restore(ctx context.Context, artifactPath string, opts RestoreOptions, m RestoreMetrics) (res *RestoreResult, err error) {
	if m == nil {
		m = NopRestoreMetrics{}
	}
	if opts.Passphrase == "" {
		return nil, errors.New("restore: decryption passphrase is required")
	}

	// 1. Decrypt + verify + unpack BEFORE touching Redis (D3: fail closed).
	raw, err := os.ReadFile(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("restore: reading artifact: %w", err)
	}
	gz, err := DecryptPayload(raw, opts.Passphrase)
	if err != nil {
		return nil, err // wrong key / tampered / truncated — already fail-closed
	}
	body, err := gunzipBytes(gz)
	if err != nil {
		return nil, err
	}
	var snap snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return nil, fmt.Errorf("restore: parsing snapshot: %w", err)
	}

	// 2. Schema downgrade-block: refuse a backup newer than this binary understands.
	if snap.Manifest.SchemaVersion > schemaVersion {
		return nil, fmt.Errorf("restore: artifact schema v%d is newer than supported v%d — upgrade ja4proxy", snap.Manifest.SchemaVersion, schemaVersion)
	}

	// 3. Config-divergence: WARN only (restore is a deliberate manual op).
	if opts.ConfigHash != "" && snap.Manifest.ConfigHash != "" && opts.ConfigHash != snap.Manifest.ConfigHash {
		e.log.WithFields(map[string]interface{}{
			"backup_config_hash": snap.Manifest.ConfigHash,
			"active_config_hash": opts.ConfigHash,
		}).Warn("restore: active config differs from the backup's — proceeding")
	}

	// 4. Lock (D7) — abort if a backup or another restore holds it.
	ok, lerr := e.rdb.SetNX(ctx, lockKey, e.now().UTC().Format(time.RFC3339), lockTTL).Result()
	if lerr != nil {
		return nil, fmt.Errorf("restore: acquiring lock: %w", lerr)
	}
	if !ok {
		return nil, errors.New("restore: another backup/restore is in progress (lock held)")
	}
	defer func() { _ = e.rdb.Del(context.Background(), lockKey).Err() }()

	m.SetRunning(true)
	defer m.SetRunning(false)
	started := e.now()
	defer func() {
		if err != nil {
			m.IncOperation(false)
		}
	}()

	// 5. Build the tombstone set — READ THE LIVE ERASURE LOG NOW, before any
	//    --force FLUSHDB would destroy it (D9), merged with the --tombstone-file.
	tomb, err := e.loadTombstones(ctx, opts.TombstoneFile, snap.Manifest.CreatedAt)
	if err != nil {
		return nil, err
	}

	// 6. Refuse to clobber a populated target without --force (D4). DBSize includes
	//    the operation_lock we hold (step 4), so >1 means real pre-existing data.
	if !opts.DryRun && !opts.Force {
		n, derr := e.rdb.DBSize(ctx).Result()
		if derr != nil {
			return nil, fmt.Errorf("restore: checking target size: %w", derr)
		}
		if n > 1 {
			return nil, fmt.Errorf("restore: target Redis is not empty (%d keys) — use --force to flush and replace", n-1)
		}
	}

	// 7. On --force (and never on --dry-run), delete all keys EXCEPT lockKey
	//    via SCAN+UNLINK/DEL so the distributed restore lock is never dropped
	//    mid-restore (Phase 883b, [PRIV-02]).
		// In hot-path force wipe, preserve both lockKey and erasureLogKey so
		// concurrent restores stay blocked and prior GDPR tombstones survive.
		if opts.Force && !opts.DryRun {
			var cursor uint64
			for {
				keys, next, serr := e.rdb.Scan(ctx, cursor, "*", 500).Result()
				if serr != nil {
					return nil, fmt.Errorf("restore: scanning target for --force wipe: %w", serr)
				}
				delKeys := make([]string, 0, len(keys))
				for _, k := range keys {
					if k != lockKey && k != erasureLogKey {
						delKeys = append(delKeys, k)
					}
				}
				if len(delKeys) > 0 {
					if derr := e.rdb.Del(ctx, delKeys...).Err(); derr != nil {
						return nil, fmt.Errorf("restore: clearing target keys: %w", derr)
					}
				}
				cursor = next
				if cursor == 0 {
					break
				}
			}
		}

	// 8. Restore entries, gated + tombstoned + TTL-decayed, paced in batches.
	res = &RestoreResult{SourcePath: artifactPath, DryRun: opts.DryRun, StartedAt: started}
	for i := 0; i < len(snap.Entries); i += e.cfg.BatchSize {
		end := i + e.cfg.BatchSize
		if end > len(snap.Entries) {
			end = len(snap.Entries)
		}
		if rerr := e.restoreBatch(ctx, snap.Entries[i:end], opts, tomb, snap.Manifest.CreatedAt, m, res); rerr != nil {
			return nil, rerr
		}
		if e.cfg.BatchDelay > 0 && end < len(snap.Entries) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(e.cfg.BatchDelay):
			}
		}
	}

	// 9. Audit (unless dry-run): policy_audit + backup:last_restore / restored_from.
	if !opts.DryRun {
		if aerr := e.writeRestoreAudit(ctx, res, opts); aerr != nil {
			e.log.WithError(aerr).Warn("restore: writing audit trail failed (restore itself succeeded)")
		}
	}

	res.FinishedAt = e.now()
	m.IncOperation(true)
	m.ObserveDuration(res.FinishedAt.Sub(started))
	e.log.WithFields(map[string]interface{}{
		"restored":       res.Restored,
		"skipped_blocks": res.SkippedBlocks,
		"skipped_erased": res.SkippedErased,
		"dry_run":        res.DryRun,
	}).Info("restore: completed")
	return res, nil
}

// restoreBatch classifies, gates, tombstone-filters, and decays TTLs for one batch.
func (e *Engine) restoreBatch(ctx context.Context, entries []Entry, opts RestoreOptions, tomb tombstones, backupCreatedAt time.Time, m RestoreMetrics, res *RestoreResult) error {
	elapsed := e.now().Sub(backupCreatedAt)
	if elapsed < 0 {
		elapsed = 0
	}
	for _, ent := range entries {
		// Block-state is gated behind --include-blocks (D1) — never re-block by default.
		if ClassifyKey(ent.Key) == ClassBlock && !opts.IncludeBlocks {
			res.SkippedBlocks++
			m.IncSkipped("block_gated")
			continue
		}
		// Never resurrect a GDPR-erased subject (D2 + Phase 883b composite guard).
		if ip, isSubject := SubjectIP(ent.Key); isSubject && tomb.erased(ip) {
			res.SkippedErased++
			m.IncSkipped("erased")
			continue
		}
		// Composite structures (events:connection, beacon:suspects, offense:subnet:*)
		// cannot be restored verbatim when erasure tombstones exist since we cannot
		// safely omit individual erased subjects from opaque Redis DUMP bytes.
		if len(tomb.ips)+len(tomb.hmacs) > 0 &&
			(ent.Key == "events:connection" || ent.Key == "beacon:suspects" || strings.HasPrefix(ent.Key, "offense:subnet:")) {
			res.SkippedErased++
			m.IncSkipped("erased_composite")
			continue
		}
		// Phase 883b ([PRIV-02]): never restore expired/zero/missing volatile keys
		// as immortal (ttl=0), and subtract archive age from remaining TTLs.
		if ent.TTLMillis == 0 || ent.TTLMillis == -2 {
			m.IncSkipped("expired")
			continue
		}
		ttl := time.Duration(0) // -1 = intentionally persistent key
		if ent.TTLMillis > 0 {
			rem := time.Duration(ent.TTLMillis)*time.Millisecond - elapsed
			if rem <= 0 {
				m.IncSkipped("expired")
				continue
			}
			ttl = rem
		}
		if opts.DryRun {
			res.Restored++ // would-restore count
			continue
		}
		if err := e.rdb.RestoreReplace(ctx, ent.Key, ttl, string(ent.Payload)).Err(); err != nil {
			return fmt.Errorf("restore: RESTORE %q: %w", ent.Key, err)
		}
		res.Restored++
	}
	return nil
}

// loadTombstones builds the set of IPs and peppered HMAC digests that must not
// be resurrected. Fails closed on Redis LRange errors (Phase 883b, [PRIV-02]).
func (e *Engine) loadTombstones(ctx context.Context, file string, backupCreatedAt time.Time) (tombstones, error) {
	t := tombstones{
		ips:    make(map[string]struct{}),
		hmacs:  make(map[string]struct{}),
		pepper: loadErasurePepper(),
	}

	entries, err := e.rdb.LRange(ctx, erasureLogKey, 0, -1).Result()
	if err != nil && !errors.Is(err, goredis.Nil) {
		return t, fmt.Errorf("restore: reading erasure log %s failed (fail closed): %w", erasureLogKey, err)
	}
	for _, raw := range entries {
		var rec struct {
			IP        string `json:"ip"`
			HMAC      string `json:"hmac"`
			Timestamp string `json:"timestamp"`
			TS        int64  `json:"ts"`
			DryRun    bool   `json:"dry_run"`
		}
		if json.Unmarshal([]byte(raw), &rec) != nil || rec.DryRun || (rec.IP == "" && rec.HMAC == "") {
			continue
		}
		// Inclusive second-granularity comparison closes same-second race windows
		// between backup snapshot (sub-second timestamp) and DSAR erasure (whole second).
		cutoff := backupCreatedAt.Truncate(time.Second)
		if rec.TS > 0 {
			if time.Unix(rec.TS, 0).Before(cutoff) {
				continue
			}
		} else if ts, perr := time.Parse(time.RFC3339, rec.Timestamp); perr == nil {
			if ts.Before(cutoff) {
				continue
			}
		}
		if rec.HMAC != "" {
			t.hmacs[strings.ToLower(rec.HMAC)] = struct{}{}
		}
		if rec.IP != "" {
			if canon, ok := canonicalIP(rec.IP); ok {
				t.ips[canon] = struct{}{}
			}
		}
	}

	// Tombstone file — every listed IP is skipped unconditionally.
	if file != "" {
		f, ferr := os.Open(file)
		if ferr != nil {
			return t, fmt.Errorf("restore: opening tombstone file: %w", ferr)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			// Allow "<ip>" or "<ip> <anything>"; take the first field.
			if sp := strings.IndexAny(line, " \t"); sp >= 0 {
				line = line[:sp]
			}
			if canon, ok := canonicalIP(line); ok {
				t.ips[canon] = struct{}{}
			} else {
				e.log.WithField("line", line).Warn("restore: ignoring non-IP line in tombstone file")
			}
		}
		if serr := sc.Err(); serr != nil {
			return t, fmt.Errorf("restore: reading tombstone file: %w", serr)
		}
	}
	if len(t.hmacs) > 0 && len(t.pepper) == 0 {
		return t, errors.New("restore: erasure log contains HMAC tombstones but GDPR_ERASURE_PEPPER is not configured (fail closed)")
	}
	return t, nil
}

// writeRestoreAudit records the restore in management:policy_audit and the
// backup:last_restore / backup:restored_from keys (REDIS_SCHEMA).
func (e *Engine) writeRestoreAudit(ctx context.Context, res *RestoreResult, opts RestoreOptions) error {
	now := e.now().UTC()
	actor := opts.Actor
	if actor == "" {
		actor = "ja4p restore"
	}
	auditEntry, _ := json.Marshal(map[string]interface{}{
		"timestamp":      now.Format(time.RFC3339),
		"action_type":    "backup.restored",
		"actor_id":       actor,
		"source":         res.SourcePath,
		"restored":       res.Restored,
		"skipped_blocks": res.SkippedBlocks,
		"skipped_erased": res.SkippedErased,
		"include_blocks": opts.IncludeBlocks,
	})
	pipe := e.rdb.Pipeline()
	pipe.LPush(ctx, policyAuditKey, string(auditEntry))
	pipe.LTrim(ctx, policyAuditKey, 0, 999)
	pipe.Set(ctx, "backup:last_restore", now.Format(time.RFC3339), 0)
	restoredFrom, _ := json.Marshal(map[string]interface{}{
		"filename":    res.SourcePath,
		"restored_at": now.Format(time.RFC3339),
		"keys_count":  res.Restored,
		"actor":       actor,
	})
	pipe.Set(ctx, "backup:restored_from", string(restoredFrom), 0)
	_, err := pipe.Exec(ctx)
	return err
}

// canonicalIP parses s as an IP and returns its canonical string form.
func canonicalIP(s string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return addr.Unmap().String(), true
}
