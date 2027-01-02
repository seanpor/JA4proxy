package backup

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
	"github.com/sirupsen/logrus"
)

func TestRestoreForce_PreservesLock(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	ctx := context.Background()
	eng := New(rdb, Config{
		Dir:         t.TempDir(),
		KeyPrefixes: DefaultKeyPrefixes,
		Passphrase:  "test-passphrase-12345",
		BatchSize:   10,
	}, logrus.New(), nil)
	res, err := eng.Backup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	path := res.Path
	mr.Set("stale_key", "val")

	// Assert that --force wipe never calls FLUSHDB/FLUSHALL and keeps lockKey
	// held while deleting stale_key (defer Del(lockKey) only runs on exit).
	var sawLockDelete, sawStaleDelete bool
	rdb.AddHook(&delInspectHook{onCmd: func(cmd goredis.Cmder) {
		name := cmd.Name()
		if name == "flushdb" || name == "flushall" {
			sawLockDelete = true
		}
		if name == "del" || name == "unlink" {
			for _, arg := range cmd.Args()[1:] {
				if arg == "stale_key" {
					sawStaleDelete = true
					if !mr.Exists(lockKey) {
						sawLockDelete = true
					}
				}
				if arg == lockKey && mr.Exists("stale_key") {
					sawLockDelete = true
				}
			}
		}
	}})
	if _, err := eng.Restore(ctx, path, RestoreOptions{Passphrase: "test-passphrase-12345", Force: true}, nil); err != nil {
		t.Fatalf("Restore --force failed: %v", err)
	}
	if !sawStaleDelete {
		t.Fatal("expected --force wipe to delete stale_key")
	}
	if sawLockDelete {
		t.Fatal("Restore --force attempted to FLUSHDB or drop lockKey before wipe completed")
	}
	if mr.Exists("stale_key") {
		t.Fatal("stale_key was not wiped by --force restore")
	}
}

type delInspectHook struct {
	onCmd func(goredis.Cmder)
}

func (h *delInspectHook) DialHook(next goredis.DialHook) goredis.DialHook { return next }
func (h *delInspectHook) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		if h.onCmd != nil {
			h.onCmd(cmd)
		}
		return next(ctx, cmd)
	}
}
func (h *delInspectHook) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return next
}

func TestRestore_FailsClosedOnTombstoneReadError(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	eng := New(rdb, Config{BatchSize: 10}, logrus.New(), nil)
	// Put a wrong type on erasureLogKey so LRange returns WRONGTYPE.
	mr.Set(erasureLogKey, "not-a-list")
	if _, err := eng.loadTombstones(context.Background(), "", time.Now().Add(-time.Hour)); err == nil {
		t.Fatal("expected loadTombstones to fail closed on Redis LRange error")
	}
	_ = rdb.Close()
}

func TestRestore_FiltersHMACTombstonesInCompositeSetsAndStreams(t *testing.T) {
	t.Setenv("GDPR_ERASURE_PEPPER", "unit-test-pepper")
	mr := miniredis.RunT(t)
	rdb := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	mac := hmac.New(sha256.New, []byte("unit-test-pepper"))
	mac.Write([]byte("203.0.113.5"))
	digest := hex.EncodeToString(mac.Sum(nil))
	now := time.Now().UTC()
	rec, _ := json.Marshal(map[string]any{"hmac": digest, "ts": now.Unix()})
	mr.Lpush(erasureLogKey, string(rec))

	eng := New(rdb, Config{BatchSize: 10}, logrus.New(), nil)
	tomb, err := eng.loadTombstones(context.Background(), "", now)
	if err != nil {
		t.Fatal(err)
	}
	if !tomb.erased("203.0.113.5") {
		t.Fatal("expected HMAC tombstone to match canonical IP 203.0.113.5")
	}
	if ip, ok := SubjectIP("return_visitor:::ffff:203.0.113.5"); !ok || !tomb.erased(ip) {
		t.Fatalf("expected ::ffff:203.0.113.5 to match tombstone, got ip=%q ok=%v", ip, ok)
	}
	res := &RestoreResult{}
	if err := eng.restoreBatch(context.Background(), []Entry{
		{Key: "beacon:suspects", TTLMillis: -1, Payload: []byte("dummy")},
		{Key: "events:connection", TTLMillis: -1, Payload: []byte("dummy")},
	}, RestoreOptions{DryRun: true}, tomb, now, NopRestoreMetrics{}, res); err != nil {
		t.Fatal(err)
	}
	if res.SkippedErased != 2 {
		t.Fatalf("expected 2 composite entries skipped, got %d", res.SkippedErased)
	}
}

func TestRestore_DecaysTTLsAndSkipsExpiredVolatileKeys(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	eng := New(rdb, Config{BatchSize: 10}, logrus.New(), nil)
	createdAt := time.Now().Add(-120 * time.Second)
	res := &RestoreResult{}
	if err := eng.restoreBatch(context.Background(), []Entry{
		{Key: "expired_key", TTLMillis: 60000},
		{Key: "zero_volatile", TTLMillis: 0},
		{Key: "neg2_volatile", TTLMillis: -2},
		{Key: "still_alive", TTLMillis: 300000},
	}, RestoreOptions{DryRun: true}, tombstones{}, createdAt, NopRestoreMetrics{}, res); err != nil {
		t.Fatal(err)
	}
	if res.Restored != 1 {
		t.Fatalf("expected only 1 surviving key restored, got %d", res.Restored)
	}
}
