package sync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/redis"
)

func newSyncTestRedis(t *testing.T) (*redis.Client, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, _ := net.SplitHostPort(mr.Addr())
	var port int
	for i := 0; i < len(portStr); i++ {
		port = port*10 + int(portStr[i]-'0')
	}
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	rc := redis.New(redis.Config{Host: host, Port: port, Timeout: time.Second}, log)
	return rc, mr
}

// TestSyncAgent_InboundDoesNotEcho ensures processInbound uses *Raw writers so
// inbound remote events never echo back onto the outbound sync stream
// (Phase 879d, [STATE-03]).
func TestSyncAgent_InboundDoesNotEcho(t *testing.T) {
	rc, mr := newSyncTestRedis(t)
	defer mr.Close()
	defer rc.Close()

	stream := "ja4proxy:dc:dc-a:sync:out"
	rc.EnableSync(stream)

	cfg := config.DefaultConfig()
	cfg.Sync.DCID = "dc-a"
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	agent := NewSyncAgent(cfg, rc, logrus.NewEntry(log))

	agent.processInbound(SyncEvent{
		Op:       "set",
		Key:      "ban:198.51.100.5",
		Value:    "1",
		OriginDC: "dc-b",
		OriginTS: time.Now().UnixMilli(),
		TTLMS:    60000,
	})

	if v, err := mr.Get("ban:198.51.100.5"); err != nil || v != "1" {
		t.Fatalf("expected ban:198.51.100.5=1, got %q err=%v", v, err)
	}
	xlen, err := rc.Raw().XLen(context.Background(), stream).Result()
	if err != nil {
		t.Fatal(err)
	}
	if xlen != 0 {
		t.Fatalf("inbound event echoed onto outbound sync stream: XLEN=%d, want 0", xlen)
	}
}

// TestSyncAgent_RejectsSelfOriginStaleTSTamperedTTLAndTestZSet verifies all
// Phase 879d [STATE-03] validation guards.
func TestSyncAgent_RejectsSelfOriginStaleTSTamperedTTLAndTestZSet(t *testing.T) {
	rc, mr := newSyncTestRedis(t)
	defer mr.Close()
	defer rc.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Sync.DCID = "dc-a"
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	agent := NewSyncAgent(cfg, rc, logrus.NewEntry(log))
	agent.privKey = priv
	agent.pubKey = pub

	// 1. Self-origin dropped.
	selfEv := SyncEvent{Op: "set", Key: "ban:1.2.3.4", Value: "1", OriginDC: "dc-a", OriginTS: time.Now().UnixMilli(), TTLMS: 1000}
	agent.signEvent(&selfEv)
	if agent.verifyInboundEvent(selfEv, "dc-a") {
		t.Error("expected self-origin event to be rejected")
	}

	// 2. Stale OriginTS (>5m old) dropped.
	staleEv := SyncEvent{Op: "set", Key: "ban:1.2.3.4", Value: "1", OriginDC: "dc-b", OriginTS: time.Now().Add(-10 * time.Minute).UnixMilli(), TTLMS: 1000}
	agent.signEvent(&staleEv)
	if agent.verifyInboundEvent(staleEv, "dc-b") {
		t.Error("expected stale (>5m) OriginTS event to be rejected")
	}

	// 3. Tampered TTLMS rejected by signature verification.
	ttlEv := SyncEvent{Op: "set", Key: "ban:1.2.3.4", Value: "1", OriginDC: "dc-b", OriginTS: time.Now().UnixMilli(), TTLMS: 60000}
	agent.signEvent(&ttlEv)
	ttlEv.TTLMS = 0 // strip expiry!
	if agent.verifyInboundEvent(ttlEv, "dc-b") {
		t.Error("expected tampered TTLMS to fail Ed25519 signature verification")
	}

	// 4. Negative TTLMS rejected.
	negEv := SyncEvent{Op: "set", Key: "ban:1.2.3.4", Value: "1", OriginDC: "dc-b", OriginTS: time.Now().UnixMilli(), TTLMS: -5}
	agent.signEvent(&negEv)
	if agent.verifyInboundEvent(negEv, "dc-b") {
		t.Error("expected negative TTLMS to be rejected")
	}

	// 5. test-zset rejected by processInbound.
	agent.processInbound(SyncEvent{Op: "zadd", Key: "test-zset", Value: "1:evil", OriginDC: "dc-b", OriginTS: time.Now().UnixMilli()})
	if mr.Exists("test-zset") {
		t.Error("test-zset backdoor must be rejected")
	}
}

// TestSyncAgent_DrainsPendingPELOnStartup ensures malformed/unacked messages
// in PEL "0" are processed and XACKed (Phase 879d, [STATE-03]).
func TestSyncAgent_DrainsPendingPELOnStartup(t *testing.T) {
	rc, mr := newSyncTestRedis(t)
	defer mr.Close()
	defer rc.Close()

	ctx := context.Background()
	stream := "ja4proxy:dc:dc-a:sync:out"
	group := "sync-peer-test"
	consumer := "agent-dc-a"
	if err := rc.XGroupCreateMkStream(ctx, stream, group, "0"); err != nil {
		t.Fatal(err)
	}
	// Seed a malformed entry lacking op/key so PEL drain can ACK it cleanly without network peer.
	if err := rc.Raw().XAdd(ctx, &goredis.XAddArgs{Stream: stream, Values: map[string]any{"bad": "1"}}).Err(); err != nil {
		t.Fatal(err)
	}
	// Read into PEL without XACK.
	if _, err := rc.XReadGroup(ctx, &goredis.XReadGroupArgs{Group: group, Consumer: consumer, Streams: []string{stream, ">"}, Count: 1}); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Sync.DCID = "dc-a"
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	agent := NewSyncAgent(cfg, rc, logrus.NewEntry(log))
	agent.ctx = ctx

	agent.handlePendingMessages("127.0.0.1:0", stream, group, consumer)
	pending, err := rc.Raw().XPending(ctx, stream, group).Result()
	if err != nil {
		t.Fatal(err)
	}
	if pending.Count != 0 {
		t.Fatalf("expected PEL count 0 after drain, got %d", pending.Count)
	}
}

// TestSyncAgent_LoadIntegrityKeyPermissions tests 0644 failure and 0600 success.
func TestSyncAgent_LoadIntegrityKeyPermissions(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(priv)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "integrity.key")
	if err := os.WriteFile(keyPath, []byte(encoded), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Sync.IntegrityKeyFile = keyPath
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})
	agent := NewSyncAgent(cfg, nil, logrus.NewEntry(log))
	if err := agent.loadIntegrityKeys(); err == nil {
		t.Fatal("expected overly permissive 0644 integrity key to be rejected")
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := agent.loadIntegrityKeys(); err != nil {
		t.Fatalf("expected 0600 integrity key to load cleanly: %v", err)
	}
}
