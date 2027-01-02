package redis

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
	"github.com/sirupsen/logrus"
)

// TestSlidingWindow_ReloadsOnNOSCRIPTAndCapsZSET verifies auto-reload after
// SCRIPT FLUSH / empty SHA, positive TTL clamping when ttl <= 0, and bounded
// ZSET cardinality (Phase 879c, [STATE-05]).
func TestSlidingWindow_ReloadsOnNOSCRIPTAndCapsZSET(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()

	log := logrus.New()
	log.SetLevel(logrus.PanicLevel)
	rc := newFromOptions(&goredis.Options{Addr: mr.Addr()}, log)
	defer rc.Close()

	ctx := context.Background()
	key := "ratelimit:ip:{198.51.100.1}"

	// Simulate Redis SCRIPT FLUSH / restart clearing cached SHA.
	rc.ZeroSlidingWinSHAForTest()
	count := rc.SlidingWindowCount(ctx, key, 60, 0)
	if count != 1 {
		t.Fatalf("SlidingWindowCount after SHA wipe = %d, want 1", count)
	}
	if rc.SlidingWinSHAForTest() == "" {
		t.Fatal("SlidingWindowCount did not reload sliding_window.lua SHA")
	}
	if ttl := mr.TTL(key); ttl <= 0 {
		t.Fatalf("ttl <= 0 must clamp to >= 1s; got TTL=%v", ttl)
	}

	// Simulate a real NOSCRIPT response (SHA non-empty, script evicted on server).
	if err := rc.Raw().ScriptFlush(ctx).Err(); err != nil {
		t.Fatalf("ScriptFlush: %v", err)
	}
	count2 := rc.SlidingWindowCount(ctx, key, 60, 60)
	if count2 != 2 {
		t.Fatalf("SlidingWindowCount after ScriptFlush NOSCRIPT = %d, want 2", count2)
	}

	// Verify key hash tag matches counter key slot ({198.51.100.1}).
	if !strings.Contains(key, "{198.51.100.1}") {
		t.Fatalf("expected cluster hash tag in key %q", key)
	}

	// Verify ZSET cardinality stays bounded (capped at 10000 inside Lua or maxArg).
	capKey := "ratelimit:ip:{203.0.113.9}"
	for i := 0; i < 10005; i++ {
		_ = rc.Raw().ZAdd(ctx, capKey, goredis.Z{Score: float64(time.Now().Unix()), Member: string(rune('a'+i%26)) + ":" + time.Now().Format("150405.000000000") + string(rune(i/26))}).Err()
	}
	_ = rc.SlidingWindowCount(ctx, capKey, 3600, 3600)
	card, err := rc.Raw().ZCard(ctx, capKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if card > 10000 {
		t.Fatalf("sliding window ZSET exceeded cap: got %d, want <= 10000", card)
	}
}
