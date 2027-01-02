package security

import (
	"context"
	"net"
	"testing"
	"time"
)

// countingRedis wraps mockRedis to record sliding-window calls and ZAdd calls
// for Phase 878d cache-ordering tests.
type countingRedis struct {
	mockRedis
	dial            int
	slidingCalls    int
	slidingCountMap map[string]int
	zaddCalls       map[string]int
}

func newCountingRedis(dial int) *countingRedis {
	return &countingRedis{
		mockRedis:       mockRedis{data: make(map[string]string)},
		dial:            dial,
		slidingCountMap: make(map[string]int),
		zaddCalls:       make(map[string]int),
	}
}

func (r *countingRedis) GetDial(ctx context.Context) int { return r.dial }

func (r *countingRedis) SlidingWindowCount(ctx context.Context, key string, window float64, ttl int) int {
	r.slidingCalls++
	r.slidingCountMap[key]++
	return r.slidingCountMap[key]
}

func (r *countingRedis) ZAdd(ctx context.Context, key string, score float64, member string) {
	r.zaddCalls[key]++
}

func (r *countingRedis) ZRangeScores(ctx context.Context, key string, start, stop int64) []float64 {
	return nil
}

// TestDecisionCache_LiveBanOverridesWarmAllow ensures ban:{ip} runs strictly
// before DecisionCache.Get so a warm allow never bypasses an operator ban
// (Phase 878d, [SEC-03]).
func TestDecisionCache_LiveBanOverridesWarmAllow(t *testing.T) {
	r := newCountingRedis(100)
	p := NewPipeline(&PipelineConfig{
		Thresholds: map[string]int{"flag": 20, "rate_limit": 35, "tarpit": 55, "block": 70, "ban": 85},
	}, r, nil)
	p.Sync = true
	ctx := context.Background()

	conn := &ConnectionContext{
		ClientIP: "198.51.100.10",
		ParsedIP: net.ParseIP("198.51.100.10"),
		JA4:      "t13d1516h2_8daaf6152771_02713d6af862",
		SNI:      "good.example.com",
	}
	res1 := p.Process(ctx, conn)
	if res1.Action != "allow" {
		t.Fatalf("conn #1 expected allow, got %+v", res1)
	}
	// Seed cache explicitly so cache hit path is definitely exercised.
	key := decisionCacheKey(conn.ClientIP, conn.JA4)
	key.Epoch = p.snapshot.Load().cacheEpoch
	key.Tag = conn.policyMatchTag
	p.cache.Set(key, &PipelineResult{Action: "allow", Score: 0})

	// Now operator bans the IP.
	r.SetString(ctx, "ban:"+conn.ClientIP, "manual", 3600)

	res2 := p.Process(ctx, conn)
	if res2.Action != "block" || res2.BypassReason != "manual_ban" {
		t.Fatalf("warm cache bypassed live ban:{ip}: got %+v, want block/manual_ban", res2)
	}

	// Verify DeleteByIP removes all cached entries for this IP.
	if deleted := p.InvalidateDecisionCacheForIP(conn.ClientIP); deleted == 0 {
		t.Error("expected InvalidateDecisionCacheForIP to delete at least 1 entry")
	}
}

// TestDecisionCache_SNIRotationStillScored verifies changing SNI on the same
// cached (IP, JA4) still runs SNIAnalyzer and updates score/action (Phase 878d).
func TestDecisionCache_SNIRotationStillScored(t *testing.T) {
	r := newCountingRedis(100)
	p := NewPipeline(&PipelineConfig{
		Thresholds:          map[string]int{"flag": 20, "rate_limit": 35, "tarpit": 55, "block": 70, "ban": 85},
		IPLiteralSNIEnabled: true,
		IPLiteralSNIScore:   25,
		MaliciousSNIEnabled: true,
		MaliciousSNIScore:   100,
	}, r, nil)
	p.Sync = true
	ctx := context.Background()

	conn1 := &ConnectionContext{
		ClientIP: "198.51.100.11",
		ParsedIP: net.ParseIP("198.51.100.11"),
		JA4:      "t13d1516h2_8daaf6152771_02713d6af862",
		SNI:      "good.example.com",
	}
	res1 := p.Process(ctx, conn1)
	if res1.Action != "allow" {
		t.Fatalf("conn #1 expected allow, got %+v", res1)
	}
	// Warm DecisionCache explicitly as async worker would.
	key := decisionCacheKey(conn1.ClientIP, conn1.JA4)
	key.Epoch = p.snapshot.Load().cacheEpoch
	key.Tag = conn1.policyMatchTag
	p.cache.Set(key, &PipelineResult{Action: "allow", Score: 0})

	conn2 := &ConnectionContext{
		ClientIP: "198.51.100.11",
		ParsedIP: net.ParseIP("198.51.100.11"),
		JA4:      "t13d1516h2_8daaf6152771_02713d6af862",
		SNI:      "evil\x00.example.com",
	}
	res2 := p.Process(ctx, conn2)
	var sawMalicious bool
	for _, s := range res2.Signals {
		if s.Name == "malicious_sni" {
			sawMalicious = true
		}
	}
	if !sawMalicious || res2.Score < 100 || res2.Action == "allow" {
		t.Fatalf("SNI rotation bypassed SNIAnalyzer on warm cache: %+v", res2)
	}
}

// TestDecisionCache_BeaconingAndRateLimiterStillRunOnWarmCache ensures every
// connection on a warm (IP, JA4) cache entry still invokes RateLimiter and
// records beaconing timestamps (Phase 878d).
func TestDecisionCache_BeaconingAndRateLimiterStillRunOnWarmCache(t *testing.T) {
	r := newCountingRedis(100)
	p := NewPipeline(&PipelineConfig{
		Thresholds:         map[string]int{"flag": 20, "rate_limit": 35, "tarpit": 55, "block": 70, "ban": 85},
		RateLimiterEnabled: true,
		RateLimiterByIP: StrategyConfig{
			Enabled: true, Suspicious: 3, Block: 5, Ban: 20, Window: 1.0, TTL: 60,
		},
		BeaconingEnabled:         true,
		BeaconingScoreCap:        35,
		BeaconingMinObservations: 8,
		BeaconingShortWindowSec:  3600,
		BeaconingLongWindowSec:   86400,
	}, r, nil)
	p.Sync = true
	ctx := context.Background()

	conn := &ConnectionContext{
		ClientIP: "198.51.100.12",
		ParsedIP: net.ParseIP("198.51.100.12"),
		JA4:      "t13d1516h2_8daaf6152771_02713d6af862",
		SNI:      "good.example.com",
	}
	// Warm the cache explicitly after conn 1.
	_ = p.Process(ctx, conn)
	key := decisionCacheKey(conn.ClientIP, conn.JA4)
	key.Epoch = p.snapshot.Load().cacheEpoch
	key.Tag = conn.policyMatchTag
	p.cache.Set(key, &PipelineResult{Action: "allow", Score: 0})

	for i := 0; i < 9; i++ {
		_ = p.Process(ctx, conn)
	}
	if r.slidingCalls < 10 {
		t.Fatalf("RateLimiter skipped on warm cache hits: got %d calls, want >= 10", r.slidingCalls)
	}
	beaconKey := "beacon:" + conn.ClientIP + ":" + conn.JA4
	if r.zaddCalls[beaconKey] < 10 {
		t.Fatalf("BeaconingDetector skipped recording on warm cache hits: got %d zadds, want >= 10", r.zaddCalls[beaconKey])
	}
	if defaultAllowTTL > 5*time.Minute {
		t.Errorf("defaultAllowTTL = %v, want <= 5m", defaultAllowTTL)
	}
}
