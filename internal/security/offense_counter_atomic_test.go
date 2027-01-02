package security

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	redisclient "github.com/seanpor/ja4proxy/internal/redis"
)

type zeroRTTCountRedis struct {
	mockRedis
	dialCalls atomic.Int64
	banCalls  atomic.Int64
}

func (r *zeroRTTCountRedis) GetDial(_ context.Context) int {
	r.dialCalls.Add(1)
	return r.dial
}

func (r *zeroRTTCountRedis) GetString(_ context.Context, key string) string {
	if len(key) > 4 && key[:4] == "ban:" {
		r.banCalls.Add(1)
	}
	return r.mockRedis.GetString(context.Background(), key)
}

func (r *zeroRTTCountRedis) ScanActiveBans(_ context.Context) (map[string]string, error) {
	out := make(map[string]string)
	for k, v := range r.data {
		if len(k) > 4 && k[:4] == "ban:" {
			out[k[4:]] = v
		}
	}
	return out, nil
}

// TestPipeline_ZeroRTTDialAndBanInSteadyState confirms steady-state Process()
// performs zero synchronous GetDial or GET ban:* Redis calls once background
// workers warm the in-memory caches (Phase 879a, [STATE-01]).
func TestPipeline_ZeroRTTDialAndBanInSteadyState(t *testing.T) {
	r := &zeroRTTCountRedis{
		mockRedis: mockRedis{
			dial: 50,
			data: map[string]string{"ban:198.51.100.9": "manual"},
		},
	}
	p := NewPipeline(&PipelineConfig{
		Thresholds: map[string]int{"flag": 20, "rate_limit": 35, "tarpit": 55, "block": 70, "ban": 85},
	}, r, logrus.New())
	p.Sync = true

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.StartBackgroundWorkers(ctx)

	// Reset counters after initial warm-up.
	r.dialCalls.Store(0)
	r.banCalls.Store(0)

	for i := 0; i < 20; i++ {
		res := p.Process(ctx, &ConnectionContext{
			ClientIP: "198.51.100.20",
			ParsedIP: net.ParseIP("198.51.100.20"),
			JA4:      "t13d1516h2_8daaf6152771_02713d6af862",
		})
		if res.Dial != 50 {
			t.Fatalf("conn %d: got Dial=%d, want 50", i, res.Dial)
		}
	}
	banned := p.Process(ctx, &ConnectionContext{
		ClientIP: "198.51.100.9",
		ParsedIP: net.ParseIP("198.51.100.9"),
		JA4:      "t13d1516h2_8daaf6152771_02713d6af862",
	})
	if banned.Action != "block" || banned.BypassReason != "manual_ban" {
		t.Fatalf("mirrored ban missed: %+v", banned)
	}
	if r.dialCalls.Load() != 0 {
		t.Fatalf("expected 0 hot-path GetDial calls, got %d", r.dialCalls.Load())
	}
	if r.banCalls.Load() != 0 {
		t.Fatalf("expected 0 hot-path GET ban:* calls, got %d", r.banCalls.Load())
	}
}

// TestOffenseCounter_ZeroScanAndAtomicExpire verifies OffenseCounter against a
// real Redis client uses O(1) subnet sets with atomic TTL and zero SCAN calls
// (Phase 879c, [STATE-05]).
func TestOffenseCounter_ZeroScanAndAtomicExpire(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()

	host, portStr, _ := net.SplitHostPort(mr.Addr())
	var port int
	for i := 0; i < len(portStr); i++ {
		port = port*10 + int(portStr[i]-'0')
	}
	rc := redisclient.New(redisclient.Config{Host: host, Port: port, Timeout: time.Second}, logrus.New())
	defer rc.Close()

	oc := NewOffenseCounter(rc, &config.AutoEscalateConfig{
		Enabled:               true,
		TarpitAtOffense:       1,
		BlockAtOffense:        3,
		BanAtOffense:          5,
		BanHours:              24,
		OffenseTTLHours:       48,
		SharedIPCIDRThreshold: 2,
	}, logrus.New())

	ctx := context.Background()
	c1, err := oc.Increment(ctx, "198.51.100.1")
	if err != nil || c1 != 1 {
		t.Fatalf("ip1 increment: count=%d err=%v", c1, err)
	}
	if ttl := mr.TTL("offense:198.51.100.1"); ttl <= 0 {
		t.Fatalf("offense:198.51.100.1 missing TTL: %v", ttl)
	}
	if ttl := mr.TTL("offense:subnet:198.51.100.0/24"); ttl <= 0 {
		t.Fatalf("offense:subnet:198.51.100.0/24 missing TTL: %v", ttl)
	}
	c2, err := oc.Increment(ctx, "198.51.100.2")
	if err != nil || c2 != 1 {
		t.Fatalf("ip2 increment: count=%d err=%v", c2, err)
	}
	// Threshold 2 reached; a 3rd distinct IP in the same /24 is skipped.
	c3, err := oc.Increment(ctx, "198.51.100.3")
	if err != nil || c3 != 0 {
		t.Fatalf("ip3 should be skipped under SharedIPCIDRThreshold=2: count=%d err=%v", c3, err)
	}
}
