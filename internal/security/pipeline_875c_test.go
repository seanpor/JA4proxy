package security

// Phase 875c — pipeline integration regressions: epoch-fenced decision cache,
// workItem stale-worker fencing, Step 6 fresh-telemetry overlay, policy-allow
// non-bypass of ban:{ip}, bypass_tls_enforcer in Sync and Async modes, and
// cache invalidation on policy/enforcer/feed changes (PHASE_875.md :335-338).

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/yl2chen/cidranger"
)

// lockedRedis is a concurrency-safe wrapper around mockRedis for the -race
// stress test: only GetString/SetString touch the mutable data map.
type lockedRedis struct {
	mockRedis
	mu sync.Mutex
}

func (r *lockedRedis) GetString(ctx context.Context, key string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mockRedis.GetString(ctx, key)
}

func (r *lockedRedis) SetString(ctx context.Context, key, value string, ttl int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mockRedis.SetString(ctx, key, value, ttl)
}

// TestWorkItem_StaleWorkerResurrectionRejected pins the epoch fence: a work
// item queued before a Clear() (reload / GeoIP swap / feed swap) must NOT be
// able to cache its verdict afterwards — the stale-ALLOW resurrection vector
// from PHASE_875.md :337.
func TestWorkItem_StaleWorkerResurrectionRejected(t *testing.T) {
	p := newAsyncTestPipeline(t) // Sync=false; workers deliberately NOT started
	ctx := context.Background()

	conn := &ConnectionContext{
		ClientIP: "203.0.113.50", ParsedIP: net.ParseIP("203.0.113.50"),
		JA4: scoredJA4,
	}
	res := p.Process(ctx, conn)
	if !res.Deferred {
		t.Fatalf("expected the async stub, got %+v", res)
	}

	// The item sits in the queue while a reload wipes the cache.
	item := <-p.workChan
	oldEpoch := item.snap.cacheEpoch
	newEpoch := p.cache.Clear()
	if newEpoch <= oldEpoch {
		t.Fatalf("Clear() must bump the epoch: %d -> %d", oldEpoch, newEpoch)
	}

	// The worker now scores the stale item. Its SetIfEpoch must be rejected.
	p.scoreWorkItem(ctx, item)

	key := decisionCacheKey(conn.ClientIP, conn.JA4)
	key.Tag = conn.policyMatchTag
	if _, ok := p.cache.Get(key); ok {
		t.Fatal("stale worker resurrected a verdict after Clear() — SetIfEpoch fence broken")
	}
	p.cache.mu.RLock()
	n := len(p.cache.data)
	p.cache.mu.RUnlock()
	if n != 0 {
		t.Fatalf("stale worker wrote %d entries under a superseded epoch", n)
	}

	// A fresh write at the new epoch still lands.
	key.Epoch = newEpoch
	if !p.cache.SetIfEpoch(key, &PipelineResult{Action: "block", Score: 100}, newEpoch) {
		t.Fatal("SetIfEpoch must accept writes at the current epoch")
	}
}

// TestStep6_CacheHitOverlaysFreshTelemetry pins PHASE_875.md :259-260: a cache
// hit reuses the cached decision but overlays THIS connection's fresh Step
// 5b/5c telemetry (no stale replay across SNIs), refreshes Dial on the copy,
// and never mutates the shared cached entry.
func TestStep6_CacheHitOverlaysFreshTelemetry(t *testing.T) {
	cp := policyConfig([]config.PolicyRuleConfig{
		{Name: "flag-bot", Action: "flag", Score: 40, Match: config.PolicyMatchYAML{JA4Prefix: policyStringList{"t13d"}}},
	})
	p := newPolicyPipeline(t, cp, 75)
	p.cfg.FlagTLS12 = true
	p.tlsEnforcer = NewTLSEnforcer(buildTLSEnforcerConfig(p.cfg), p.log)
	p.snapshot.Store(p.newSnapshotLocked(p.cfg))

	const ja4 = "t13doverlay123"
	key := decisionCacheKey("10.0.0.1", ja4)
	key.Tag = policyMatchTag("pipeline", "", false)
	stale := &PipelineResult{
		Action: "allow", Score: 5, Dial: 0,
		Signals: []RiskSignal{
			{Name: "policy:old-sni-rule", Score: 99, Reason: "matched sni=first.example"},
			{Name: "tls_version", Score: 40, Reason: "stale TLS 1.0 from another connection"},
			{Name: "asn_datacenter", Score: 15},
		},
	}
	p.cache.Set(key, stale)

	conn := policyTestConn()
	conn.JA4 = ja4
	conn.SNI = "second.example" // different SNI, same composite key
	conn.SNIValid = true
	conn.TLSVersion = 0x0303 // TLS 1.2 → fresh tls_12 signal under FlagTLS12
	res := p.Process(context.Background(), conn)

	// The cached decision is reused…
	if res.Action != "allow" || res.Score != 5 {
		t.Fatalf("cache hit must reuse the cached decision, got %+v", res)
	}
	// …with the dial refreshed on the copy (the old shared-pointer stamp was
	// a data race).
	if res.Dial != 75 {
		t.Fatalf("cache hit must refresh Dial on the copy: got %d, want 75", res.Dial)
	}

	var foundFlag, foundTLS12, foundASN bool
	for _, s := range res.Signals {
		switch s.Name {
		case "policy:old-sni-rule":
			t.Fatalf("stale policy telemetry replayed across SNIs: %+v", s)
		case "tls_version":
			t.Fatalf("stale TLS telemetry replayed: %+v", s)
		case "policy:flag-bot":
			foundFlag = true
		case "tls_12":
			foundTLS12 = true
		case "asn_datacenter":
			foundASN = true
		}
	}
	if !foundFlag || !foundTLS12 {
		t.Fatalf("fresh 5b/5c telemetry missing from overlay: flag=%v tls12=%v signals=%+v",
			foundFlag, foundTLS12, res.Signals)
	}
	if !foundASN {
		t.Fatal("non-5b/5c cached signals must be preserved by the overlay")
	}

	// The stored entry itself must be untouched (copy-on-read + copy-on-write).
	p.cache.mu.RLock()
	entry, ok := p.cache.data[key]
	p.cache.mu.RUnlock()
	if !ok {
		t.Fatal("cached entry vanished")
	}
	if entry.res.Dial != 0 || len(entry.res.Signals) != 3 || entry.res.Signals[0].Name != "policy:old-sni-rule" {
		t.Fatalf("cache hit mutated the shared cached entry: %+v", entry.res)
	}
}

// TestPolicyAllow_PostAllowBanNotBypassed pins PHASE_875.md :261/:267: a
// policy allow is never cached, and a ban:{ip} written AFTER the allow still
// blocks the very next connection — Step 7 always beats allow.
func TestPolicyAllow_PostAllowBanNotBypassed(t *testing.T) {
	cp := policyConfig([]config.PolicyRuleConfig{
		{Name: "allow-trusted", Action: "allow", Match: config.PolicyMatchYAML{CIDR: policyStringList{"10.0.0.0/8"}}},
	})
	p := newPolicyPipeline(t, cp, 0)
	ctx := context.Background()

	conn := policyTestConn()
	conn.JA4 = "postallow123"
	res := p.Process(ctx, conn)
	if res.Action != "allow" || res.BypassReason != "policy:allow-trusted" || !res.Bypassed {
		t.Fatalf("expected policy allow fast path, got %+v", res)
	}

	// Operator bans the IP after the allow verdict.
	p.redis.SetString(ctx, "ban:"+conn.ClientIP, "operator ban: abuse", 60)

	conn2 := policyTestConn()
	conn2.JA4 = conn.JA4
	res2 := p.Process(ctx, conn2)
	if res2.Action != "block" || res2.BypassReason != "manual_ban" {
		t.Fatalf("post-allow ban must block the next connection, got %+v", res2)
	}

	// Neither the allow nor the policy-allow connection's ban block may be
	// cached (policyAction == "allow" fences every cache write).
	p.cache.mu.RLock()
	n := len(p.cache.data)
	p.cache.mu.RUnlock()
	if n != 0 {
		t.Fatalf("policy-allow connections must never populate the cache, got %d entries", n)
	}
}

// TestBypassTLSEnforcer_AsyncMode pins bypass_tls_enforcer on the async path:
// an allow rule short-circuits synchronously, a pipeline rule queues work whose
// scored result carries NO enforcer signals (the worker consumes the stash and
// never re-evaluates), and a non-matching connection still hard-blocks at 5c.
func TestBypassTLSEnforcer_AsyncMode(t *testing.T) {
	cp := policyConfig([]config.PolicyRuleConfig{
		{Name: "by-allow", Action: "allow", BypassTLSEnforcer: true, Match: config.PolicyMatchYAML{SNI: policyStringList{"bypass"}}},
		{Name: "by-pipe", Action: "pipeline", BypassTLSEnforcer: true, Match: config.PolicyMatchYAML{SNI: policyStringList{"pipe"}}},
	})
	p := newPolicyPipeline(t, cp, 0)
	p.Sync = false
	p.cfg.TLSVersionBypassEnabled = true
	p.cfg.BlockTLS10 = true
	p.tlsEnforcer = NewTLSEnforcer(buildTLSEnforcerConfig(p.cfg), p.log)
	p.snapshot.Store(p.newSnapshotLocked(p.cfg))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.StartBackgroundWorkers(ctx)

	// Case A: bypass + allow → immediate synchronous allow, no enforcer block.
	connA := policyTestConn()
	connA.SNI = "bypass"
	connA.SNIValid = true
	connA.JA4 = "t13dbyallow123"
	connA.TLSVersion = 0x0301 // TLS 1.0 — would hard-block without the bypass
	resA := p.Process(ctx, connA)
	if resA.Action != "allow" || resA.BypassReason != "policy:by-allow" || resA.Deferred {
		t.Fatalf("bypass allow must short-circuit synchronously, got %+v", resA)
	}

	// Case B: bypass + pipeline → queued; the scored result has no tls_version
	// signal because Step 5c was skipped and the worker never re-evaluates.
	scored := make(chan *PipelineResult, 1)
	p.OnScored = func(_ *ConnectionContext, r *PipelineResult) {
		select {
		case scored <- r:
		default:
		}
	}
	connB := policyTestConn()
	connB.SNI = "pipe"
	connB.SNIValid = true
	connB.JA4 = "t13dbypipe123"
	connB.TLSVersion = 0x0301
	resB := p.Process(ctx, connB)
	if !resB.Deferred {
		t.Fatalf("bypass pipeline verdict must queue scoring, got %+v", resB)
	}
	select {
	case r := <-scored:
		for _, s := range r.Signals {
			if s.Name == "tls_version" || s.Name == "tls_12" || s.Name == "weak_cipher" {
				t.Fatalf("bypassed enforcer must not produce signals in the worker: %+v", s)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnScored never fired for the bypassed pipeline connection")
	}

	// Case C: no matching rule → no bypass → TLS 1.0 hard-blocks at 5c even
	// in async mode (never fails open to the queue).
	connC := policyTestConn()
	connC.SNI = "other"
	connC.SNIValid = true
	connC.JA4 = "t13dnobypass123"
	connC.TLSVersion = 0x0301
	resC := p.Process(ctx, connC)
	if resC.Action != "block" || resC.BypassReason != "tls_enforcement" {
		t.Fatalf("control: TLS 1.0 without bypass must hard-block, got %+v", resC)
	}
}

// TestReplaceConfig_CacheInvalidation pins PHASE_875.md :284: a policy or TLS
// enforcer content change wipes the cache and bumps the epoch; an unchanged
// reload keeps the warm cache.
func TestReplaceConfig_CacheInvalidation(t *testing.T) {
	p := newTestPipeline(0)
	key := decisionCacheKey("1.2.3.4", "warmja4")
	p.cache.Set(key, &PipelineResult{Action: "block", Score: 100})
	epoch0 := p.cache.Epoch()

	// Identical config → hashes unchanged → cache preserved.
	same := *p.cfg
	p.ReplaceConfig(&same)
	if p.cache.Epoch() != epoch0 {
		t.Fatal("unchanged reload must not bump the cache epoch")
	}
	if _, ok := p.cache.Get(key); !ok {
		t.Fatal("unchanged reload must keep warm cache entries")
	}

	// Policy content change → clear + epoch bump.
	changed := *p.cfg
	changed.ConnectionPolicy = *policyConfig([]config.PolicyRuleConfig{
		{Name: "new-rule", Action: "block", Match: config.PolicyMatchYAML{JA4: policyStringList{"warmja4"}}},
	})
	p.ReplaceConfig(&changed)
	if p.cache.Epoch() <= epoch0 {
		t.Fatal("policy change must bump the cache epoch")
	}
	if _, ok := p.cache.Get(key); ok {
		t.Fatal("policy change must wipe stale cached verdicts")
	}
	if p.policyEngine == nil {
		t.Fatal("ReplaceConfig must store the rebuilt policy engine")
	}

	// TLS enforcer content change → clear + epoch bump.
	epoch1 := p.cache.Epoch()
	p.cache.Set(key, &PipelineResult{Action: "block", Score: 100})
	tlsChanged := changed
	tlsChanged.BlockTLS10 = true
	p.ReplaceConfig(&tlsChanged)
	if p.cache.Epoch() <= epoch1 {
		t.Fatal("TLS enforcer change must bump the cache epoch")
	}
	if _, ok := p.cache.Get(key); ok {
		t.Fatal("TLS enforcer change must wipe stale cached verdicts")
	}
}

// TestFeedSwap_ClearsCacheEpoch pins the FeedDownloader.ReplaceFeed hook: a
// successful feed swap wipes cached verdicts and bumps the epoch so stale
// workers cannot resurrect pre-swap decisions.
func TestFeedSwap_ClearsCacheEpoch(t *testing.T) {
	feedPath := writeTempBlocklist(t, "1.2.3.0/24\n")
	cfg := &PipelineConfig{
		BlocklistFeeds: []BlocklistFeedConfig{{
			Name: "spamhaus_test", Enabled: true, Path: feedPath,
			IsBypass: true, Action: "block",
		}},
	}
	p := NewPipeline(cfg, &mockRedis{dial: 0}, nil)

	key := decisionCacheKey("9.9.9.9", "feedja4")
	p.cache.Set(key, &PipelineResult{Action: "allow"})
	epoch0 := p.cache.Epoch()

	if !p.blocklists.ReplaceFeed("spamhaus_test", cidranger.NewPCTrieRanger()) {
		t.Fatal("ReplaceFeed failed")
	}
	if p.cache.Epoch() <= epoch0 {
		t.Fatal("feed swap must bump the cache epoch")
	}
	if _, ok := p.cache.Get(key); ok {
		t.Fatal("feed swap must wipe cached verdicts computed against the old trie")
	}
}

// TestConcurrent_ProcessReloadUpdateSets_875c hammers the pipeline from
// multiple goroutines — Process (async, dial 0), UpdateSets/UpdateDynamicCIDRs,
// ReplaceConfig and ClearDecisionCache — under `go test -race`. It pins the
// acceptance criterion that Evaluate and the cache are immune to concurrent
// reloads and saturation (PHASE_875.md :336, :347).
func TestConcurrent_ProcessReloadUpdateSets_875c(t *testing.T) {
	rc := &lockedRedis{mockRedis: mockRedis{dial: 0}}
	p := NewPipeline(&PipelineConfig{Thresholds: map[string]int{}}, rc, nil)
	p.Sync = false

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.StartBackgroundWorkers(ctx)

	var wg sync.WaitGroup
	// Connection flood: distinct IPs, shared JA4, dial 0 (monitor mode).
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 150; j++ {
				ip := fmt.Sprintf("10.0.%d.%d", i, j%256)
				p.Process(ctx, &ConnectionContext{
					ClientIP: ip, ParsedIP: net.ParseIP(ip), JA4: scoredJA4,
				})
			}
		}(i)
	}
	// List updater.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 100; j++ {
			p.UpdateSets(map[string]bool{}, map[string]bool{})
			p.UpdateJA4XSets(map[string]bool{}, map[string]bool{})
			p.UpdateDynamicCIDRs([]string{"10.9.0.0/16"})
		}
	}()
	// Reloader: fresh config each round (never read p.cfg unlocked), plus
	// explicit cache clears interleaved with scoring.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 20; j++ {
			p.ReplaceConfig(&PipelineConfig{Thresholds: map[string]int{}})
			p.ClearDecisionCache()
		}
	}()
	wg.Wait()
	cancel()
}
