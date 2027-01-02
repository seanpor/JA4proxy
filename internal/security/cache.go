// Copyright (c) 2026 JA4proxy Authors. All rights reserved.
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file.

package security

import (
	"sync"
	"sync/atomic"
	"time"
)

// DecisionCache is the in-process per-connection decision cache. Per ADR-003
// ("Asymmetric Decision-Cache TTLs — ALLOW Long, BLOCK Short") it caches
// per-client allow/block decisions so the full signal pipeline is not re-run on
// every connection from a recently-seen client, with asymmetric TTLs:
//
//   - ALLOW decisions are cached with a long TTL (a client judged legitimate
//     stays fast and unblocked without re-scoring).
//   - Every other action (block/ban/tarpit/rate_limit/flag) is cached with a
//     short TTL so a mistaken or stale block self-heals fast and a lifted ban
//     takes effect almost immediately.
//
// JA4PROXY-2026-0087 (phase-515): the key MUST identify the client, not just
// the TLS fingerprint. A JA4 is shared by every client running the same TLS
// stack (all Chrome-N users, all curl, all Go net/http clients); keying on JA4
// alone caused an IP-derived block to be served to every other client sharing
// that JA4 (false positive: real browsers blocked) and an allow warmed by one
// client to let an attacker with the same ClientHello bypass all per-IP
// controls (false negative). Callers MUST build the key with decisionCacheKey.
type DecisionCache struct {
	mu       sync.RWMutex
	data     map[policyCacheKey]cacheEntry
	limit    int
	allowTTL time.Duration
	blockTTL time.Duration
	// epoch fences stale async workers (phase-875c). Every reload that changes
	// a decision-relevant surface calls Clear, which bumps this under the same
	// lock hold; a worker that captured an old snapshot cannot cache its result
	// afterwards because SetIfEpoch rejects the stale epoch.
	epoch atomic.Uint64
	// now is injectable for deterministic tests; defaults to time.Now.
	now func() time.Time
}

type cacheEntry struct {
	res       *PipelineResult
	expiresAt time.Time
}

// Default TTLs when config supplies none. Phase 878d ([SEC-03]) lowers the
// enrichment-backed allow cache TTL from 30m to 5m while live bans,
// blocklists, SNI, rate-limit, and beaconing checks run on every connection.
const (
	defaultAllowTTL = 5 * time.Minute
	defaultBlockTTL = 30 * time.Second
)

// NewDecisionCache creates a decision cache. A non-positive limit falls back to
// 10000; non-positive TTLs fall back to the ADR-003 defaults (ALLOW 30m,
// BLOCK 30s) so a misconfiguration can never disable expiry entirely.
func NewDecisionCache(limit int, allowTTL, blockTTL time.Duration) *DecisionCache {
	if limit <= 0 {
		limit = 10000
	}
	if allowTTL <= 0 {
		allowTTL = defaultAllowTTL
	}
	if blockTTL <= 0 {
		blockTTL = defaultBlockTTL
	}
	return &DecisionCache{
		data:     make(map[policyCacheKey]cacheEntry),
		limit:    limit,
		allowTTL: allowTTL,
		blockTTL: blockTTL,
		now:      time.Now,
	}
}

// Get returns the cached decision for key, or (nil, false) on a miss. An entry
// whose TTL has elapsed is treated as a miss and removed (expiry-on-read).
//
// Phase 875c: the returned *PipelineResult is a shallow COPY of the stored
// entry, never the shared pointer. Callers stamp res.Dial (and overlay fresh
// shadow telemetry) on the copy without racing writers that hold the entry.
func (c *DecisionCache) Get(key policyCacheKey) (*PipelineResult, bool) {
	if key == (policyCacheKey{}) {
		return nil, false
	}
	now := c.now()
	c.mu.RLock()
	e, ok := c.data[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if !now.Before(e.expiresAt) {
		// Expired — drop under write lock.
		c.mu.Lock()
		if cur, still := c.data[key]; still && !now.Before(cur.expiresAt) {
			delete(c.data, key)
		}
		c.mu.Unlock()
		return nil, false
	}
	cp := *e.res
	return &cp, true
}

// Set stores a decision under key. The TTL is chosen from res.Action: "allow"
// uses the long ALLOW TTL; every other action uses the short BLOCK TTL
// (ADR-003). Empty keys and nil results are ignored.
func (c *DecisionCache) Set(key policyCacheKey, res *PipelineResult) {
	if key == (policyCacheKey{}) || res == nil {
		return
	}
	ttl := c.blockTTL
	if res.Action == "allow" {
		ttl = c.allowTTL
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.data) >= c.limit {
		c.evictLocked(now)
	}
	c.data[key] = cacheEntry{res: res, expiresAt: now.Add(ttl)}
}

// evictLocked bounds the map. It first drops any already-expired entries (free
// wins that also protect against unbounded growth of short-lived block
// entries), and if that did not free enough it trims a fraction of the
// remaining entries. Caller must hold the write lock.
func (c *DecisionCache) evictLocked(now time.Time) {
	freed := 0
	for k, e := range c.data {
		if !now.Before(e.expiresAt) {
			delete(c.data, k)
			freed++
		}
	}
	if len(c.data) < c.limit {
		return
	}
	// Still at/over the limit after expiry sweep — trim ~10% of live entries.
	trim := c.limit / 10
	if trim <= 0 {
		trim = 1
	}
	for k := range c.data {
		if trim <= 0 {
			break
		}
		delete(c.data, k)
		trim--
	}
}

// SetTTLs updates the ALLOW/BLOCK TTLs in place (used on hot config reload).
// Non-positive values are ignored so a partial config never disables expiry.
func (c *DecisionCache) SetTTLs(allowTTL, blockTTL time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if allowTTL > 0 {
		c.allowTTL = allowTTL
	}
	if blockTTL > 0 {
		c.blockTTL = blockTTL
	}
}

// DeleteByIP removes every cached entry belonging to ip across all epochs and
// policy tags (Phase 878d, [SEC-03]). Returns the number of entries deleted.
func (c *DecisionCache) DeleteByIP(ip string) int {
	if ip == "" {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	deleted := 0
	for k := range c.data {
		if k.IP == ip {
			delete(c.data, k)
			deleted++
		}
	}
	return deleted
}

// Epoch returns the current cache epoch.
func (c *DecisionCache) Epoch() uint64 { return c.epoch.Load() }

// Clear wipes all entries, atomically bumps the epoch, and returns the new
// epoch. The wipe and the bump happen under one lock hold, so a concurrent
// SetIfEpoch(oldEpoch) either lands before the bump (entry survives — it was
// computed under the old config and is fenced from future hits by the epoch
// in its key) or fails afterwards.
func (c *DecisionCache) Clear() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = make(map[policyCacheKey]cacheEntry, len(c.data))
	c.epoch.Add(1)
	return c.epoch.Load()
}

// SetIfEpoch stores res only when the cache epoch still equals epoch — the
// stale-worker fence. A worker that captured snapshot epoch E cannot cache a
// result computed under a config the pipeline has since replaced. Returns
// whether the write landed.
func (c *DecisionCache) SetIfEpoch(key policyCacheKey, res *PipelineResult, epoch uint64) bool {
	if key == (policyCacheKey{}) || res == nil {
		return false
	}
	// Fast reject without taking the lock.
	if c.epoch.Load() != epoch {
		return false
	}
	ttl := c.blockTTL
	if res.Action == "allow" {
		ttl = c.allowTTL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Authoritative re-check under the write lock: the epoch may have advanced
	// between the load and the lock acquisition.
	if c.epoch.Load() != epoch {
		return false
	}
	if len(c.data) >= c.limit {
		c.evictLocked(c.now())
	}
	c.data[key] = cacheEntry{res: res, expiresAt: c.now().Add(ttl)}
	return true
}

// policyCacheKey is the epoch+policy-fenced composite cache key (phase-875c).
//
//   - Epoch fences stale async workers and post-reload readers: an entry
//     written under a replaced config can never be served again.
//   - Tag separates policy-matched entries from non-matched ones, so a
//     policy-allow entry for (IP, JA4) never collides with a scored entry for
//     the same (IP, JA4) — a rule whose action changes on reload invalidates
//     every entry implicitly via Epoch.
//   - IP + JA4 preserve per-client granularity (JA4PROXY-2026-0087).
//
// The struct is value-typed so building a key is allocation-free: the string
// fields are reused from the connection/context, never concatenated.
type policyCacheKey struct {
	Epoch uint64
	Tag   uint64
	IP    string
	JA4   string
}

// decisionCacheKey builds the legacy (epoch-0, tag-0) composite per-client
// cache key. It combines the client IP and the JA4 so that neither a shared
// JA4 (many clients, one fingerprint) nor a shared NAT egress IP (one address,
// many fingerprints) causes one client's decision to be served to another.
// JA4PROXY-2026-0087. Phase 875c: returns policyCacheKey — the 2-arg call
// shape is preserved, and pipelines that have never reloaded (epoch 0, no
// policy tag) hit entries written with this key.
func decisionCacheKey(clientIP, ja4 string) policyCacheKey {
	return policyCacheKey{IP: clientIP, JA4: ja4}
}
