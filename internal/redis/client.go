package redis

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	goredis "github.com/redis/go-redis/v9"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/metrics"
)

// observeOp records a Redis operation outcome to the SLO counter (phase-63).
// Pass "ok" or "error" as result.
func observeOp(command, result string) {
	metrics.RedisOperationsTotal.WithLabelValues(command, result).Inc()
}

// Client wraps go-redis and exposes the operations used by the pipeline.
// All methods fail open: errors are logged and a safe zero value is returned.
type Client struct {
	rdb              *goredis.Client
	log              *logrus.Logger
	scriptMu         sync.RWMutex // protects slidingWinSHA (phase-201c)
	slidingWinSHA    string       // EVALSHA hash for sliding_window.lua
	syncStream       string       // Redis Stream for cross-DC sync
	integrityKeyFile string       // path to HMAC secret
	onResult         atomic.Pointer[func(error)]
	circuitAllow     atomic.Pointer[func() bool]
}

// SetCircuitGate registers a callback checked before optional hot-path Redis
// operations so an open circuit breaker short-circuits immediately.
func (c *Client) SetCircuitGate(fn func() bool) {
	if fn == nil {
		c.circuitAllow.Store(nil)
		return
	}
	c.circuitAllow.Store(&fn)
}

func (c *Client) circuitAllowed() bool {
	fnPtr := c.circuitAllow.Load()
	if fnPtr == nil || *fnPtr == nil {
		return true
	}
	return (*fnPtr)()
}

// SetResultObserver registers a callback notified after Redis operations.
// Errors are transport/timeout/server failures only; goredis.Nil (miss) is
// reported as nil (healthy Redis) so misses never trip the circuit breaker
// (Phase 879a, [STATE-01]).
func (c *Client) SetResultObserver(fn func(error)) {
	if fn == nil {
		c.onResult.Store(nil)
		return
	}
	c.onResult.Store(&fn)
}

func (c *Client) notifyResult(err error) {
	fnPtr := c.onResult.Load()
	if fnPtr == nil || *fnPtr == nil {
		return
	}
	if errors.Is(err, goredis.Nil) {
		err = nil
	} else if errors.Is(err, context.Canceled) {
		// Ignore caller cancellation (e.g., graceful drain) so shutdown never trips CB.
		return
	}
	(*fnPtr)(err)
}

func resolveIntegrityKeyFile(path string, log *logrus.Logger) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) && path == "config/integrity.key" {
		if log != nil {
			log.WithField("path", path).Warn("redis: default sync.integrity_key_file not provisioned on disk; signed-dial verification inactive until key is created")
		}
		return ""
	}
	return path
}

func hotPathTimeouts(cfgTimeout time.Duration) (dialTO, rwTO time.Duration) {
	dialTO = 100 * time.Millisecond
	rwTO = 50 * time.Millisecond
	if cfgTimeout > 0 && cfgTimeout < rwTO {
		rwTO = cfgTimeout
	}
	if cfgTimeout > 0 && cfgTimeout < dialTO {
		dialTO = cfgTimeout
	}
	return dialTO, rwTO
}

// Config holds the Redis connection parameters.
type Config struct {
	// Single node (legacy/standalone)
	Host           string
	Port           int
	UnixSocketPath string // Phase 878b: optional Unix domain socket (overrides Host:Port)

	// Sentinel (High Availability)
	MasterName string
	Sentinels  []string

	DB               int
	Password         string
	Username         string // phase-201a: Redis 6+ ACL username; "" = default user
	SSL              bool   // phase-201a: enable TLS to Redis (MinVersion 1.2)
	Timeout          time.Duration
	IntegrityKeyFile string // JA4PROXY-2026-0040: Signed Dial secret path
}

// buildStandaloneOptions builds goredis.Options for single-node mode. phase-201a / 879a.
func buildStandaloneOptions(cfg Config) *goredis.Options {
	network := "tcp"
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	if strings.TrimSpace(cfg.UnixSocketPath) != "" {
		network = "unix"
		addr = strings.TrimSpace(cfg.UnixSocketPath)
	}
	dialTO, rwTO := hotPathTimeouts(cfg.Timeout)
	opts := &goredis.Options{
		Network:      network,
		Addr:         addr,
		Username:     cfg.Username,
		Password:     cfg.Password,
		DB:           cfg.DB,
		DialTimeout:  dialTO,
		ReadTimeout:  rwTO,
		WriteTimeout: rwTO,
		// In go-redis/v9, MaxRetries: 0 means default (3 retries); -1 disables retries!
		MaxRetries: -1,
		// phase-306 (from PR #95): a larger pool with pre-warmed idle
		// connections keeps the hot path from serialising on Redis and avoids
		// cold-start dial latency under load.
		PoolSize:     100,
		MinIdleConns: 10,
	}
	if cfg.SSL {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return opts
}

// buildFailoverOptions builds goredis.FailoverOptions for Sentinel mode. phase-201a / 879a.
func buildFailoverOptions(cfg Config) *goredis.FailoverOptions {
	dialTO, rwTO := hotPathTimeouts(cfg.Timeout)
	opts := &goredis.FailoverOptions{
		MasterName:    cfg.MasterName,
		SentinelAddrs: cfg.Sentinels,
		Username:      cfg.Username,
		Password:      cfg.Password,
		DB:            cfg.DB,
		DialTimeout:   dialTO,
		ReadTimeout:   rwTO,
		WriteTimeout:  rwTO,
		// In go-redis/v9, MaxRetries: 0 means default (3 retries); -1 disables retries!
		MaxRetries: -1,
	}
	if cfg.SSL {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return opts
}

// Raw returns the underlying go-redis client for use by packages that need
// direct Redis access (e.g. webhook dispatcher). Phase 122 H-4.
func (c *Client) Raw() goredis.UniversalClient {
	return c.rdb
}

// newFromOptions is a test seam: constructs a Client from pre-built options.
func newFromOptions(opts *goredis.Options, log *logrus.Logger) *Client {
	if log == nil {
		log = logrus.New()
	}
	rdb := goredis.NewClient(opts)
	c := &Client{rdb: rdb, log: log}
	c.loadScripts()
	if opts.TLSConfig != nil {
		pingCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := rdb.Ping(pingCtx).Err(); err != nil {
			log.WithError(err).Error("redis: TLS ping failed; continuing fail-open")
		}
	}
	return c
}

// New creates a new Client and loads Lua scripts.
// Fails open: if the connection fails, the caller can still proceed with
// local-cache-only mode (all Redis ops will return zero values).
func New(cfg Config, log *logrus.Logger) *Client {
	if log == nil {
		log = logrus.New()
	}

	var rdb *goredis.Client
	if cfg.MasterName != "" {
		rdb = goredis.NewFailoverClient(buildFailoverOptions(cfg))
		log.WithFields(logrus.Fields{
			"master":    cfg.MasterName,
			"sentinels": cfg.Sentinels,
		}).Info("redis: initialized in sentinel mode")
	} else {
		rdb = goredis.NewClient(buildStandaloneOptions(cfg))
	}

	log.WithFields(logrus.Fields{
		"ssl":      cfg.SSL,
		"username": cfg.Username != "",
	}).Info("redis: dial options configured")

	c := &Client{rdb: rdb, log: log, integrityKeyFile: resolveIntegrityKeyFile(cfg.IntegrityKeyFile, log)}
	c.loadScripts()

	if cfg.SSL {
		pingCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := rdb.Ping(pingCtx).Err(); err != nil {
			log.WithError(err).Error("redis: TLS ping failed; continuing fail-open")
		}
	}
	return c
}

// EnableSync sets the Redis stream for cross-DC synchronization.
func (c *Client) EnableSync(stream string) {
	c.syncStream = stream
}

// maybeSync appends a mutation to the sync stream if sync is enabled and the key
// is not local-only.
func (c *Client) maybeSync(ctx context.Context, op, key string, value interface{}, ttl time.Duration) {
	if c.syncStream == "" {
		return
	}

	// Skip local-only keys
	if strings.HasPrefix(key, "session:") || strings.HasPrefix(key, "lifespan:") ||
		strings.HasPrefix(key, "concurrent:") || strings.HasPrefix(key, "behavioral:burst:") {
		return
	}

	// Only sync security-critical keys for now (per PHASE_88 strategy)
	if !strings.HasPrefix(key, "ban:") && !strings.HasPrefix(key, "ja4:whitelist") &&
		!strings.HasPrefix(key, "ja4:blacklist") && key != "config:dial" {
		return
	}

	fields := map[string]interface{}{
		"op":        op,
		"key":       key,
		"value":     fmt.Sprintf("%v", value),
		"origin_ts": time.Now().UnixNano() / 1e6, // ms
	}
	if ttl > 0 {
		fields["ttl_ms"] = int64(ttl / time.Millisecond)
	}

	// Hot path: XAdd is non-blocking fire-and-forget in c.XAdd()
	c.XAdd(ctx, c.syncStream, fields)
}

// loadScripts loads the sliding-window Lua script via SCRIPT LOAD.
// Stores the SHA for later EVALSHA calls. Fails open on error.
func (c *Client) loadScripts() {
	c.scriptMu.Lock()
	defer c.scriptMu.Unlock()
	c.loadScriptsLocked()
}

// loadScriptsLocked assumes the caller holds c.scriptMu.Lock().
func (c *Client) loadScriptsLocked() {
	c.loadScriptsWithCtxLocked(context.Background(), 5*time.Second)
}

// loadScriptsWithCtxLocked assumes the caller holds c.scriptMu.Lock().
func (c *Client) loadScriptsWithCtxLocked(parent context.Context, timeout time.Duration) {
	if parent.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	sha, err := c.rdb.ScriptLoad(ctx, SlidingWindowScript).Result()
	if err != nil {
		c.notifyResult(err)
		c.log.WithError(err).Warn("redis: failed to load sliding_window.lua; rate limiting unavailable")
		return
	}
	c.slidingWinSHA = sha
	c.log.WithField("sha", sha[:8]+"...").Debug("redis: sliding_window.lua loaded")
}

// Get retrieves a string value. Returns ("", nil) if key absent. Fails open.
func (c *Client) Get(ctx context.Context, key string) (string, error) {
	val, err := c.rdb.Get(ctx, key).Result()
	c.notifyResult(err)
	if err == goredis.Nil {
		observeOp("get", "ok")
		return "", nil
	}
	if err != nil {
		observeOp("get", "error")
		c.log.WithError(err).WithField("key", key).Warn("redis: GET failed")
		return "", nil // fail open
	}
	observeOp("get", "ok")
	return val, nil
}

// Set stores a string value with optional TTL and emits to the sync stream. Fails open.
func (c *Client) Set(ctx context.Context, key, value string, ttl time.Duration) {
	if err := c.SetRaw(ctx, key, value, ttl); err != nil {
		return
	}
	c.maybeSync(ctx, "set", key, value, ttl)
}

// SetRaw stores a string value without invoking maybeSync (used by SyncAgent
// inbound replication to prevent infinite echo loops, Phase 879d / [STATE-03]).
func (c *Client) SetRaw(ctx context.Context, key, value string, ttl time.Duration) error {
	err := c.rdb.Set(ctx, key, value, ttl).Err()
	c.notifyResult(err)
	if err != nil {
		observeOp("set", "error")
		c.log.WithError(err).WithField("key", key).Warn("redis: SET failed")
		return err
	}
	observeOp("set", "ok")
	return nil
}

// SIsMember checks set membership. Returns false on error (fail open).
func (c *Client) SIsMember(ctx context.Context, key string, member interface{}) bool {
	ok, err := c.rdb.SIsMember(ctx, key, member).Result()
	c.notifyResult(err)
	if err != nil {
		observeOp("sismember", "error")
		c.log.WithError(err).WithField("key", key).Warn("redis: SISMEMBER failed")
		return false
	}
	observeOp("sismember", "ok")
	return ok
}

// SMembers retrieves all members of a set. Returns nil on error (fail open).
func (c *Client) SMembers(ctx context.Context, key string) []string {
	result, err := c.SMembersErr(ctx, key)
	if err != nil {
		return nil
	}
	return result
}

// SMembersErr retrieves all members of a set and surfaces errors so callers
// like LoadSecurityLists can preserve last-known-good state (Phase 879c, [STATE-04]).
func (c *Client) SMembersErr(ctx context.Context, key string) ([]string, error) {
	result, err := c.rdb.SMembers(ctx, key).Result()
	c.notifyResult(err)
	if err != nil {
		observeOp("smembers", "error")
		c.log.WithError(err).WithField("key", key).Warn("redis: SMEMBERS failed")
		return nil, err
	}
	observeOp("smembers", "ok")
	return result, nil
}

// SAdd adds a member to a set and emits to the sync stream. Fails open.
func (c *Client) SAdd(ctx context.Context, key string, member interface{}) {
	if err := c.SAddRaw(ctx, key, member); err != nil {
		return
	}
	c.maybeSync(ctx, "sadd", key, member, 0)
}

// SAddRaw adds a member to a set without invoking maybeSync (Phase 879d).
func (c *Client) SAddRaw(ctx context.Context, key string, member interface{}) error {
	err := c.rdb.SAdd(ctx, key, member).Err()
	c.notifyResult(err)
	if err != nil {
		observeOp("sadd", "error")
		c.log.WithError(err).WithField("key", key).Warn("redis: SADD failed")
		return err
	}
	observeOp("sadd", "ok")
	return nil
}

// SRem removes a member from a set and syncs tombstones. Fails open.
func (c *Client) SRem(ctx context.Context, key string, member interface{}) {
	if err := c.SRemRaw(ctx, key, member); err != nil {
		return
	}

	// Tombstone logic for whitelists/blacklists (per PHASE_88)
	if key == "ja4:whitelist" || key == "ja4:blacklist" {
		tombstoneKey := key + ":removals"
		// Add to local removals set with 24h TTL
		if err := c.rdb.SAdd(ctx, tombstoneKey, member).Err(); err == nil {
			c.rdb.Expire(ctx, tombstoneKey, 24*time.Hour)
			// Sync the removal (the sync agent will apply it as SADD to :removals on peers)
			c.maybeSync(ctx, "sadd", tombstoneKey, member, 24*time.Hour)
		}
	} else {
		c.maybeSync(ctx, "srem", key, member, 0)
	}
}

// SRemRaw removes a member from a set without invoking maybeSync (Phase 879d).
func (c *Client) SRemRaw(ctx context.Context, key string, member interface{}) error {
	err := c.rdb.SRem(ctx, key, member).Err()
	c.notifyResult(err)
	if err != nil {
		observeOp("srem", "error")
		c.log.WithError(err).WithField("key", key).Warn("redis: SREM failed")
		return err
	}
	observeOp("srem", "ok")
	return nil
}

// ScanActiveBans scans active ban:* entries into a map[ip]value for the
// background zero-RTT ban mirror (Phase 879a, [STATE-01]).
func (c *Client) ScanActiveBans(ctx context.Context) (map[string]string, error) {
	scanCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out := make(map[string]string)
	var cursor uint64
	for {
		keys, next, err := c.rdb.Scan(scanCtx, cursor, "ban:*", 200).Result()
		if err != nil {
			c.notifyResult(err)
			return nil, err
		}
		if len(keys) > 0 {
			pipe := c.rdb.Pipeline()
			cmds := make([]*goredis.StringCmd, len(keys))
			for i, k := range keys {
				cmds[i] = pipe.Get(scanCtx, k)
			}
			_, pipeErr := pipe.Exec(scanCtx)
			if pipeErr != nil && !errors.Is(pipeErr, goredis.Nil) {
				c.notifyResult(pipeErr)
				return nil, pipeErr
			}
			for i, k := range keys {
				if val, gerr := cmds[i].Result(); gerr == nil && val != "" {
					out[strings.TrimPrefix(k, "ban:")] = val
				}
			}
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
	c.notifyResult(nil)
	return out, nil
}

// GetDial reads the config:dial key. Returns 0 on error (fail open — monitor mode).
func (c *Client) GetDial(ctx context.Context) int {
	val, err := c.rdb.Get(ctx, "config:dial").Result()
	c.notifyResult(err)
	if err == goredis.Nil {
		observeOp("get", "ok")
		return 0
	}
	if err != nil {
		observeOp("get", "error")
		c.log.WithError(err).Warn("redis: failed to read config:dial; defaulting to 0 (monitor)")
		return 0
	}
	observeOp("get", "ok")

	// JA4PROXY-2026-0040: Signed Dial (Control Plane Integrity)
	// If an integrity key is configured, verify the HMAC signature of the dial setting.
	if c.integrityKeyFile != "" {
		sig, err := c.rdb.Get(ctx, "config:dial:sig").Result()
		if err != nil {
			c.log.Warn("redis: config:dial:sig missing while integrity key is set; tampering suspected; defaulting to 0")
			return 0
		}

		// JA4PROXY-2026-0070: verify key file has restrictive permissions
		// BEFORE reading key material into memory.
		if info, err := os.Stat(c.integrityKeyFile); err == nil {
			if info.Mode().Perm()&0077 != 0 {
				c.log.WithFields(logrus.Fields{
					"path":        c.integrityKeyFile,
					"permissions": info.Mode().Perm(),
				}).Error("redis: integrity key file has overly permissive permissions (must be 0600 or 0400)")
				return 0
			}
		}

		key, err := os.ReadFile(c.integrityKeyFile)
		if err != nil {
			c.log.WithError(err).WithField("path", c.integrityKeyFile).Error("redis: failed to read integrity key file")
			return 0
		}

		mac := hmac.New(sha256.New, bytes.TrimSpace(key))
		mac.Write([]byte(val))
		expectedSig := hex.EncodeToString(mac.Sum(nil))

		// JA4PROXY-2026-0064: use constant-time comparison to prevent
		// timing side-channel on HMAC signature verification.
		if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
			// JA4PROXY-2026-0065: do NOT log expectedSig — it is the correct
			// HMAC and leaking it enables offline brute-force of the integrity key.
			c.log.WithFields(logrus.Fields{
				"val": val,
			}).Warn("redis: config:dial signature mismatch; tampering suspected; defaulting to 0 (JA4PROXY-2026-0040)")
			return 0
		}
	}

	var dial int
	if _, err := fmt.Sscanf(val, "%d", &dial); err != nil {
		c.log.WithError(err).WithField("val", val).Warn("redis: config:dial parse failed; defaulting to 0 (monitor)")
		return 0
	}
	if dial < 0 {
		return 0
	}
	if dial > 100 {
		return 100
	}
	return dial
}
func (c *Client) SlidingWindowSHA() string {
	c.scriptMu.RLock()
	defer c.scriptMu.RUnlock()
	return c.slidingWinSHA
}

// SlidingWinSHAForTest is a test-only accessor. phase-201c.
func (c *Client) SlidingWinSHAForTest() string {
	c.scriptMu.RLock()
	defer c.scriptMu.RUnlock()
	return c.slidingWinSHA
}

// ZeroSlidingWinSHAForTest is a test-only mutator. phase-201c.
func (c *Client) ZeroSlidingWinSHAForTest() {
	c.scriptMu.Lock()
	defer c.scriptMu.Unlock()
	c.slidingWinSHA = ""
}

// HealthCheck pings Redis and reloads the sliding_window.lua script if needed.
// Fail-open: errors logged, metrics set, no panic. phase-201c.
func (c *Client) HealthCheck(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := c.rdb.Ping(ctx).Err(); err != nil {
		metrics.RedisHealth.WithLabelValues("error").Set(1)
		metrics.RedisHealth.WithLabelValues("ok").Set(0)
		c.log.WithError(err).Warn("redis: health check ping failed")
		return
	}
	c.scriptMu.RLock()
	empty := c.slidingWinSHA == ""
	c.scriptMu.RUnlock()
	if empty {
		c.scriptMu.Lock()
		// Double-check under write lock to dedupe concurrent callers.
		if c.slidingWinSHA == "" {
			c.loadScriptsLocked()
			reloaded := c.slidingWinSHA != ""
			c.scriptMu.Unlock()
			if reloaded {
				metrics.RedisScriptReloadsTotal.WithLabelValues("ok").Inc()
			} else {
				metrics.RedisScriptReloadsTotal.WithLabelValues("error").Inc()
			}
		} else {
			c.scriptMu.Unlock()
		}
	}
	metrics.RedisHealth.WithLabelValues("ok").Set(1)
	metrics.RedisHealth.WithLabelValues("error").Set(0)
}

// Close shuts down the Redis connection pool.
func (c *Client) Close() error {
	return c.rdb.Close()
}

// Ping checks connectivity. Used for health checks.
func (c *Client) Ping(ctx context.Context) error {
	err := c.rdb.Ping(ctx).Err()
	if err != nil {
		observeOp("ping", "error")
	} else {
		observeOp("ping", "ok")
	}
	return err
}

// CountKeys returns the number of keys matching a glob pattern.
// Uses SCAN instead of KEYS to avoid blocking Redis on large key sets.
// Used for ban counting in health/deep endpoint. Returns 0 on error.
func (c *Client) CountKeys(ctx context.Context, pattern string) int {
	var count int
	iter := c.rdb.Scan(ctx, 0, pattern, 0).Iterator()
	for range iter.Vals(ctx) {
		count++
	}
	if err := iter.Err(); err != nil {
		observeOp("keys", "error")
		c.log.WithError(err).WithField("pattern", pattern).Warn("redis: SCAN failed")
		return 0
	}
	observeOp("keys", "ok")
	return count
}

// SlidingWindowCount executes the sliding_window.lua EVALSHA, auto-reloading
// the script once on empty SHA or NOSCRIPT (Phase 879c, [STATE-05]).
// KEYS[1]=key, KEYS[2]=key+":ctr", ARGV[1]=now, ARGV[2]=window, ARGV[3]=ttl, ARGV[4]=max_entries
// Returns 0 on error (fail open).
func (c *Client) SlidingWindowCount(ctx context.Context, key string, window float64, ttl int) int {
	if ttl < 1 {
		ttl = 1
	}
	c.scriptMu.RLock()
	sha := c.slidingWinSHA
	c.scriptMu.RUnlock()
	if sha == "" {
		if ctx.Err() != nil || !c.circuitAllowed() {
			return 0
		}
		c.scriptMu.Lock()
		if c.slidingWinSHA == "" {
			c.loadScriptsWithCtxLocked(ctx, 100*time.Millisecond)
			if c.slidingWinSHA != "" {
				metrics.RedisScriptReloadsTotal.WithLabelValues("ok").Inc()
			} else {
				metrics.RedisScriptReloadsTotal.WithLabelValues("error").Inc()
			}
		}
		sha = c.slidingWinSHA
		c.scriptMu.Unlock()
		if sha == "" {
			return 0
		}
	}
	now := float64(time.Now().UnixNano()) / 1e9
	const maxEntries = 10000
	result, err := c.rdb.EvalSha(ctx, sha,
		[]string{key, key + ":ctr"},
		now, window, ttl, maxEntries,
	).Int()
	if err != nil && strings.Contains(err.Error(), "NOSCRIPT") && ctx.Err() == nil && c.circuitAllowed() {
		c.scriptMu.Lock()
		// Double-check so N concurrent callers seeing NOSCRIPT execute only one SCRIPT LOAD.
		if c.slidingWinSHA == sha {
			c.loadScriptsWithCtxLocked(ctx, 100*time.Millisecond)
		}
		newSHA := c.slidingWinSHA
		c.scriptMu.Unlock()
		if newSHA != "" {
			metrics.RedisScriptReloadsTotal.WithLabelValues("ok").Inc()
			sha = newSHA
			result, err = c.rdb.EvalSha(ctx, sha,
				[]string{key, key + ":ctr"},
				now, window, ttl, maxEntries,
			).Int()
		} else {
			metrics.RedisScriptReloadsTotal.WithLabelValues("error").Inc()
		}
	}
	c.notifyResult(err)
	if err != nil {
		observeOp("evalsha", "error")
		c.log.WithError(err).WithField("key", key).Debug("redis: EVALSHA failed")
		return 0
	}
	observeOp("evalsha", "ok")
	return result
}

const offenseIncrLua = `
local ip_key = KEYS[1]
local subnet_key = KEYS[2]
local ip = ARGV[1]
local ttl_ms = tonumber(ARGV[2]) or 3600000
local threshold = tonumber(ARGV[3]) or 0
if ttl_ms < 1000 then ttl_ms = 1000 end
if threshold > 0 and subnet_key ~= '' then
  local already = redis.call('SISMEMBER', subnet_key, ip)
  local card = redis.call('SCARD', subnet_key)
  if already == 0 and card >= threshold then
    return {0, 1}
  end
  redis.call('SADD', subnet_key, ip)
  redis.call('PEXPIRE', subnet_key, ttl_ms)
end
local c = redis.call('INCR', ip_key)
redis.call('PEXPIRE', ip_key, ttl_ms)
return {c, 0}
`

// IncrementOffense atomically tracks per-subnet distinct offending IPs (O(1),
// zero SCAN) and increments offense:<ip> with a guaranteed TTL (Phase 879c, [STATE-05]).
func (c *Client) IncrementOffense(ctx context.Context, ipKey, subnetKey, ip string, ttl time.Duration, sharedThreshold int) (count int64, skipped bool, err error) {
	ttlMS := ttl.Milliseconds()
	if ttlMS < 1000 {
		ttlMS = 1000
	}
	res, err := c.rdb.Eval(ctx, offenseIncrLua, []string{ipKey, subnetKey}, ip, ttlMS, sharedThreshold).Int64Slice()
	c.notifyResult(err)
	if err != nil {
		observeOp("eval", "error")
		return 0, false, err
	}
	observeOp("eval", "ok")
	if len(res) >= 2 && res[1] == 1 {
		return 0, true, nil
	}
	if len(res) >= 1 {
		return res[0], false, nil
	}
	return 0, false, nil
}

// HGetAll retrieves all fields of a hash. Returns nil on error (fail open).
func (c *Client) HGetAll(ctx context.Context, key string) map[string]string {
	result, err := c.rdb.HGetAll(ctx, key).Result()
	if err != nil {
		observeOp("hgetall", "error")
		c.log.WithError(err).WithField("key", key).Debug("redis: HGETALL failed")
		return nil
	}
	observeOp("hgetall", "ok")
	return result
}

// GetString retrieves a string value. Returns "" if absent or on error.
func (c *Client) GetString(ctx context.Context, key string) string {
	v, _ := c.Get(ctx, key)
	return v
}

// SetString stores a string value with TTL in seconds. Fails open.
// Negative TTLs are clamped to 0 (no expiry) to prevent accidental permanent keys.
func (c *Client) SetString(ctx context.Context, key, value string, ttlSeconds int) {
	if ttlSeconds < 0 {
		ttlSeconds = 0
	}
	c.Set(ctx, key, value, time.Duration(ttlSeconds)*time.Second)
}

// Exists returns true if the key exists. Returns false on error.
func (c *Client) Exists(ctx context.Context, key string) bool {
	n, err := c.rdb.Exists(ctx, key).Result()
	if err != nil {
		observeOp("exists", "error")
		return false
	}
	observeOp("exists", "ok")
	return n > 0
}

// ZAdd adds a member to a sorted set and emits to sync stream. Fails open.
func (c *Client) ZAdd(ctx context.Context, key string, score float64, member string) {
	if err := c.ZAddRaw(ctx, key, score, member); err != nil {
		return
	}
	c.maybeSync(ctx, "zadd", key, fmt.Sprintf("%f:%s", score, member), 0)
}

// ZAddRaw adds a member to a sorted set without invoking maybeSync (Phase 879d).
func (c *Client) ZAddRaw(ctx context.Context, key string, score float64, member string) error {
	err := c.rdb.ZAdd(ctx, key, goredis.Z{Score: score, Member: member}).Err()
	c.notifyResult(err)
	if err != nil {
		observeOp("zadd", "error")
		c.log.WithError(err).WithField("key", key).Warn("redis: ZADD failed")
		return err
	}
	observeOp("zadd", "ok")
	return nil
}

// ZRemRangeByScore removes members with scores between min and max. Fails open.
func (c *Client) ZRemRangeByScore(ctx context.Context, key string, min, max float64) {
	if err := c.rdb.ZRemRangeByScore(ctx, key, fmt.Sprintf("%f", min), fmt.Sprintf("%f", max)).Err(); err != nil {
		observeOp("zremrangebyscore", "error")
		c.log.WithError(err).WithField("key", key).Warn("redis: ZREMRANGEBYSCORE failed")
		return
	}
	observeOp("zremrangebyscore", "ok")
}

// ZRange returns members from start to stop index. Returns nil on error.
func (c *Client) ZRange(ctx context.Context, key string, start, stop int64) []string {
	result, err := c.rdb.ZRange(ctx, key, start, stop).Result()
	if err != nil {
		observeOp("zrange", "error")
		return nil
	}
	observeOp("zrange", "ok")
	return result
}

// ZCard returns the cardinality of a sorted set. Returns 0 on error.
func (c *Client) ZCard(ctx context.Context, key string) int64 {
	n, err := c.rdb.ZCard(ctx, key).Result()
	if err != nil {
		observeOp("zcard", "error")
		return 0
	}
	observeOp("zcard", "ok")
	return n
}

// ZRangeScores returns the scores (as float64) of members from start to stop. Returns nil on error.
func (c *Client) ZRangeScores(ctx context.Context, key string, start, stop int64) []float64 {
	result, err := c.rdb.ZRangeWithScores(ctx, key, start, stop).Result()
	if err != nil {
		// phase-63 review-fix N1: distinct label from plain ZRange so the
		// per-command panel can tell them apart on-call.
		observeOp("zrangewithscores", "error")
		return nil
	}
	observeOp("zrangewithscores", "ok")
	scores := make([]float64, len(result))
	for i, z := range result {
		scores[i] = z.Score
	}
	return scores
}

// XAdd appends a message to a Redis Stream. Fails open (errors are silently ignored
// since stream writes are fire-and-forget on the hot path).
func (c *Client) XAdd(ctx context.Context, stream string, values map[string]interface{}) {
	_ = c.XAddErr(ctx, stream, values)
}

// XAddErr is the error-returning variant of XAdd. The bounded XADD worker
// pool (cmd/proxy, JA4PROXY-2026-0031) needs the error so it can classify
// timeouts vs generic failures on the `ja4proxy_stream_event_write_errors_total`
// counter.
func (c *Client) XAddErr(ctx context.Context, stream string, values map[string]interface{}) error {
	if err := c.rdb.XAdd(ctx, &goredis.XAddArgs{
		Stream: stream,
		Values: values,
		MaxLen: 100000,
		Approx: true,
	}).Err(); err != nil {
		observeOp("xadd", "error")
		c.log.WithError(err).WithField("stream", stream).Debug("redis: XADD failed")
		return err
	}
	observeOp("xadd", "ok")
	return nil
}

// XGroupCreateMkStream creates a consumer group for a stream, creating the
// stream first if it does not exist.
func (c *Client) XGroupCreateMkStream(ctx context.Context, stream, group, start string) error {
	err := c.rdb.XGroupCreateMkStream(ctx, stream, group, start).Err()
	if err != nil && strings.Contains(err.Error(), "BUSYGROUP") {
		return nil // group already exists
	}
	return err
}

// XReadGroup reads messages from a stream using a consumer group.
func (c *Client) XReadGroup(ctx context.Context, args *goredis.XReadGroupArgs) ([]goredis.XStream, error) {
	return c.rdb.XReadGroup(ctx, args).Result()
}

// XAck acknowledges one or more messages in a consumer group.
func (c *Client) XAck(ctx context.Context, stream, group string, ids ...string) error {
	return c.rdb.XAck(ctx, stream, group, ids...).Err()
}

// SeedDialIfAbsent writes the dial value only if config:dial is not already set.
func (c *Client) SeedDialIfAbsent(ctx context.Context, dial int) {
	result, err := c.rdb.SetArgs(ctx, "config:dial", fmt.Sprintf("%d", dial), goredis.SetArgs{Mode: "NX"}).Result()
	if err != nil {
		observeOp("set", "error")
		c.log.WithError(err).Warn("redis: failed to seed config:dial")
		return
	}
	observeOp("set", "ok")
	if result == "OK" {
		c.log.WithField("dial", dial).Info("redis: seeded config:dial from config file")
	}
}

// Incr atomically increments the integer stored at key and returns the new value.
// Creates the key with value 1 if it does not exist.
// Used by the offense counter (phase-248). Returns 0 and the error on failure.
func (c *Client) Incr(ctx context.Context, key string) (int64, error) {
	val, err := c.rdb.Incr(ctx, key).Result()
	if err != nil {
		observeOp("incr", "error")
		return 0, err
	}
	observeOp("incr", "ok")
	return val, nil
}

// Expire sets a timeout on key. The key will be deleted after ttl.
// Used by the offense counter (phase-248) to implement the sliding TTL window.
func (c *Client) Expire(ctx context.Context, key string, ttl time.Duration) error {
	err := c.rdb.Expire(ctx, key, ttl).Err()
	if err != nil {
		observeOp("expire", "error")
		return err
	}
	observeOp("expire", "ok")
	return nil
}

// RecordConnOpen increments the per-IP concurrent connection counter with a
// safety TTL so crashed workers never leak counters indefinitely (Phase 878a).
// Fail-open with a bounded 50ms timeout.
func (c *Client) RecordConnOpen(ctx context.Context, ip string) {
	if c == nil || c.rdb == nil || ip == "" || !c.circuitAllowed() {
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	key := "concurrent:" + ip
	pipe := c.rdb.Pipeline()
	pipe.Incr(opCtx, key)
	pipe.Expire(opCtx, key, 5*time.Minute)
	if _, err := pipe.Exec(opCtx); err != nil {
		c.notifyResult(err)
		observeOp("pipeline", "error")
		return
	}
	c.notifyResult(nil)
	observeOp("pipeline", "ok")
}

// RecordConnClose decrements concurrent:<ip> (clamped at 0 / deleted) and
// optionally updates session:<ip> and return_visitor:<ip> hashes (Phase 878a).
// Fail-open with a bounded 50ms timeout.
func (c *Client) RecordConnClose(ctx context.Context, ip string, recordSession, resumed, recordReturnVisitor, allowed bool) {
	if c == nil || c.rdb == nil || ip == "" || !c.circuitAllowed() {
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()

	concKey := "concurrent:" + ip
	if n, err := c.rdb.Decr(opCtx, concKey).Result(); err == nil {
		c.notifyResult(nil)
		observeOp("decr", "ok")
		if n <= 0 {
			_ = c.rdb.Del(opCtx, concKey).Err()
		}
	} else {
		c.notifyResult(err)
		observeOp("decr", "error")
		return
	}

	if !recordSession && !recordReturnVisitor {
		return
	}
	pipe := c.rdb.Pipeline()
	if recordSession {
		sessKey := "session:" + ip
		pipe.HIncrBy(opCtx, sessKey, "total", 1)
		if resumed {
			pipe.HIncrBy(opCtx, sessKey, "resumed", 1)
		}
		pipe.Expire(opCtx, sessKey, time.Hour)
	}
	if recordReturnVisitor {
		rvKey := "return_visitor:" + ip
		pipe.HSetNX(opCtx, rvKey, "first_seen", fmt.Sprintf("%d", time.Now().Unix()))
		pipe.HIncrBy(opCtx, rvKey, "total", 1)
		if allowed {
			pipe.HIncrBy(opCtx, rvKey, "allowed", 1)
		}
		pipe.Expire(opCtx, rvKey, 90*24*time.Hour)
	}
	if _, err := pipe.Exec(opCtx); err != nil {
		c.notifyResult(err)
		observeOp("pipeline", "error")
		return
	}
	c.notifyResult(nil)
	observeOp("pipeline", "ok")
}
