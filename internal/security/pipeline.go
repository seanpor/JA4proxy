package security

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/metrics"
	ja4tls "github.com/seanpor/ja4proxy/internal/tls"
	"github.com/sirupsen/logrus"
	"github.com/yl2chen/cidranger"
)

// RedisReader is the Redis interface used by the pipeline and signal modules.
// Using an interface makes unit testing straightforward.
type RedisReader interface {
	GetDial(ctx context.Context) int
	SIsMember(ctx context.Context, key string, member interface{}) bool
	SlidingWindowCount(ctx context.Context, key string, window float64, ttl int) int
	HGetAll(ctx context.Context, key string) map[string]string
	GetString(ctx context.Context, key string) string
	SetString(ctx context.Context, key, value string, ttlSeconds int)
	Exists(ctx context.Context, key string) bool
	Ping(ctx context.Context) error
	ZAdd(ctx context.Context, key string, score float64, member string)
	ZRemRangeByScore(ctx context.Context, key string, min, max float64)
	ZRange(ctx context.Context, key string, start, stop int64) []string
	ZCard(ctx context.Context, key string) int64
	ZRangeScores(ctx context.Context, key string, start, stop int64) []float64
	// phase-248: offense counter needs these atomic operations.
	Incr(ctx context.Context, key string) (int64, error)
	Expire(ctx context.Context, key string, ttl time.Duration) error
	CountKeys(ctx context.Context, pattern string) int
}

// Pipeline orchestrates the JA4proxy connection decision flow:
//  1. Bypass checks (short-circuit)
//  2. Signal collection
//  3. Composite scoring (RiskScorer)
//  4. Action decision (ActionDecider + dial)
//
// Fail open: any module error is logged; a zero/neutral signal is used instead.
// beaconingJob is a unit of work for the bounded beaconing worker.
type beaconingJob struct {
	ctx    context.Context
	conn   *ConnectionContext
	action string
}

type auditJob struct {
	ctx          context.Context
	ip           string
	currentScore int
}

const (
	beaconingJobBuf = 256
	auditJobBuf     = 256
)

type localBanEntry struct {
	value     string
	expiresAt time.Time
}

type redisResultObservable interface {
	SetResultObserver(func(error))
}

type banScanner interface {
	ScanActiveBans(ctx context.Context) (map[string]string, error)
}

// tapEnforcedBanValuePrefix marks a ban:{ip} value written by the standalone
// TAP sensor's Enforcer (internal/tap/enforcement.go: banKeyPrefix+ip,
// "tap_enforce:ja4t="+ja4t) rather than an operator via the management API
// (phase-809, D-001). The two packages don't share an import (the sensor is
// a separate binary), so this prefix is duplicated by contract, not by
// reference — keep both sides in sync if it ever changes.
const tapEnforcedBanValuePrefix = "tap_enforce:"

type PipelineSnapshot struct {
	cfg         *PipelineConfig
	scorer      *RiskScorer
	decider     *ActionDecider
	tlsEnforcer *TLSEnforcer
	// policyEngine is the compiled phase-875b connection policy (immutable;
	// nil when connection_policy is disabled or failed to compile — fail-open).
	policyEngine   *PolicyEngine
	sniAnalyzer    *SNIAnalyzer
	rateLimiter    *RateLimiter
	tcpAnalyzer    *TCPAnalyzer
	asnClassifier  *ASNClassifier
	dnsEnrichment  *DNSEnrichment
	blocklists     *BlocklistManager
	beaconing      *BeaconingDetector
	abuseipdb      *AbuseIPDB
	rdap           *RDAPEnricher
	tapConsumer    *TapConsumer
	ja4tConsumer   *JA4TConsumer
	offenseCounter *OffenseCounter

	// Dynamic Lists (immutable view in snapshot)
	whitelist     map[string]bool
	blacklist     map[string]bool
	dynamicCIDR   cidranger.Ranger
	ja4xWhitelist map[string]bool
	ja4xBlacklist map[string]bool

	// Phase 843: Reference to active circuit breaker
	circuitBreaker *CircuitBreaker

	// Phase 875c: epoch-fenced decision-cache identity. cacheEpoch is the
	// DecisionCache epoch captured when this snapshot was built; every cache
	// key and SetIfEpoch write on this snapshot is fenced by it, so a worker
	// holding a pre-Clear() snapshot can never resurrect a stale verdict.
	// policyEpoch/policyHash/tlsEnforcerHash identify the compiled policy and
	// TLS enforcer this snapshot carries (ReplaceConfig clears the cache when
	// either hash changes).
	cacheEpoch      uint64
	policyEpoch     uint64
	policyHash      string
	tlsEnforcerHash string
}

// workItem (phase-875c) pairs a queued connection with the immutable snapshot
// it was admitted under. The async worker scores against item.snap — never a
// freshly loaded snapshot — so a Reload between enqueue and scoring cannot
// mix one connection's decision across two policy epochs, and the cache write
// is fenced by the same epoch the synchronous checks ran under.
type workItem struct {
	conn *ConnectionContext
	snap *PipelineSnapshot
}

type Pipeline struct {
	snapshot     atomic.Pointer[PipelineSnapshot]
	cfg          *PipelineConfig
	cache        *DecisionCache
	workChan     chan workItem
	Sync         bool
	scorer       *RiskScorer
	decider      *ActionDecider
	redis        RedisReader
	log          *logrus.Logger
	tlsEnforcer  *TLSEnforcer
	policyEngine *PolicyEngine // phase-875b: compiled connection policy (nil = disabled)
	// Phase 875c: identity of the compiled policy / TLS enforcer, propagated
	// into every snapshot. policyHash/tlsEnforcerHash are content hashes of
	// the configs; ReplaceConfig clears the decision cache when they change.
	policyEpoch     uint64
	policyHash      string
	tlsEnforcerHash string
	sniAnalyzer     *SNIAnalyzer
	rateLimiter     *RateLimiter
	tcpAnalyzer     *TCPAnalyzer
	asnClassifier   *ASNClassifier
	dnsEnrichment   *DNSEnrichment
	blocklists      *BlocklistManager
	feedDownloader  *FeedDownloader
	beaconing       *BeaconingDetector
	abuseipdb       *AbuseIPDB
	rdap            *RDAPEnricher
	tapConsumer     *TapConsumer    // phase-203a
	ja4tConsumer    *JA4TConsumer   // phase-316c
	offenseCounter  *OffenseCounter // phase-248

	// OnScored (phase-828) is invoked by the async scoring worker once a
	// connection has been fully scored, with the result the caller never saw.
	//
	// Process() returns a stub {allow, 0} on the async path and the caller
	// emits its telemetry event from that stub, so the score, the signals and
	// the counterfactuals — everything that explains the decision — were
	// computed after the event had already been written and were never
	// published. The first connection from any (IP, JA4) pair therefore
	// appeared in the console as "score 0, no explanation", which is precisely
	// the connection an operator is most likely to be looking at.
	//
	// Must be set before Start(); it is read without a lock by the worker
	// goroutines, exactly like Sync. nil disables the second event entirely.
	OnScored func(conn *ConnectionContext, result *PipelineResult)

	// Bounded beaconing worker (F-002)
	beaconingJobs chan beaconingJob

	// Bounded audit worker — prevents unbounded goroutine growth on slow Redis
	auditJobs chan auditJob

	// Phase 843: Fast-failing circuit breaker for Redis/auxiliary failures
	circuitBreaker *CircuitBreaker

	// Phase 879a ([STATE-01]): zero-RTT atomic dial & local ban mirror so
	// steady-state hot-path evaluation performs zero synchronous Redis RTTs.
	cachedDial    atomic.Int32
	localBansMu   sync.RWMutex
	localBans     map[string]localBanEntry
	localBanSeq   uint64
	localBanMod   map[string]uint64
	banMirrorWarm atomic.Bool

	// JA4 lists (dynamic, synchronized with Redis)
	Whitelist   map[string]bool
	Blacklist   map[string]bool
	dynamicCIDR cidranger.Ranger

	// JA4X lists (dynamic, synchronized with Redis)
	JA4XWhitelist map[string]bool
	JA4XBlacklist map[string]bool

	// Enrichment worker lifecycle management (JA4PROXY-2026-0089 / Phase 251a)
	bgCtx       context.Context
	bgRunning   atomic.Bool
	dnsCancel   context.CancelFunc
	abuseCancel context.CancelFunc
	rdapCancel  context.CancelFunc
	feedCancel  context.CancelFunc

	mu sync.RWMutex
}

// PipelineConfig holds the pipeline's toggleable bypass flags and list sets.
type PipelineConfig struct {
	// Phase 843: Fail-open resilience configuration
	FailOpen                    *bool
	SubsystemsFailOpen          map[string]bool
	CircuitBreakerFailureThresh int
	CircuitBreakerCooldownSec   int

	// Bypass toggles (from security_policy in proxy.yml)
	ALPNBrowserBypass      bool
	JA4WhitelistBypass     bool
	JA4BlockingEnabled     bool
	MTLSBypass             bool
	CountryBlockingEnabled bool

	// JA4 lists (from security.whitelist / security.blacklist)
	Whitelist      map[string]bool
	WhitelistSuffs []string // pattern suffixes for ALPN-based bypass
	Blacklist      map[string]bool

	// Scoring thresholds (from risk_scorer.thresholds)
	Thresholds map[string]int

	// TLS enforcement (Group 2)
	TLSVersionBypassEnabled bool
	BlockTLS10              bool
	BlockTLS11              bool
	FlagTLS12               bool
	BlockWeakCiphers        bool

	// Phase 875a: TLS version policy (new tls_enforcer keys).
	// TLSEnforcerDisabled mirrors `tls_enforcer.enabled: false` (*bool, nil →
	// enabled). When true the enforcer is skipped entirely — no SSLv3 drop,
	// no min_tls_version check, no weak-cipher check.
	TLSEnforcerDisabled       bool
	MinTLSVersion             string
	MinTLSVersionMode         string
	MinTLSVersionAcknowledged bool
	VersionMatchMode          string
	BlockUnparsedTLS          bool

	// Phase 875b: declarative connection policy (connection_policy in
	// proxy.yml). Normalized and validated by the config loader; the zero
	// value is a disabled policy. Compiled into PolicyEngine by NewPipeline
	// and ReplaceConfig.
	ConnectionPolicy config.ConnectionPolicyConfig

	// SNI analysis (Group 2)
	MissingSNIEnabled    bool
	MissingSNIScore      int
	IPLiteralSNIEnabled  bool
	IPLiteralSNIScore    int
	DGAEnabled           bool
	DGAScoreCap          int
	UnexpectedSNIEnabled bool
	MaliciousSNIEnabled  bool
	UnexpectedSNIScore   int
	MaliciousSNIScore    int
	ExpectedHostnames    map[string]bool

	// Rate limiter (Group 3)
	RateLimiterEnabled bool
	RateLimiterByIP    StrategyConfig
	RateLimiterByJA4   StrategyConfig
	RateLimiterByIPJA4 StrategyConfig

	// TCP analyzer (Group 3)
	TCPAnalyzerEnabled                   bool
	TCPAnalyzerSessionResumptionEnabled  bool
	TCPAnalyzerMinConnectionsForSession  int
	TCPAnalyzerShortLifespanEnabled      bool
	TCPAnalyzerShortLifespanThresholdMS  int
	TCPAnalyzerConcurrencyEnabled        bool
	TCPAnalyzerConcurrencyModerate       int
	TCPAnalyzerConcurrencyHigh           int
	TCPAnalyzerConcurrencySevere         int
	TCPAnalyzerReturnVisitorEnabled      bool
	TCPAnalyzerReturnVisitorMinDays      int
	TCPAnalyzerReturnVisitorMinAllowRate float64

	// ASN classifier (Group 4)
	ASNClassifierEnabled            bool
	ASNDBPath                       string
	TorExitListPath                 string
	ASNClassifierDatacenterListPath string
	DatacenterScore                 int
	TorScore                        int
	VPNScore                        int
	UnknownScore                    int
	DatacenterASNs                  map[uint]bool
	DatacenterOrgs                  []string

	// DNS enrichment (Group 4)
	DNSEnrichmentEnabled bool
	DNSEnrichmentWorkers int
	DNSNoPTRScore        int
	DNSFCrDNSFailedScore int
	DNSResidentialScore  int
	DNSTTL               int

	// Blocklists (Group 4)
	BlocklistFeeds []BlocklistFeedConfig

	// Beaconing detector (Group 5)
	BeaconingEnabled         bool
	BeaconingScoreCap        int
	BeaconingMinObservations int
	BeaconingShortWindowSec  float64
	BeaconingLongWindowSec   float64

	// AbuseIPDB (Group 5)
	AbuseIPDBEnabled           bool
	AbuseIPDBAPIKey            string
	AbuseIPDBScoreCap          int
	AbuseIPDBSharedIPThreshold int
	AbuseIPDBLocalCacheSize    int
	AbuseIPDBWorkers           int
	AbuseIPDBAPIURL            string

	// RDAP enrichment (Group 5)
	RDAPEnabled               bool
	RDAPMinTriggerScore       int
	RDAPNewNetblockMaxAgeDays int
	RDAPNewNetblockScore      int
	RDAPKnownBadOrgScore      int
	RDAPRequireKnownBadOrg    bool
	RDAPBlockExpansionEnabled bool
	RDAPKnownBadOrgsPath      string

	// Static IP allowlist (Group 6)
	StaticIPAllowlistEnabled bool
	StaticIPAllowlist        map[string]bool

	// Country blacklist (Group 6)
	CountryBlacklist map[string]bool

	// JA4X configuration (Group 6)
	JA4XEnabled         bool
	JA4XWhitelistBypass bool
	JA4XBlockingEnabled bool
	JA4XBlacklistScore  int

	// Phase 203a — TAP-consumed JA4T OS mismatch signal.
	TapConsumerEnabled          bool
	TapConsumerScore            int
	TapConsumerRedisTimeout     int // milliseconds
	TapConsumerCacheTTL         int // seconds
	TapConsumerMaxAge           int // seconds
	TapConsumerNegativeCacheTTL int // seconds (phase-809, D-002)

	// Phase 316c — TAP-consumed JA4T blocklist signal.
	JA4TConsumerEnabled          bool
	JA4TConsumerScore            int
	JA4TConsumerRedisTimeout     int      // milliseconds
	JA4TConsumerCacheTTL         int      // seconds
	JA4TConsumerNegativeCacheTTL int      // seconds (phase-809, D-002)
	JA4TBlocklist                []string // JA4T fingerprints that raise the signal

	// Phase 248 — Auto-escalating IP defense.
	AutoEscalate config.AutoEscalateConfig
	// Phase 249 — Datacenter ASN policy.
	DatacenterPolicy config.DatacenterPolicyConfig

	// Phase 515 — decision cache (ADR-003). Zero values fall back to the
	// ADR-003 defaults (ALLOW 30m, BLOCK 30s, 10000 entries) in NewDecisionCache.
	DecisionCacheAllowTTLSeconds int
	DecisionCacheBlockTTLSeconds int
	DecisionCacheMaxEntries      int
}

// NewPipeline creates a Pipeline ready to process connections.
func NewPipeline(cfg *PipelineConfig, redis RedisReader, log *logrus.Logger) *Pipeline {
	if log == nil {
		log = logrus.New()
	}
	if cfg == nil {
		cfg = &PipelineConfig{}
	}
	p := &Pipeline{
		cfg:       cfg,
		scorer:    NewRiskScorer(cfg.Thresholds),
		decider:   NewActionDecider(cfg.Thresholds),
		redis:     redis,
		log:       log,
		Whitelist: cfg.Whitelist,
		Blacklist: cfg.Blacklist,
		cache: NewDecisionCache(
			cfg.DecisionCacheMaxEntries,
			time.Duration(cfg.DecisionCacheAllowTTLSeconds)*time.Second,
			time.Duration(cfg.DecisionCacheBlockTTLSeconds)*time.Second,
		),
		localBans:   make(map[string]localBanEntry),
		localBanMod: make(map[string]uint64),
		// phase-306 (from PR #95): deeper async-scoring queue so accept bursts
		// are absorbed rather than dropped/blocked. Drained by a fixed pool of
		// scoring workers (see StartBackgroundWorkers).
		workChan: make(chan workItem, 20000),
	}
	tlsCfg := buildTLSEnforcerConfig(cfg)
	p.tlsEnforcer = NewTLSEnforcer(tlsCfg, log)
	p.tlsEnforcerHash = configContentHash(tlsCfg)
	// Phase 875b: compile the declarative connection policy. Fail-open — a
	// compile error (defensive only; the config layer rejects every shape that
	// can fail here) disables the policy with a WARN rather than failing
	// startup.
	var policyErr error
	p.policyEngine, policyErr = CompilePolicy(&cfg.ConnectionPolicy)
	if policyErr != nil {
		log.WithError(policyErr).Warn("connection policy failed to compile; policy disabled (fail-open)")
		p.policyEngine = nil
	}
	if p.policyEngine != nil {
		p.policyEpoch = p.policyEngine.epoch
	}
	p.policyHash = configContentHash(&cfg.ConnectionPolicy)
	p.sniAnalyzer = NewSNIAnalyzer(buildSNIAnalyzerConfig(cfg), log)
	p.rateLimiter = NewRateLimiter(buildRateLimiterConfig(cfg), redis, log)
	p.tcpAnalyzer = NewTCPAnalyzer(buildTCPAnalyzerConfig(cfg), redis, log)
	p.asnClassifier = NewASNClassifier(buildASNClassifierConfig(cfg), log)
	p.dnsEnrichment = NewDNSEnrichment(buildDNSEnrichmentConfig(cfg), redis, log)
	p.blocklists = NewBlocklistManager(buildBlocklistConfig(cfg), log)
	// Phase 875c: a feed swap invalidates cached blocklist verdicts — fence
	// them by bumping the cache epoch (PHASE_875.md :284).
	p.blocklists.SetOnFeedSwap(func() { p.cache.Clear() })
	p.feedDownloader = NewFeedDownloader(cfg.BlocklistFeeds, p.blocklists, log)
	p.beaconing = NewBeaconingDetector(buildBeaconingConfig(cfg), redis, log)
	p.abuseipdb = NewAbuseIPDB(buildAbuseIPDBConfig(cfg), redis, log)
	p.rdap = NewRDAPEnricher(buildRDAPConfig(cfg), redis, log)
	p.tapConsumer = NewTapConsumer(buildTapConsumerConfig(cfg), redisReaderGetter{redis}, log)    // phase-203a
	p.ja4tConsumer = NewJA4TConsumer(buildJA4TConsumerConfig(cfg), redisReaderGetter{redis}, log) // phase-316c
	if cfg.AutoEscalate.Enabled {
		p.offenseCounter = NewOffenseCounter(redis, &cfg.AutoEscalate, log)
	}
	p.circuitBreaker = NewCircuitBreaker(cfg.CircuitBreakerFailureThresh, cfg.CircuitBreakerCooldownSec)
	if obs, ok := redis.(redisResultObservable); ok && redis != nil {
		obs.SetResultObserver(func(err error) {
			snap := p.snapshot.Load()
			cb := p.circuitBreaker
			if snap != nil && snap.circuitBreaker != nil {
				cb = snap.circuitBreaker
			}
			if cb == nil {
				return
			}
			if err != nil {
				cb.RecordFailure()
			} else {
				cb.RecordSuccess()
			}
		})
	}
	p.beaconingJobs = make(chan beaconingJob, beaconingJobBuf)
	p.auditJobs = make(chan auditJob, auditJobBuf)
	// JA4PROXY-2026-0090: the beaconing and audit workers are started by
	// StartBackgroundWorkers(ctx) — alongside the async scoring workers — so
	// they are bound to the process lifecycle and exit on ctx cancellation.
	// Previously they were launched here at construction with no stop path,
	// which leaked two goroutines (each pinning the whole Pipeline via closure)
	// for every Pipeline that was built and discarded without running for the
	// life of the process (e.g. the ja4p CLI and every unit test).

	p.snapshot.Store(p.newSnapshotLocked(cfg))
	return p
}

// newSnapshotLocked constructs an immutable PipelineSnapshot from the current
// pipeline components and list sets. Must be called with p.mu held (or during construction).
func (p *Pipeline) newSnapshotLocked(cfg *PipelineConfig) *PipelineSnapshot {
	return &PipelineSnapshot{
		cfg:            cfg,
		scorer:         p.scorer,
		decider:        p.decider,
		tlsEnforcer:    p.tlsEnforcer,
		policyEngine:   p.policyEngine,
		sniAnalyzer:    p.sniAnalyzer,
		rateLimiter:    p.rateLimiter,
		tcpAnalyzer:    p.tcpAnalyzer,
		asnClassifier:  p.asnClassifier,
		dnsEnrichment:  p.dnsEnrichment,
		blocklists:     p.blocklists,
		beaconing:      p.beaconing,
		abuseipdb:      p.abuseipdb,
		rdap:           p.rdap,
		tapConsumer:    p.tapConsumer,
		ja4tConsumer:   p.ja4tConsumer,
		offenseCounter: p.offenseCounter,
		whitelist:      p.Whitelist,
		blacklist:      p.Blacklist,
		dynamicCIDR:    p.dynamicCIDR,
		ja4xWhitelist:  p.JA4XWhitelist,
		ja4xBlacklist:  p.JA4XBlacklist,
		circuitBreaker: p.circuitBreaker,
		// Phase 875c: capture the live cache epoch so every key built from
		// this snapshot is fenced against post-Clear() stale writes.
		cacheEpoch:      p.cache.Epoch(),
		policyEpoch:     p.policyEpoch,
		policyHash:      p.policyHash,
		tlsEnforcerHash: p.tlsEnforcerHash,
	}
}

// configContentHash returns a deterministic content hash of a config value
// (phase-875c). JSON encoding is deterministic for these plain structs —
// fixed field order, pointers marshalled by value, no address-dependent
// output — so equal configs hash equal and a reload that does not touch the
// policy/enforcer keeps the warm cache. On the defensive marshal-error path
// the unique fallback forces a cache clear, which is always the safe
// direction.
func configContentHash(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("unhashable-%p", v)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ClearDecisionCache wipes every cached verdict and atomically bumps the
// cache epoch (phase-875c). Called by Server.Reload on a GeoIP swap and by
// the feed-swap hook; snapshots built afterwards carry the new epoch, and
// SetIfEpoch rejects writes from workers still holding older snapshots.
func (p *Pipeline) ClearDecisionCache() {
	if p.cache != nil {
		p.cache.Clear()
	}
}

// InvalidateDecisionCacheForIP drops all cached decisions for ip immediately
// (Phase 878d, [SEC-03]). Safe to call from PubSub ban/unban handlers.
func (p *Pipeline) InvalidateDecisionCacheForIP(ip string) int {
	if p.cache == nil {
		return 0
	}
	return p.cache.DeleteByIP(ip)
}

func (p *Pipeline) ReplaceConfig(cfg *PipelineConfig) {
	if cfg == nil {
		cfg = &PipelineConfig{}
	}
	var oldDNSCancel, oldFeedCancel, oldAbuseCancel, oldRDAPCancel context.CancelFunc
	var oldDNS *DNSEnrichment
	var oldFeed *FeedDownloader
	var oldAbuse *AbuseIPDB
	var oldRDAP *RDAPEnricher

	p.mu.Lock()
	p.cfg = cfg
	p.Whitelist = cfg.Whitelist
	p.Blacklist = cfg.Blacklist
	// Phase 515: apply hot-reloaded decision-cache TTLs without dropping warm
	// entries. Zero values are ignored by SetTTLs so the ADR-003 defaults hold.
	if p.cache != nil {
		p.cache.SetTTLs(
			time.Duration(cfg.DecisionCacheAllowTTLSeconds)*time.Second,
			time.Duration(cfg.DecisionCacheBlockTTLSeconds)*time.Second,
		)
	}
	p.scorer = NewRiskScorer(cfg.Thresholds)
	p.decider = NewActionDecider(cfg.Thresholds)
	newTLSCfg := buildTLSEnforcerConfig(cfg)
	newTLSEnforcer := NewTLSEnforcer(newTLSCfg, p.log)
	newTLSHash := configContentHash(newTLSCfg)
	newPolicyHash := p.policyHash
	if eng, err := CompilePolicy(&cfg.ConnectionPolicy); err == nil {
		p.policyEngine = eng
		if eng != nil {
			p.policyEpoch = eng.epoch
		} else {
			p.policyEpoch = 0
		}
		newPolicyHash = configContentHash(&cfg.ConnectionPolicy)
	} else {
		p.log.WithError(err).Warn("connection policy failed to compile on reload; keeping previous policy (fail-open)")
	}
	if newPolicyHash != p.policyHash || newTLSHash != p.tlsEnforcerHash {
		p.cache.Clear()
	}
	p.tlsEnforcer = newTLSEnforcer
	p.tlsEnforcerHash = newTLSHash
	p.policyHash = newPolicyHash
	p.sniAnalyzer = NewSNIAnalyzer(buildSNIAnalyzerConfig(cfg), p.log)
	p.rateLimiter = NewRateLimiter(buildRateLimiterConfig(cfg), p.redis, p.log)
	p.tcpAnalyzer = NewTCPAnalyzer(buildTCPAnalyzerConfig(cfg), p.redis, p.log)
	p.asnClassifier = NewASNClassifier(buildASNClassifierConfig(cfg), p.log)

	// Capture old enrichment workers and release p.mu before waiting on Stop()
	// so incoming TLS connections never stall behind HTTP/DNS shutdowns.
	oldDNSCancel, oldDNS = p.dnsCancel, p.dnsEnrichment
	p.dnsCancel = nil
	p.dnsEnrichment = NewDNSEnrichment(buildDNSEnrichmentConfig(cfg), p.redis, p.log)
	if p.bgCtx != nil {
		dnsCtx, cancel := context.WithCancel(p.bgCtx)
		p.dnsCancel = cancel
		p.dnsEnrichment.Start(dnsCtx)
		p.log.WithField("component", "dns").Info("enrichment worker restarted after config reload")
	}

	p.blocklists = NewBlocklistManager(buildBlocklistConfig(cfg), p.log)
	p.blocklists.SetOnFeedSwap(func() { p.cache.Clear() })

	oldFeedCancel, oldFeed = p.feedCancel, p.feedDownloader
	p.feedCancel = nil
	p.feedDownloader = NewFeedDownloader(cfg.BlocklistFeeds, p.blocklists, p.log)
	if p.bgCtx != nil {
		feedCtx, cancel := context.WithCancel(p.bgCtx)
		p.feedCancel = cancel
		p.feedDownloader.Start(feedCtx)
		p.log.WithField("component", "feed").Info("enrichment worker restarted after config reload")
	}

	p.beaconing = NewBeaconingDetector(buildBeaconingConfig(cfg), p.redis, p.log)

	oldAbuseCancel, oldAbuse = p.abuseCancel, p.abuseipdb
	p.abuseCancel = nil
	p.abuseipdb = NewAbuseIPDB(buildAbuseIPDBConfig(cfg), p.redis, p.log)
	if p.bgCtx != nil {
		abuseCtx, cancel := context.WithCancel(p.bgCtx)
		p.abuseCancel = cancel
		p.abuseipdb.Start(abuseCtx)
		p.log.WithField("component", "abuseipdb").Info("enrichment worker restarted after config reload")
	}

	oldRDAPCancel, oldRDAP = p.rdapCancel, p.rdap
	p.rdapCancel = nil
	p.rdap = NewRDAPEnricher(buildRDAPConfig(cfg), p.redis, p.log)
	if p.bgCtx != nil {
		rdapCtx, cancel := context.WithCancel(p.bgCtx)
		p.rdapCancel = cancel
		p.rdap.Start(rdapCtx)
		p.log.WithField("component", "rdap").Info("enrichment worker restarted after config reload")
	}
	defer func() {
		if oldDNSCancel != nil {
			oldDNSCancel()
			if oldDNS != nil {
				oldDNS.Stop()
			}
		}
		if oldFeedCancel != nil {
			oldFeedCancel()
			if oldFeed != nil {
				oldFeed.Stop()
			}
		}
		if oldAbuseCancel != nil {
			oldAbuseCancel()
			if oldAbuse != nil {
				oldAbuse.Stop()
			}
		}
		if oldRDAPCancel != nil {
			oldRDAPCancel()
			if oldRDAP != nil {
				oldRDAP.Stop()
			}
		}
	}()
	defer p.mu.Unlock()

	p.tapConsumer = NewTapConsumer(buildTapConsumerConfig(cfg), redisReaderGetter{p.redis}, p.log)
	p.ja4tConsumer = NewJA4TConsumer(buildJA4TConsumerConfig(cfg), redisReaderGetter{p.redis}, p.log)
	if cfg.AutoEscalate.Enabled {
		p.offenseCounter = NewOffenseCounter(p.redis, &cfg.AutoEscalate, p.log)
	} else {
		p.offenseCounter = nil
	}

	// Atomically swap the new immutable snapshot for zero-lock connection processing.
	p.snapshot.Store(p.newSnapshotLocked(cfg))
}

// redisReaderGetter adapts RedisReader (which uses GetString) to the narrow
// redisGetter interface expected by TapConsumer. Fail-open: GetString's
// underlying implementation already swallows errors.
type redisReaderGetter struct{ r RedisReader }

func (g redisReaderGetter) Get(ctx context.Context, key string) (string, error) {
	if g.r == nil {
		return "", nil
	}
	return g.r.GetString(ctx, key), nil
}

// buildTapConsumerConfig builds a TapConsumerConfig from the pipeline config.
func buildTapConsumerConfig(cfg *PipelineConfig) *TapConsumerConfig {
	return &TapConsumerConfig{
		Enabled:          cfg.TapConsumerEnabled,
		SignalScore:      cfg.TapConsumerScore,
		RedisTimeout:     durationMillis(cfg.TapConsumerRedisTimeout, 50),
		CacheTTL:         durationSeconds(cfg.TapConsumerCacheTTL, 60),
		MaxAge:           durationSeconds(cfg.TapConsumerMaxAge, 300),
		NegativeCacheTTL: durationSeconds(cfg.TapConsumerNegativeCacheTTL, 5),
	}
}

// buildJA4TConsumerConfig builds a JA4TConsumerConfig from the pipeline config.
// The blocklist slice is materialised into a set for O(1) lookups on the hot path.
func buildJA4TConsumerConfig(cfg *PipelineConfig) *JA4TConsumerConfig {
	blocklist := make(map[string]bool, len(cfg.JA4TBlocklist))
	for _, j := range cfg.JA4TBlocklist {
		if j != "" {
			blocklist[j] = true
		}
	}
	return &JA4TConsumerConfig{
		Enabled:          cfg.JA4TConsumerEnabled,
		SignalScore:      cfg.JA4TConsumerScore,
		RedisTimeout:     durationMillis(cfg.JA4TConsumerRedisTimeout, 50),
		CacheTTL:         durationSeconds(cfg.JA4TConsumerCacheTTL, 60),
		NegativeCacheTTL: durationSeconds(cfg.JA4TConsumerNegativeCacheTTL, 5),
		Blocklist:        blocklist,
	}
}

func durationMillis(ms, def int) time.Duration {
	if ms <= 0 {
		ms = def
	}
	return time.Duration(ms) * time.Millisecond
}

func durationSeconds(s, def int) time.Duration {
	if s <= 0 {
		s = def
	}
	return time.Duration(s) * time.Second
}

// beaconingWorker processes beaconing jobs from the bounded channel (F-002).
// Runs in a single goroutine — the channel buffer absorbs bursts and
// non-blocking sends prevent the pipeline from blocking on a saturated worker.
// JA4PROXY-2026-0090: bound to ctx so it exits on shutdown instead of blocking
// forever on the never-closed channel and leaking the Pipeline via closure.
func (p *Pipeline) beaconingWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-p.beaconingJobs:
			// JA4PROXY-2026-0088: read the current detector under the lock —
			// ReplaceConfig() swaps p.beaconing on hot reload.
			p.mu.RLock()
			beaconing := p.beaconing
			p.mu.RUnlock()
			beaconing.MaybeRecord(job.ctx, job.conn, job.action)
		}
	}
}

// auditWorker processes mesh drift audit jobs from a bounded channel.
// Prevents unbounded goroutine growth when Redis is slow.
// JA4PROXY-2026-0090: bound to ctx so it exits on shutdown instead of blocking
// forever on the never-closed channel and leaking the Pipeline via closure.
func (p *Pipeline) auditWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-p.auditJobs:
			p.auditDecision(job.ctx, job.ip, job.currentScore)
		}
	}
}

// asyncScoringWorkers is the fixed fan-out of goroutines draining workChan.
// phase-306 (from PR #95): a single scoring goroutine bottlenecks throughput on
// a multi-core box. This is a *bounded* pool (a fixed constant, not scaled by
// request volume) so it cannot become a resource-exhaustion vector itself.
const asyncScoringWorkers = 32

// StartBackgroundWorkers starts all async background workers. All are bound to
// ctx and exit when it is cancelled (JA4PROXY-2026-0090) — including the
// beaconing and audit workers, which were previously started at construction
// with no stop path.
func (p *Pipeline) StartBackgroundWorkers(ctx context.Context) {
	// Phase 879a ([STATE-01]): warm zero-RTT dial & ban caches before setting
	// bgCtx so steady-state hot-path evaluation performs zero Redis RTTs.
	p.refreshHotPathCaches(ctx)

	p.mu.Lock()
	p.bgCtx = ctx
	p.bgRunning.Store(true)
	go func() {
		<-ctx.Done()
		p.bgRunning.Store(false)
	}()
	for i := 0; i < asyncScoringWorkers; i++ {
		go p.runAsyncScoringLoop(ctx)
	}
	go p.beaconingWorker(ctx)
	go p.auditWorker(ctx)
	go p.hotPathCacheRefreshLoop(ctx)

	// JA4PROXY-2026-0089 (Phase 251a): enrichment workers use child contexts
	// so ReplaceConfig can cancel and restart them individually on config reload.
	dnsCtx, dnsCancel := context.WithCancel(ctx)
	p.dnsCancel = dnsCancel
	p.dnsEnrichment.Start(dnsCtx)

	abuseCtx, abuseCancel := context.WithCancel(ctx)
	p.abuseCancel = abuseCancel
	p.abuseipdb.Start(abuseCtx)

	rdapCtx, rdapCancel := context.WithCancel(ctx)
	p.rdapCancel = rdapCancel
	p.rdap.Start(rdapCtx)

	feedCtx, feedCancel := context.WithCancel(ctx)
	p.feedCancel = feedCancel
	p.feedDownloader.Start(feedCtx) // phase-309 WP-6: periodic blocklist feed refresh
	p.feedCtxDone()
	p.mu.Unlock()
}

func (p *Pipeline) feedCtxDone() {}

// SetCachedDial updates the zero-RTT atomic dial mirror (called by PubSub and
// background refresh, Phase 879a/879b).
func (p *Pipeline) SetCachedDial(dial int) {
	switch {
	case dial <= 0:
		p.cachedDial.Store(0)
	case dial >= 100:
		p.cachedDial.Store(100)
	default:
		p.cachedDial.Store(int32(dial))
	}
}

// GetCachedDial returns the zero-RTT atomic dial mirror.
func (p *Pipeline) GetCachedDial() int {
	return int(p.cachedDial.Load())
}

// CircuitBreakerAllow reports whether the pipeline's circuit breaker currently
// permits optional hot-path Redis I/O (such as connection-lifecycle counters or
// script reloads) without consuming the single half-open probe slot.
func (p *Pipeline) CircuitBreakerAllow() bool {
	if p == nil {
		return true
	}
	snap := p.snapshot.Load()
	cb := p.circuitBreaker
	if snap != nil && snap.circuitBreaker != nil {
		cb = snap.circuitBreaker
	}
	if cb == nil {
		return true
	}
	if p.bgActive() {
		return cb.State() == StateClosed
	}
	return cb.State() != StateOpen
}

// SetLocalBan upserts an IP into the zero-RTT ban mirror and evicts any
// cached decision for ip immediately (Phase 879a/879b).
func (p *Pipeline) SetLocalBan(ip, value string, ttl time.Duration) {
	if ip == "" {
		return
	}
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	p.localBansMu.Lock()
	if p.localBans == nil {
		p.localBans = make(map[string]localBanEntry)
	}
	if p.localBanMod == nil {
		p.localBanMod = make(map[string]uint64)
	}
	p.localBanSeq++
	p.localBanMod[ip] = p.localBanSeq
	p.localBans[ip] = localBanEntry{value: value, expiresAt: exp}
	p.localBansMu.Unlock()
	p.InvalidateDecisionCacheForIP(ip)
}

// DeleteLocalBan removes ip from the zero-RTT ban mirror and evicts its
// cached decision (Phase 879a/879b).
func (p *Pipeline) DeleteLocalBan(ip string) {
	if ip == "" {
		return
	}
	p.localBansMu.Lock()
	if p.localBanMod == nil {
		p.localBanMod = make(map[string]uint64)
	}
	p.localBanSeq++
	p.localBanMod[ip] = p.localBanSeq
	delete(p.localBans, ip)
	p.localBansMu.Unlock()
	p.InvalidateDecisionCacheForIP(ip)
}

// LocalBanCount returns the number of non-expired entries currently held in
// the zero-RTT in-memory ban mirror without issuing a Redis SCAN.
func (p *Pipeline) LocalBanCount() int {
	if p == nil {
		return 0
	}
	now := time.Now()
	p.localBansMu.RLock()
	defer p.localBansMu.RUnlock()
	n := 0
	for _, entry := range p.localBans {
		if entry.expiresAt.IsZero() || now.Before(entry.expiresAt) {
			n++
		}
	}
	return n
}

func (p *Pipeline) applyScannedBans(bans map[string]string, seqBefore uint64) {
	next := make(map[string]localBanEntry, len(bans))
	for ip, val := range bans {
		next[ip] = localBanEntry{value: val}
	}
	var evicted []string
	p.localBansMu.Lock()
	prev := p.localBans
	// Preserve any SetLocalBan/DeleteLocalBan mutations committed while ScanActiveBans ran.
	for ip, modSeq := range p.localBanMod {
		if modSeq > seqBefore {
			if cur, exists := prev[ip]; exists {
				next[ip] = cur
			} else {
				delete(next, ip)
			}
		} else {
			delete(p.localBanMod, ip)
		}
	}
	for ip := range prev {
		if _, stillBanned := next[ip]; !stillBanned {
			evicted = append(evicted, ip)
		}
	}
	for ip := range next {
		if _, wasBanned := prev[ip]; !wasBanned {
			evicted = append(evicted, ip)
		}
	}
	p.localBans = next
	p.localBansMu.Unlock()
	p.banMirrorWarm.Store(true)
	for _, ip := range evicted {
		p.InvalidateDecisionCacheForIP(ip)
	}
}

func (p *Pipeline) refreshHotPathCaches(ctx context.Context) {
	if p.redis == nil {
		return
	}
	cb := p.circuitBreaker
	if cb != nil && !cb.AllowExecution() {
		return
	}
	p.SetCachedDial(p.redis.GetDial(ctx))
	if sc, ok := p.redis.(banScanner); ok {
		p.localBansMu.RLock()
		seqBefore := p.localBanSeq
		p.localBansMu.RUnlock()
		if bans, err := sc.ScanActiveBans(ctx); err == nil {
			p.applyScannedBans(bans, seqBefore)
		}
	}
}

func (p *Pipeline) hotPathCacheRefreshLoop(ctx context.Context) {
	dialTicker := time.NewTicker(2 * time.Second)
	banTicker := time.NewTicker(5 * time.Second)
	defer dialTicker.Stop()
	defer banTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-dialTicker.C:
			if p.redis != nil && (p.circuitBreaker == nil || p.circuitBreaker.AllowExecution()) {
				p.SetCachedDial(p.redis.GetDial(ctx))
			}
		case <-banTicker.C:
			if p.redis != nil && (p.circuitBreaker == nil || p.circuitBreaker.AllowExecution()) {
				if sc, ok := p.redis.(banScanner); ok {
					p.localBansMu.RLock()
					seqBefore := p.localBanSeq
					p.localBansMu.RUnlock()
					if bans, err := sc.ScanActiveBans(ctx); err == nil {
						p.applyScannedBans(bans, seqBefore)
					}
				}
			}
		}
	}
}

func (p *Pipeline) bgActive() bool {
	return p.bgRunning.Load()
}

func (p *Pipeline) effectiveDial(ctx context.Context, snap *PipelineSnapshot) int {
	if p.redis == nil {
		return 0
	}
	if p.bgActive() {
		return int(p.cachedDial.Load())
	}
	cb := p.circuitBreaker
	if snap != nil && snap.circuitBreaker != nil {
		cb = snap.circuitBreaker
	}
	if cb != nil && !cb.AllowExecution() {
		return int(p.cachedDial.Load())
	}
	d := p.redis.GetDial(ctx)
	p.SetCachedDial(d)
	return d
}

// lookupBan returns (banVal, circuitOpen). Checks the zero-RTT local mirror
// first; when warmed by StartBackgroundWorkers it never hits Redis on the
// hot path (Phase 879a, [STATE-01]).
func (p *Pipeline) lookupBan(ctx context.Context, ip string, snap *PipelineSnapshot) (string, bool) {
	if ip == "" {
		return "", false
	}
	now := time.Now()
	p.localBansMu.RLock()
	entry, ok := p.localBans[ip]
	p.localBansMu.RUnlock()
	if ok {
		if entry.expiresAt.IsZero() || now.Before(entry.expiresAt) {
			return entry.value, false
		}
		p.DeleteLocalBan(ip)
	}
	if p.banMirrorWarm.Load() || p.redis == nil {
		return "", false
	}
	var cb *CircuitBreaker
	if snap != nil {
		cb = snap.circuitBreaker
	}
	if cb != nil && !cb.AllowExecution() {
		return "", true
	}
	val := p.redis.GetString(ctx, "ban:"+ip)
	if val != "" && cb != nil {
		cb.RecordSuccess()
	}
	return val, false
}

// ShouldFailOpen reports whether the pipeline should fail open for a given subsystem.
func (snap *PipelineSnapshot) ShouldFailOpen(subsystem string) bool {
	if snap == nil || snap.cfg == nil {
		return true // Default safe transparent inline proxy behavior
	}
	if snap.cfg.SubsystemsFailOpen != nil {
		if val, exists := snap.cfg.SubsystemsFailOpen[subsystem]; exists {
			return val
		}
	}
	if snap.cfg.FailOpen == nil {
		return true
	}
	return *snap.cfg.FailOpen
}

// ShouldFailOpen reports whether the pipeline should fail open for a given subsystem.
func (p *Pipeline) ShouldFailOpen(subsystem string) bool {
	return p.snapshot.Load().ShouldFailOpen(subsystem)
}

// CircuitBreaker returns the pipeline's circuit breaker instance.
func (p *Pipeline) CircuitBreaker() *CircuitBreaker {
	return p.circuitBreaker
}

// Process runs a connection through the full pipeline and returns the result.
// It never panics; all module errors are caught and logged.
func (p *Pipeline) Process(ctx context.Context, conn *ConnectionContext) *PipelineResult {
	// phase-827: stamp the dial on whatever result comes back.
	//
	// PipelineResult is built at nine different return points and only the
	// full-scoring one set Dial, so every early return — including all three
	// hard-block paths — reported dial 0. That is the field the analytics event
	// carries as ja4proxy.dial_setting, so telemetry showed "dial 0" for
	// connections decided while the dial was 75, which reads as "the proxy is
	// in monitor mode" when it is not.
	//
	// Stamped here rather than at each return site: nine call sites is nine
	// chances to forget, and a tenth will be added eventually.
	res := p.process(ctx, conn)
	if res != nil && res.Dial == 0 && p.redis != nil {
		res.Dial = p.effectiveDial(ctx, p.snapshot.Load())
	}
	// Phase 875c: stamp JA4X on early-return results (hard blocks, bypasses,
	// policy fast-paths) the same way Dial is stamped — the full-scoring path
	// sets it explicitly, but the nine early returns would otherwise drop the
	// fingerprint the synchronous extraction already resolved.
	if res != nil && res.JA4X == "" {
		res.JA4X = conn.JA4X
	}
	return res
}

func (p *Pipeline) process(ctx context.Context, conn *ConnectionContext) *PipelineResult {
	snap := p.snapshot.Load()

	// Phase 875c: extract JA4X synchronously — before the hard-block checks
	// and before the workChan hand-off. The write happens-before both the
	// channel send and Process's return (same goroutine), so the async worker
	// and HandleConn's telemetry reads can never race it; the old extraction
	// inside processInternalWithSnapshot raced HandleConn's conn.JA4X read.
	if conn.JA4X == "" && len(conn.ClientCertificate) > 0 {
		conn.JA4X = ja4tls.ExtractJA4X(conn.ClientCertificate)
	}

	// ── Step 5a: stateless incident hard blocks + unconditional SSLv3 ─────
	if block, reason := p.checkHardBlocksWithSnapshot(conn, snap); block {
		return &PipelineResult{Action: "block", Score: 100, BypassReason: reason}
	}

	// ── Step 5b: declarative connection policy (phase-875b/875c) ──────────
	// Evaluate is lock-free and zero-alloc; it populates policyAction,
	// policyBypassTLSEnforcer, policyMatchTag, policyEpoch and the inline
	// policy telemetry on conn synchronously, BEFORE the workChan hand-off.
	var policyDec PolicyDecision
	if snap != nil && snap.policyEngine != nil && !conn.policyEvaluated {
		policyDec = snap.policyEngine.Evaluate(conn)
	}
	// Enforced terminal block/tarpit verdicts — from a rule match or from
	// default_action — return immediately, bypassing BOTH the queue and the
	// cache (PHASE_875.md :249). Shadow-mode verdicts are counterfactual only
	// and must not act.
	if policyDec.Evaluated && !policyDec.Shadow &&
		(policyDec.Action == "block" || policyDec.Action == "tarpit") {
		reason := "policy:default"
		if policyDec.RuleName != "" {
			reason = "policy:" + policyDec.RuleName
		}
		return &PipelineResult{
			Action:       policyDec.Action,
			Bypassed:     false,
			BypassReason: reason,
			Score:        100,
		}
	}

	// ── Step 5c: single-eval TLS enforcement (JA4PROXY-2026-0115) ─────────
	// Evaluated synchronously before workChan enqueue so legacy TLS versions
	// (TLS 1.0/1.1) and prohibited weak ciphers cannot fail open to "allow"
	// under queue saturation. CheckWithInfo runs exactly once; non-hard-block
	// signals are stashed on conn.tlsSignals so the async worker never
	// re-evaluates or double-counts shadow metrics (JA4PROXY-2026-0037
	// TOCTOU). Skipped ONLY when the matched policy rule carries
	// bypass_tls_enforcer: true (PHASE_875.md :180, :254).
	if snap != nil && snap.tlsEnforcer != nil && !conn.policyBypassTLSEnforcer {
		tlsSigs, hardBlock := snap.tlsEnforcer.CheckWithInfo(conn)
		if hardBlock {
			result := &PipelineResult{
				Action:       "block",
				Bypassed:     false,
				BypassReason: "tls_enforcement",
				Score:        100,
				Signals:      tlsSigs,
			}
			p.cacheResultWithSnapshot(conn, snap, result)
			return result
		}
		conn.tlsSignals = tlsSigs
		conn.tlsEvaluated = true
	}

	// ── Step 6: stateful incident hard blocks — ALWAYS beat allow & cache ─
	// Phase 878d ([SEC-03]): ban:{ip} and BlocklistManager.Check MUST run
	// strictly BEFORE DecisionCache.Get so a warm allow verdict can never
	// bypass an operator ban or refreshed threat-intel blocklist.
	// JA4PROXY-2026-0094 (phase-520) / JA4PROXY-2026-0037 single-eval guard:
	// Check() is still called exactly once per connection and stashed on conn.
	if conn.ClientIP != "" && (p.redis != nil || p.banMirrorWarm.Load()) {
		banVal, circuitOpen := p.lookupBan(ctx, conn.ClientIP, snap)
		if circuitOpen {
			if snap.ShouldFailOpen("redis_failure") {
				metrics.FailOpenEventsTotal.WithLabelValues("redis_failure").Inc()
			} else {
				metrics.FailClosedEventsTotal.WithLabelValues("redis_failure").Inc()
				return &PipelineResult{Action: "block", Score: 100, BypassReason: "redis_failure_fail_closed"}
			}
		} else if banVal != "" {
			reason := "manual_ban"
			if strings.HasPrefix(banVal, tapEnforcedBanValuePrefix) {
				reason = "tap_enforce_ban"
			}
			result := &PipelineResult{Action: "block", Score: 100, BypassReason: reason}
			p.cacheResultWithSnapshot(conn, snap, result)
			return result
		}
	}

	startBL := time.Now()
	var blSigs []RiskSignal
	var blHardBlock bool
	if snap != nil && snap.blocklists != nil {
		blSigs, blHardBlock = snap.blocklists.Check(conn.ParsedIP)
	}
	p.measure("blocklist", startBL)
	conn.blocklistSignals = blSigs
	if blHardBlock {
		result := &PipelineResult{Action: "block", Score: 100, BypassReason: "blocklist"}
		p.cacheResultWithSnapshot(conn, snap, result)
		return result
	}

	// ── Step 7: epoch-fenced enrichment decision cache lookup ─────────────
	// Skipped for policy allow verdicts — allow never reads or writes the
	// cache — and when no JA4 was parsed. On non-hard-block cache hits,
	// fresh per-connection evaluators (SNIAnalyzer, RateLimiter + offense
	// escalation, BeaconingDetector get+record) ALWAYS execute (Phase 878d,
	// [SEC-03]).
	if conn.JA4 != "" && conn.policyAction != "allow" {
		key := decisionCacheKey(conn.ClientIP, conn.JA4)
		if snap != nil {
			key.Epoch = snap.cacheEpoch
		}
		key.Tag = conn.policyMatchTag
		if res, hit := p.cache.Get(key); hit {
			res.Signals = overlayFreshTelemetry(res.Signals, conn)
			res.JA4X = conn.JA4X
			if p.redis != nil {
				res.Dial = p.effectiveDial(ctx, snap)
			}
			if res.Action != "block" && res.Action != "ban" && snap != nil {
				var strippedDynamic bool
				base := make([]RiskSignal, 0, len(res.Signals))
				for _, s := range res.Signals {
					if isDynamicPerConnSignal(s.Name) {
						strippedDynamic = true
						continue
					}
					base = append(base, s)
				}
				var dynamic []RiskSignal
				dynamic = append(dynamic, conn.blocklistSignals...)
				if snap.sniAnalyzer != nil {
					startSNI := time.Now()
					dynamic = append(dynamic, snap.sniAnalyzer.Analyze(conn.SNI)...)
					p.measure("sni", startSNI)
				}
				redisOK := snap.circuitBreaker == nil ||
					(p.bgActive() && snap.circuitBreaker.State() == StateClosed) ||
					(!p.bgActive() && snap.circuitBreaker.AllowExecution())
				var rlSigs []RiskSignal
				if redisOK && snap.rateLimiter != nil {
					startRL := time.Now()
					rlSigs = snap.rateLimiter.Check(ctx, conn.ClientIP, conn.JA4)
					dynamic = append(dynamic, rlSigs...)
					p.measure("rate_limiter", startRL)
				}
				if redisOK && len(rlSigs) > 0 && snap.offenseCounter != nil {
					count, _ := snap.offenseCounter.Increment(ctx, conn.ClientIP)
					if escalated, _ := snap.offenseCounter.EscalatedAction(ctx, conn.ClientIP); escalated != "" {
						metrics.OffenseEscalationsTotal.WithLabelValues(escalated).Inc()
						if escalated == "ban" && p.redis != nil {
							banTTL := time.Duration(snap.cfg.AutoEscalate.BanHours) * time.Hour
							banKey := fmt.Sprintf("ban:%s", conn.ClientIP)
							reason := fmt.Sprintf(`{"reason":"auto_escalation","offense_count":%d,"auto":true}`, count)
							p.redis.SetString(ctx, banKey, reason, snap.cfg.AutoEscalate.BanHours*3600)
							p.SetLocalBan(conn.ClientIP, reason, banTTL)
						}
						return &PipelineResult{Action: escalated, Score: 100, BypassReason: "auto_escalation", Dial: res.Dial} //nolint:gosec
					}
				}
				if redisOK && snap.beaconing != nil {
					startBeac := time.Now()
					if sig := snap.beaconing.GetSignal(ctx, conn); sig != nil {
						dynamic = append(dynamic, *sig)
					}
					p.measure("beaconing", startBeac)
				}
				if strippedDynamic || len(dynamic) > 0 {
					combined := append(base, dynamic...)
					if snap.scorer != nil && snap.decider != nil {
						assessment := snap.scorer.Score(combined)
						res.Score = assessment.TotalScore
						res.Action = snap.decider.Decide(res.Score, res.Dial)
						res.Counterfactuals = snap.decider.Counterfactuals(res.Score, []int{25, 50, 75, 100})
						res.Signals = combined
					} else {
						res.Signals = combined
					}
				} else if snap.decider != nil {
					if recalc := snap.decider.Decide(res.Score, res.Dial); recalc != res.Action {
						res.Action = recalc
						res.Counterfactuals = snap.decider.Counterfactuals(res.Score, []int{25, 50, 75, 100})
					}
				}
				if snap.beaconing != nil {
					if p.Sync {
						snap.beaconing.MaybeRecord(ctx, conn, res.Action)
					} else {
						select {
						case p.beaconingJobs <- beaconingJob{ctx: ctx, conn: conn, action: res.Action}:
						default:
							metrics.BeaconingJobsDroppedTotal.Inc()
						}
					}
				}
			}
			return res
		}
	}

	// ── Step 8: enforced policy allow fast-path (UNCACHED) ────────────────
	// A terminal allow verdict (rule match or default_action: allow) returns
	// allow WITHOUT touching the cache, so ban:{ip} and feed refreshes take
	// effect on the very next connection (PHASE_875.md :265-267). The Step 7
	// hard blocks above already ran — they always beat allow — and the Step 5c
	// enforcer hard block won unless the rule set bypass_tls_enforcer.
	if policyDec.Evaluated && !policyDec.Shadow && policyDec.Action == "allow" {
		reason := "policy:default_allow"
		if policyDec.RuleName != "" {
			reason = "policy:" + policyDec.RuleName
		}
		return &PipelineResult{
			Action:       "allow",
			Bypassed:     true,
			BypassReason: reason,
		}
	}

	// ── Step 9: scoring hand-off ──────────────────────────────────────────
	if p.Sync {
		return p.processInternalWithSnapshot(ctx, conn, snap)
	}
	select {
	case p.workChan <- workItem{conn: conn, snap: snap}:
	default:
		// JA4PROXY-2026-0073: track workChan saturation for operational visibility.
		metrics.WorkChanDroppedTotal.Inc()
		if snap != nil && !snap.ShouldFailOpen("queue_saturation") {
			metrics.FailClosedEventsTotal.WithLabelValues("queue_saturation").Inc()
			result := &PipelineResult{
				Action:       "block",
				Bypassed:     false,
				BypassReason: "queue_saturation_fail_closed",
				Score:        100,
			}
			p.cacheResultWithSnapshot(conn, snap, result)
			return result
		}
		metrics.FailOpenEventsTotal.WithLabelValues("queue_saturation").Inc()
	}
	// Deferred: scoring is queued, not done. The zero score here is "not yet
	// evaluated", not "evaluated as harmless" — see PipelineResult.Deferred.
	return &PipelineResult{Action: "allow", Score: 0, Deferred: true}
}

func (p *Pipeline) processInternal(ctx context.Context, conn *ConnectionContext) *PipelineResult {
	return p.processInternalWithSnapshot(ctx, conn, p.snapshot.Load())
}

func (p *Pipeline) processInternalWithSnapshot(ctx context.Context, conn *ConnectionContext, snap *PipelineSnapshot) *PipelineResult {
	// Phase 842: Operate entirely on immutable snap with zero locks.
	if snap == nil {
		snap = p.snapshot.Load()
	}
	cfg := snap.cfg
	scorer := snap.scorer
	decider := snap.decider
	tlsEnforcer := snap.tlsEnforcer
	sniAnalyzer := snap.sniAnalyzer
	rateLimiter := snap.rateLimiter
	tcpAnalyzer := snap.tcpAnalyzer
	asnClassifier := snap.asnClassifier
	dnsEnrichment := snap.dnsEnrichment
	beaconing := snap.beaconing
	abuseipdb := snap.abuseipdb
	rdap := snap.rdap
	tapConsumer := snap.tapConsumer
	ja4tConsumer := snap.ja4tConsumer
	offenseCounter := snap.offenseCounter
	ja4xBlacklist := snap.ja4xBlacklist

	// ── 1. HARD BLOCKS (Blacklists, etc.)
	if block, reason := p.checkHardBlocksWithSnapshot(conn, snap); block {
		if p.log.IsLevelEnabled(logrus.DebugLevel) {
			p.log.WithFields(logrus.Fields{
				"ip":     conn.ClientIP,
				"ja4":    conn.JA4,
				"reason": reason,
			}).Debug("pipeline: hard block")
		}
		return &PipelineResult{
			Action:       "block",
			Bypassed:     false,
			BypassReason: reason,
			Score:        100,
		}
	}

	// Phase 875c: JA4X extraction moved to process() (synchronous, before the
	// workChan hand-off) — the async path must never mutate conn fields.
	// conn.JA4X is already populated here when a client certificate was
	// presented; the whitelist bypass and blacklist signal below read it.

	// ── 1b. BLOCKLIST + MANUAL BAN (phase-231a / JA4PROXY-2026-0094) ─────────
	// Both hard blocks were evaluated here in earlier revisions. Phase 520
	// (JA4PROXY-2026-0094) moved them into Process(), synchronously, before
	// the async enqueue — a saturated workChan meant this function, and these
	// checks, were never reached at all, so a banned/blocklisted IP was
	// forwarded. Process() has already run the blocklist manager's single Check
	// call and short-circuited on a hard block (so reaching this point means
	// it was not a hard block), and (b) checked "ban:{ip}" and short-circuited
	// on a hit. We reuse the cached blocklist signals rather than invoking the
	// blocklist manager's check a second time, which would reintroduce the
	// JA4PROXY-2026-0037 TOCTOU (two calls straddling a PubSub feed reload
	// disagreeing on the same connection).
	blSigs := conn.blocklistSignals

	// ── 2. BYPASS CHECKS (Whitelists, etc.) ──────────────────────────────────────────────────
	if bypass, reason := p.checkBypassesWithSnapshot(conn, snap); bypass {
		if p.log.IsLevelEnabled(logrus.DebugLevel) {
			p.log.WithFields(logrus.Fields{
				"ip":     conn.ClientIP,
				"ja4":    conn.JA4,
				"bypass": reason,
			}).Debug("pipeline: bypass")
		}
		return &PipelineResult{
			Action:       "allow",
			Bypassed:     true,
			BypassReason: reason,
		}
	}
	// ── 2. DIAL (zero-RTT mirror when background workers active) ──────────
	dial := p.effectiveDial(ctx, snap)

	// ── 3. SIGNAL COLLECTION ─────────────────────────────────────────────
	var signals []RiskSignal

	// Blocklist scored signals (from the single Check() above).
	signals = append(signals, blSigs...)

	// TLS enforcement (phase-875a). Process() ran TLSEnforcer.CheckWithInfo
	// once and stashed non-hard-block results on conn.tlsSignals (a hard block
	// short-circuits in Process(), so reaching here means it was not one). When
	// tlsEvaluated we consume the stash instead of re-evaluating — a second call
	// would reintroduce the JA4PROXY-2026-0037 TOCTOU and double-count shadow
	// metrics. When tlsEvaluated is false (direct callers of processInternal,
	// e.g. tests) we fall back to evaluating once here.
	tlsVer := uint16(conn.TLSVersion) // #nosec G115 -- TLS version is always in uint16 range
	if tlsEnforcer != nil {
		if conn.tlsEvaluated {
			signals = append(signals, conn.tlsSignals...)
		} else if tlsSigs, hardBlock := tlsEnforcer.CheckWithInfo(conn); hardBlock {
			return &PipelineResult{Action: "block", Score: 100, BypassReason: "tls_enforcement"}
		} else {
			signals = append(signals, tlsSigs...)
		}
	}

	// Phase 875b: policy flag/score signals (non-terminal Step 5b matches).
	// Evaluate ran exactly once in Process() and appended them to conn's
	// inline telemetry; fold them in here so the scorer sees each exactly
	// once. PolicySignals() is zero-alloc on the common path (slices the
	// inline array). Shadow mode appends nothing, so this is a no-op there.
	if conn.policyEvaluated {
		signals = append(signals, conn.PolicySignals()...)
	}

	// Phase 203b — JA4 prefix vs negotiated TLS version mismatch.
	if conn.JA4 != "" {
		if sig := tlsEnforcer.CheckJA4TLSMismatch(conn.JA4, tlsVer); sig != nil {
			signals = append(signals, *sig)
		}
	}

	// Phase 203a — TAP-consumed OS mismatch. Fail-open; disabled by default.
	if sig := tapConsumer.GetSignal(ctx, conn.ClientIP, conn.JA4); sig != nil {
		signals = append(signals, *sig)
	}

	// Phase 316c — TAP-consumed JA4T blocklist. Fail-open; disabled and
	// empty-blocklist by default, so silent until an operator opts in.
	if sig := ja4tConsumer.GetSignal(ctx, conn.ClientIP); sig != nil {
		signals = append(signals, *sig)
	}

	// JA4X blacklist signal (non-hard-block case). Config read from the
	// snapshot taken at function entry (JA4PROXY-2026-0088).
	ja4xEnabled := cfg.JA4XEnabled
	ja4xBlockingEnabled := cfg.JA4XBlockingEnabled
	blacklistScore := cfg.JA4XBlacklistScore
	if conn.JA4X != "" && ja4xEnabled && !ja4xBlockingEnabled {
		if blacklistScore == 0 {
			blacklistScore = 80
		}
		if ja4xBlacklist[conn.JA4X] {
			signals = append(signals, RiskSignal{
				Name:   "ja4x_blacklist",
				Score:  blacklistScore,
				Reason: "JA4X fingerprint in blacklist",
			})
		}
	}

	// SNI analysis
	startSNI := time.Now()
	signals = append(signals, sniAnalyzer.Analyze(conn.SNI)...)
	p.measure("sni", startSNI)

	// Rate limiter
	startRL := time.Now()
	rlSignals := rateLimiter.Check(ctx, conn.ClientIP, conn.JA4)
	signals = append(signals, rlSignals...)
	p.measure("rate_limiter", startRL)

	// Auto-escalation (phase-248): if rate limiter fired, increment offense counter.
	if len(rlSignals) > 0 && offenseCounter != nil {
		count, _ := offenseCounter.Increment(ctx, conn.ClientIP)
		if escalated, _ := offenseCounter.EscalatedAction(ctx, conn.ClientIP); escalated != "" {
			p.log.WithFields(logrus.Fields{
				"event.action":             "offense_escalation",
				"client.ip":                conn.ClientIP,
				"offense.count":            count,
				"offense.escalated_action": escalated,
			}).Warn("offense escalation")
			metrics.OffenseEscalationsTotal.WithLabelValues(escalated).Inc()
			if escalated == "ban" {
				banKey := fmt.Sprintf("ban:%s", conn.ClientIP)
				reason := fmt.Sprintf(
					`{"reason":"auto_escalation","offense_count":%d,"auto":true}`, count)
				p.redis.SetString(ctx, banKey, reason, cfg.AutoEscalate.BanHours*3600)
			}
			return &PipelineResult{Action: escalated, Score: 100, BypassReason: "auto_escalation"} //nolint:gosec // G101 false positive: "auto_escalation" is a status label, not a credential
		}
	}

	// TCP analyzer
	startTCP := time.Now()
	signals = append(signals, tcpAnalyzer.Analyze(ctx, conn)...)
	p.measure("tcp_analyzer", startTCP)

	// ASN classification
	startASN := time.Now()
	// ClassifyAndLookup rather than Classify: the same traversal also yields
	// the ASN and organisation, which the connection event carries downstream
	// (phase-827). No extra DB read.
	// Phase 875c: provenance goes on the PipelineResult, NEVER on conn — the
	// async worker writing conn.ASN raced HandleConn's provisional-event read.
	asnSignals, asnNum, asnOrg := asnClassifier.ClassifyAndLookup(conn.ClientIP)
	signals = append(signals, asnSignals...)
	p.measure("asn", startASN)

	// Datacenter policy enforcement (Phase 249) — runs immediately after ASN classification.
	// ASN data is not available at bypass-check time, so this lives here.
	// When action is "score" (default), the block is skipped entirely.
	if dc := cfg.DatacenterPolicy; dc.Action == "tarpit" || dc.Action == "block" {
		if isDatacenter, asn := asnClassifier.IsDatacenter(conn.ClientIP); isDatacenter {
			excepted := false
			for _, exASN := range dc.Exceptions {
				if uint32(exASN) == asn { //nolint:gosec // ASN numbers are IANA-defined 32-bit values; config type is uint for yaml convenience
					excepted = true
					break
				}
			}
			if !excepted {
				if dc.LogActions {
					p.log.WithFields(logrus.Fields{
						"event.action":           "datacenter_policy",
						"client.ip":              conn.ClientIP,
						"network.asn":            asn,
						"ja4proxy.policy.action": dc.Action,
					}).Warn("datacenter policy applied")
				}
				metrics.DatacenterPolicyActionsTotal.WithLabelValues(dc.Action, "false").Inc()
				return &PipelineResult{
					Action:       dc.Action,
					Score:        100,
					BypassReason: "datacenter_policy",
				}
			}
			// Excepted ASN — log and continue to scorer.
			metrics.DatacenterPolicyActionsTotal.WithLabelValues(dc.Action, "true").Inc()
		}
	}

	// DNS enrichment (cached result; lookup happens async)
	var sig *RiskSignal
	startDNS := time.Now()
	sig = dnsEnrichment.GetSignal(ctx, conn)
	p.measure("dns", startDNS)
	if sig != nil {
		signals = append(signals, *sig)
	}

	// Beaconing detection
	startBeac := time.Now()
	sig = beaconing.GetSignal(ctx, conn)
	p.measure("beaconing", startBeac)
	if sig != nil {
		signals = append(signals, *sig)
	}

	// AbuseIPDB
	startAbuse := time.Now()
	sig = abuseipdb.GetSignal(conn.ClientIP)
	p.measure("abuseipdb", startAbuse)
	if sig != nil {
		signals = append(signals, *sig)
	}

	// RDAP — needs interim score to decide whether to enqueue
	interimAssessment := scorer.Score(signals)
	startRDAP := time.Now()
	signals = append(signals, rdap.GetSignals(ctx, conn, interimAssessment.TotalScore)...)
	p.measure("rdap", startRDAP)

	// Analytics signals
	startAnal := time.Now()
	signals = append(signals, GetAnalyticsSignals(ctx, p.redis, conn.ClientIP, p.log)...)
	p.measure("analytics", startAnal)

	// ── 4. COMPOSITE SCORING ─────────────────────────────────────────────
	assessment := scorer.Score(signals)

	// Mesh Drift Detection (async, bounded worker pool)
	if assessment.TotalScore > 0 {
		select {
		case p.auditJobs <- auditJob{ctx: ctx, ip: conn.ClientIP, currentScore: assessment.TotalScore}:
		default:
			metrics.AuditJobsDroppedTotal.Inc()
		}
	}

	// ── 5. ACTION DECISION ───────────────────────────────────────────────
	action := decider.Decide(assessment.TotalScore, dial)

	// Record beaconing timestamp (bounded worker, F-002; synchronous in Sync mode)
	if beaconing != nil {
		if p.Sync {
			beaconing.MaybeRecord(ctx, conn, action)
		} else {
			select {
			case p.beaconingJobs <- beaconingJob{ctx: ctx, conn: conn, action: action}:
			default:
				// Worker saturated — drop rather than block the pipeline (JA4PROXY-2026-0102)
				metrics.BeaconingJobsDroppedTotal.Inc()
			}
		}
	}

	// phase-828a: compute counterfactuals at every dial, not only at dial 0.
	//
	// These were previously gated on `dial == 0` ("for monitor-mode logging"),
	// which produced them in exactly the deployment where they matter least — a
	// preview of switching enforcement on — and never in an enforcing one,
	// where the live questions are "what would I catch at 100" and, more
	// importantly, "what would I stop blocking if I dropped to 50".
	//
	// The cost of removing the gate is four ActionDecider.Decide calls, each a
	// threshold comparison over a fixed list, on a path that has already done
	// the scoring. Benchmarked at 259ns/op with zero allocations — not
	// measurable next to the signal collection above it.
	counterfactuals := decider.Counterfactuals(assessment.TotalScore, []int{25, 50, 75, 100})

	if p.log.IsLevelEnabled(logrus.DebugLevel) {
		p.log.WithFields(logrus.Fields{
			"ip":     conn.ClientIP,
			"ja4":    conn.JA4,
			"score":  assessment.TotalScore,
			"dial":   dial,
			"action": action,
		}).Debug("pipeline: decision")
	}

	return &PipelineResult{
		Action:          action,
		Score:           assessment.TotalScore,
		Signals:         assessment.Signals,
		Dial:            dial,
		Counterfactuals: counterfactuals,
		// Phase 875c: per-connection provenance lives on the result, not on
		// conn — the async path never mutates conn fields.
		JA4X:   conn.JA4X,
		ASN:    asnNum,
		ASNOrg: asnOrg,
	}
}

// UpdateSets replaces in-process JA4 maps. Called on startup and pub/sub update.
func (p *Pipeline) UpdateSets(whitelist, blacklist map[string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Whitelist = whitelist
	p.Blacklist = blacklist
	p.snapshot.Store(p.newSnapshotLocked(p.cfg))
}

// UpdateJA4XSets replaces in-process JA4X maps. Called on startup and pub/sub update.
func (p *Pipeline) UpdateJA4XSets(whitelist, blacklist map[string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.JA4XWhitelist = whitelist
	p.JA4XBlacklist = blacklist
	p.snapshot.Store(p.newSnapshotLocked(p.cfg))
}

// UpdateDynamicCIDRs replaces the in-process CIDR blocklist.
func (p *Pipeline) UpdateDynamicCIDRs(cidrs []string) {
	ranger := cidranger.NewPCTrieRanger()
	for _, c := range cidrs {
		_, network, err := net.ParseCIDR(c)
		if err != nil {
			// Handle plain IPs
			ip := net.ParseIP(c)
			if ip != nil {
				mask := 32
				if ip.To4() == nil {
					mask = 128
				}
				_, network, _ = net.ParseCIDR(fmt.Sprintf("%s/%d", c, mask))
			}
		}
		if network != nil {
			_ = ranger.Insert(cidranger.NewBasicRangerEntry(*network))
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dynamicCIDR = ranger
	p.snapshot.Store(p.newSnapshotLocked(p.cfg))
}

// CheckBypasses returns (true, reason) if the connection matches an ALLOW bypass.
func (p *Pipeline) CheckBypasses(conn *ConnectionContext) (bool, string) {
	snap := p.snapshot.Load()
	return p.checkBypassesWithSnapshot(conn, snap)
}

func (p *Pipeline) checkBypassesWithSnapshot(conn *ConnectionContext, snap *PipelineSnapshot) (bool, string) {
	if snap == nil || snap.cfg == nil {
		return false, ""
	}
	// ALPN browser bypass: h2 or h1 → always allow
	if snap.cfg.ALPNBrowserBypass && (conn.ALPN == "h2" || conn.ALPN == "h1") {
		return true, "alpn_browser"
	}

	// JA4 whitelist bypass
	if snap.cfg.JA4WhitelistBypass && conn.JA4 != "" {
		if snap.whitelist[conn.JA4] {
			return true, "ja4_whitelist"
		}
		// Pattern match: whitelist_patterns are ALPN suffix patterns
		for _, pat := range snap.cfg.WhitelistSuffs {
			if strings.HasSuffix(conn.JA4, pat) || strings.Contains(conn.JA4, pat) {
				return true, "ja4_whitelist_pattern"
			}
		}
	}

	// JA4X whitelist bypass
	if snap.cfg.JA4XWhitelistBypass && conn.JA4X != "" && snap.cfg.JA4XEnabled {
		if snap.ja4xWhitelist[conn.JA4X] {
			return true, "ja4x_whitelist"
		}
	}

	// mTLS bypass: valid client cert
	if snap.cfg.MTLSBypass && conn.HasValidClientCert {
		return true, "mtls"
	}

	// Static IP allowlist bypass
	if snap.cfg.StaticIPAllowlistEnabled && snap.cfg.StaticIPAllowlist[conn.ClientIP] {
		return true, "static_ip"
	}

	return false, ""
}

// CheckHardBlocks returns (true, reason) if the connection must be blocked immediately.
func (p *Pipeline) CheckHardBlocks(conn *ConnectionContext) (bool, string) {
	snap := p.snapshot.Load()
	return p.checkHardBlocksWithSnapshot(conn, snap)
}

func (p *Pipeline) checkHardBlocksWithSnapshot(conn *ConnectionContext, snap *PipelineSnapshot) (bool, string) {
	if snap == nil || snap.cfg == nil {
		return false, ""
	}
	// Phase 875c (PHASE_875.md :243-246): unconditional SSLv3 drop at Step 5a,
	// before policy evaluation — no bypass toggle, and bypass_tls_enforcer
	// gates only Step 5c, never this check. Either the effective version or
	// the raw legacy_version being 0x0300 is sufficient.
	if conn.TLSVersion == 0x0300 || conn.LegacyTLSVersion == 0x0300 {
		return true, "sslv3"
	}
	// JA4 blacklist
	if snap.cfg.JA4BlockingEnabled && conn.JA4 != "" && snap.blacklist[conn.JA4] {
		return true, "ja4_blacklist"
	}

	// JA4X blacklist
	if snap.cfg.JA4XBlockingEnabled && conn.JA4X != "" && snap.cfg.JA4XEnabled {
		if snap.ja4xBlacklist[conn.JA4X] {
			return true, "ja4x_blacklist"
		}
	}

	// Country blacklist
	if snap.cfg.CountryBlockingEnabled && conn.Country != "" && snap.cfg.CountryBlacklist[conn.Country] {
		return true, "country_blacklist"
	}

	// Dynamic CIDR blocklist
	if snap.dynamicCIDR != nil {
		ip := net.ParseIP(conn.ClientIP)
		if ip != nil {
			if contains, err := snap.dynamicCIDR.Contains(ip); err == nil && contains {
				return true, "dynamic_cidr"
			}
		}
	}

	return false, ""
}

// buildTLSEnforcerConfig creates a TLSEnforcerConfig from the pipeline config.
func buildTLSEnforcerConfig(cfg *PipelineConfig) *TLSEnforcerConfig {
	return &TLSEnforcerConfig{
		TLSVersionBypassEnabled: cfg.TLSVersionBypassEnabled,
		BlockTLS10:              cfg.BlockTLS10,
		BlockTLS11:              cfg.BlockTLS11,
		FlagTLS12:               cfg.FlagTLS12,
		BlockWeakCiphers:        cfg.BlockWeakCiphers,
		// Phase 875a: new TLS version policy keys.
		Disabled:          cfg.TLSEnforcerDisabled,
		MinTLSVersion:     cfg.MinTLSVersion,
		MinTLSVersionMode: cfg.MinTLSVersionMode,
		MinTLSVersionAck:  cfg.MinTLSVersionAcknowledged,
		VersionMatchMode:  cfg.VersionMatchMode,
		BlockUnparsedTLS:  cfg.BlockUnparsedTLS,
	}
}

// buildSNIAnalyzerConfig creates an SNIAnalyzerConfig from the pipeline config.
func buildSNIAnalyzerConfig(cfg *PipelineConfig) *SNIAnalyzerConfig {
	return &SNIAnalyzerConfig{
		MissingSNIEnabled:    cfg.MissingSNIEnabled,
		MissingSNIScore:      defaultInt(cfg.MissingSNIScore, 30),
		IPLiteralSNIEnabled:  cfg.IPLiteralSNIEnabled,
		IPLiteralSNIScore:    defaultInt(cfg.IPLiteralSNIScore, 25),
		DGAEnabled:           cfg.DGAEnabled,
		DGAScoreCap:          defaultInt(cfg.DGAScoreCap, 40),
		UnexpectedSNIEnabled: cfg.UnexpectedSNIEnabled,
		UnexpectedSNIScore:   defaultInt(cfg.UnexpectedSNIScore, 15),
		MaliciousSNIEnabled:  cfg.MaliciousSNIEnabled,
		MaliciousSNIScore:    defaultInt(cfg.MaliciousSNIScore, 100),
		ExpectedHostnames:    cfg.ExpectedHostnames,
	}
}

// buildBeaconingConfig creates a BeaconingConfig from the pipeline config.
func buildBeaconingConfig(cfg *PipelineConfig) *BeaconingConfig {
	return &BeaconingConfig{
		Enabled:         cfg.BeaconingEnabled,
		ScoreCap:        cfg.BeaconingScoreCap,
		MinObservations: cfg.BeaconingMinObservations,
		ShortWindowSec:  cfg.BeaconingShortWindowSec,
		LongWindowSec:   cfg.BeaconingLongWindowSec,
	}
}

// buildAbuseIPDBConfig creates an AbuseIPDBConfig from the pipeline config.
func buildAbuseIPDBConfig(cfg *PipelineConfig) *AbuseIPDBConfig {
	return &AbuseIPDBConfig{
		Enabled:           cfg.AbuseIPDBEnabled,
		APIKey:            cfg.AbuseIPDBAPIKey,
		ScoreCap:          cfg.AbuseIPDBScoreCap,
		SharedIPThreshold: cfg.AbuseIPDBSharedIPThreshold,
		LocalCacheSize:    cfg.AbuseIPDBLocalCacheSize,
		Workers:           cfg.AbuseIPDBWorkers,
		APIURL:            cfg.AbuseIPDBAPIURL,
	}
}

// buildRDAPConfig creates an RDAPConfig from the pipeline config.
func buildRDAPConfig(cfg *PipelineConfig) *RDAPConfig {
	return &RDAPConfig{
		Enabled:               cfg.RDAPEnabled,
		MinTriggerScore:       cfg.RDAPMinTriggerScore,
		NewNetblockMaxAgeDays: cfg.RDAPNewNetblockMaxAgeDays,
		NewNetblockScore:      cfg.RDAPNewNetblockScore,
		KnownBadOrgScore:      cfg.RDAPKnownBadOrgScore,
		RequireKnownBadOrg:    cfg.RDAPRequireKnownBadOrg,
		BlockExpansionEnabled: cfg.RDAPBlockExpansionEnabled,
		KnownBadOrgsPath:      cfg.RDAPKnownBadOrgsPath,
	}
}

// buildASNClassifierConfig creates an ASNClassifierConfig from the pipeline config.
func buildASNClassifierConfig(cfg *PipelineConfig) *ASNClassifierConfig {
	return &ASNClassifierConfig{
		Enabled:            cfg.ASNClassifierEnabled,
		DBPath:             cfg.ASNDBPath,
		TorExitListPath:    cfg.TorExitListPath,
		DatacenterListPath: cfg.ASNClassifierDatacenterListPath,
		DatacenterScore:    cfg.DatacenterScore,
		TorScore:           cfg.TorScore,
		VPNScore:           cfg.VPNScore,
		UnknownScore:       cfg.UnknownScore,
		DatacenterASNs:     cfg.DatacenterASNs,
		DatacenterOrgs:     cfg.DatacenterOrgs,
	}
}

// buildDNSEnrichmentConfig creates a DNSEnrichmentConfig from the pipeline config.
func buildDNSEnrichmentConfig(cfg *PipelineConfig) *DNSEnrichmentConfig {
	return &DNSEnrichmentConfig{
		Enabled:           cfg.DNSEnrichmentEnabled,
		Workers:           cfg.DNSEnrichmentWorkers,
		NoPTRScore:        cfg.DNSNoPTRScore,
		FCrDNSFailedScore: cfg.DNSFCrDNSFailedScore,
		ResidentialScore:  cfg.DNSResidentialScore,
		TTL:               cfg.DNSTTL,
	}
}

// buildBlocklistConfig creates a BlocklistConfig from the pipeline config.
func buildBlocklistConfig(cfg *PipelineConfig) *BlocklistConfig {
	return &BlocklistConfig{
		Feeds: cfg.BlocklistFeeds,
	}
}

// buildRateLimiterConfig creates a RateLimiterConfig from the pipeline config.
func buildRateLimiterConfig(cfg *PipelineConfig) *RateLimiterConfig {
	return &RateLimiterConfig{
		Enabled: cfg.RateLimiterEnabled,
		ByIP:    cfg.RateLimiterByIP,
		ByJA4:   cfg.RateLimiterByJA4,
		ByIPJA4: cfg.RateLimiterByIPJA4,
	}
}

// buildTCPAnalyzerConfig creates a TCPAnalyzerConfig from the pipeline config.
func buildTCPAnalyzerConfig(cfg *PipelineConfig) *TCPAnalyzerConfig {
	return &TCPAnalyzerConfig{
		Enabled:                       cfg.TCPAnalyzerEnabled,
		SessionResumptionEnabled:      cfg.TCPAnalyzerSessionResumptionEnabled,
		MinConnectionsForSessionCheck: cfg.TCPAnalyzerMinConnectionsForSession,
		ShortLifespanEnabled:          cfg.TCPAnalyzerShortLifespanEnabled,
		ShortLifespanThresholdMS:      cfg.TCPAnalyzerShortLifespanThresholdMS,
		ConcurrencyEnabled:            cfg.TCPAnalyzerConcurrencyEnabled,
		ConcurrencyModerate:           cfg.TCPAnalyzerConcurrencyModerate,
		ConcurrencyHigh:               cfg.TCPAnalyzerConcurrencyHigh,
		ConcurrencySevere:             cfg.TCPAnalyzerConcurrencySevere,
		ReturnVisitorEnabled:          cfg.TCPAnalyzerReturnVisitorEnabled,
		ReturnVisitorMinDays:          cfg.TCPAnalyzerReturnVisitorMinDays,
		ReturnVisitorMinAllowRate:     cfg.TCPAnalyzerReturnVisitorMinAllowRate,
	}
}

// defaultInt returns v if non-zero, otherwise def.
func defaultInt(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

// uint16s converts []int to []uint16. CipherList in ConnectionContext is []int.
func uint16s(in []int) []uint16 {
	out := make([]uint16, len(in))
	for i, v := range in {
		out[i] = uint16(v) // #nosec G115 // cipher suite IDs are uint16 by TLS spec
	}
	return out
}

func (p *Pipeline) measure(name string, start time.Time) {
	metrics.SignalLatencySeconds.WithLabelValues(name).Observe(time.Since(start).Seconds())
}

// cacheResultWithSnapshot stores a synchronous hard-block decision under the
// epoch-fenced, policy-tagged per-client key (phase-875c, replacing
// cacheResult; JA4PROXY-2026-0094, phase-520). SetIfEpoch rejects the write
// when a Clear() has bumped the epoch since snap was built, so a decision
// computed under a superseded config can never resurrect. Policy allow
// verdicts are never cached (PHASE_875.md :264, :267) so ban:{ip} and feed
// updates apply on the very next connection.
func (p *Pipeline) cacheResultWithSnapshot(conn *ConnectionContext, snap *PipelineSnapshot, result *PipelineResult) {
	if conn.JA4 == "" || conn.policyAction == "allow" {
		return
	}
	key := decisionCacheKey(conn.ClientIP, conn.JA4)
	if snap != nil {
		key.Epoch = snap.cacheEpoch
	}
	key.Tag = conn.policyMatchTag
	p.cache.SetIfEpoch(key, result, key.Epoch)
}

// overlayFreshTelemetry refreshes the Step 5b/5c-derived signals on a cached
// result with this connection's fresh telemetry (phase-875c). The cached
// decision (Action/Score) is reused, but policy and TLS-enforcer signals are
// recomputed synchronously for every connection — replaying the cached ones
// would publish another connection's stale rule matches and shadow telemetry
// (PHASE_875.md :259, "no stale replay across SNIs"). The returned slice is
// freshly allocated; the cached entry's backing array is never mutated.
func overlayFreshTelemetry(cached []RiskSignal, conn *ConnectionContext) []RiskSignal {
	out := make([]RiskSignal, 0, len(cached)+len(conn.tlsSignals)+policyMaxInlineTelemetry)
	for _, s := range cached {
		if strings.HasPrefix(s.Name, "policy:") || isTLSEnforcerSignalName(s.Name) {
			continue
		}
		out = append(out, s)
	}
	out = append(out, conn.tlsSignals...)
	if conn.policyEvaluated {
		out = append(out, conn.PolicySignals()...)
	}
	return out
}

// isTLSEnforcerSignalName reports whether a signal name is emitted by
// TLSEnforcer.CheckWithInfo (Step 5c) and must therefore be refreshed from
// conn.tlsSignals on a cache hit.
func isTLSEnforcerSignalName(name string) bool {
	switch name {
	case "tls_version", "tls_12", "weak_cipher":
		return true
	}
	return false
}

// isDynamicPerConnSignal reports whether a signal depends on per-connection
// SNI, rate-limit, beaconing, or blocklist state and must never be replayed
// stale from DecisionCache (Phase 878d, [SEC-03]).
func isDynamicPerConnSignal(name string) bool {
	switch name {
	case "missing_sni", "ip_literal_sni", "dga", "unexpected_sni", "malicious_sni",
		"rate_limit_suspicious", "rate_limit_block", "rate_limit_ban",
		"beaconing":
		return true
	}
	return strings.HasPrefix(name, "blocklist_")
}

func (p *Pipeline) auditDecision(ctx context.Context, ip string, currentScore int) {
	if p.redis == nil {
		return
	}
	key := "audit:last_score:" + ip
	lastScoreStr := p.redis.GetString(ctx, key)
	if lastScoreStr != "" {
		var lastScore int
		_, _ = fmt.Sscanf(lastScoreStr, "%d", &lastScore)
		diff := currentScore - lastScore
		if diff < 0 {
			diff = -diff
		}
		if diff > 20 { // 20 point threshold for "drift"
			metrics.SignalDriftTotal.WithLabelValues("mesh", "score_divergence").Inc()
			p.log.WithFields(logrus.Fields{
				"ip":            ip,
				"current_score": currentScore,
				"last_score":    lastScore,
			}).Warn("pipeline: score drift detected across mesh")
		}
	}
	p.redis.SetString(ctx, key, fmt.Sprintf("%d", currentScore), 300)
}

func (p *Pipeline) runAsyncScoringLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case item := <-p.workChan:
					p.scoreWorkItem(ctx, item)
				default:
					return
				}
			}
		case item := <-p.workChan:
			p.scoreWorkItem(ctx, item)
		}
	}
}

// scoreWorkItem scores one queued connection against the snapshot it was
// admitted under (phase-875c). The cache write is fenced by that snapshot's
// epoch: a Reload/GeoIP-swap/feed-swap Clear() between enqueue and scoring
// bumps the epoch and SetIfEpoch rejects the stale verdict — no resurrection.
func (p *Pipeline) scoreWorkItem(ctx context.Context, item workItem) {
	snap := item.snap
	if snap == nil {
		snap = p.snapshot.Load()
	}
	result := p.processInternalWithSnapshot(ctx, item.conn, snap)
	if item.conn.JA4 != "" && snap != nil {
		key := decisionCacheKey(item.conn.ClientIP, item.conn.JA4)
		key.Epoch = snap.cacheEpoch
		key.Tag = item.conn.policyMatchTag
		p.cache.SetIfEpoch(key, result, snap.cacheEpoch)
	}
	p.notifyScored(item.conn, result)
}

// SetASNClassifierForTest replaces the ASNClassifier and rebuilds the snapshot.
// Intended exclusively for unit tests injecting mock classifiers.
func (p *Pipeline) SetASNClassifierForTest(c *ASNClassifier) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asnClassifier = c
	p.snapshot.Store(p.newSnapshotLocked(p.cfg))
}

// notifyScored publishes the completed score to the OnScored hook.
//
// Deliberately defensive: this runs on the scoring worker, and a panic in a
// caller-supplied callback would take down the goroutine that scores every
// subsequent connection. Telemetry must never be able to stop enforcement.
func (p *Pipeline) notifyScored(conn *ConnectionContext, result *PipelineResult) {
	cb := p.OnScored
	if cb == nil || conn == nil || result == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			p.log.WithField("panic", r).Error("pipeline: OnScored callback panicked")
		}
	}()
	cb(conn, result)
}
