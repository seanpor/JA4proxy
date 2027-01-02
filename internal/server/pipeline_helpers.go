package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/oschwald/geoip2-golang"
	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	jalogger "github.com/seanpor/ja4proxy/internal/logging"
	"github.com/seanpor/ja4proxy/internal/metrics"
	redisclient "github.com/seanpor/ja4proxy/internal/redis"
	"github.com/seanpor/ja4proxy/internal/security"
	tlsparse "github.com/seanpor/ja4proxy/internal/tls"
)

func NewLogger(cfg *config.Config) *logrus.Logger {
	log := logrus.New()
	log.SetOutput(jalogger.NewAsyncWriter(os.Stdout, 4096))
	log.AddHook(jalogger.NewSensitiveFieldRedactor())
	useJSON := cfg.Logging.JSONEnabled || os.Getenv("ENVIRONMENT") == "production"
	if useJSON || cfg.Logging.Format == "ecs" {
		log.SetFormatter(jalogger.NewECSLogrusFormatter(cfg.Logging.Format))
	}
	level, err := logrus.ParseLevel(cfg.Logging.Level)
	if err != nil {
		level = logrus.InfoLevel
	}
	log.SetLevel(level)
	if cfg.Logging.DualOutput && cfg.Logging.Format == "ecs" {
		log.SetFormatter(&jalogger.DualFormatter{
			Legacy: &logrus.JSONFormatter{
				FieldMap: logrus.FieldMap{
					logrus.FieldKeyTime:  "timestamp",
					logrus.FieldKeyLevel: "level",
					logrus.FieldKeyMsg:   "message",
				},
			},
			ECS: jalogger.NewECSLogrusFormatter("ecs"),
		})
	}
	return log
}

func BuildPipelineConfig(cfg *config.Config) *security.PipelineConfig {
	whitelist := make(map[string]bool, len(cfg.Security.Whitelist))
	for _, fp := range cfg.Security.Whitelist {
		whitelist[fp] = true
	}
	blacklist := make(map[string]bool, len(cfg.Security.Blacklist))
	for _, fp := range cfg.Security.Blacklist {
		blacklist[fp] = true
	}
	thresholds := map[string]int{
		"flag":       cfg.RiskScorer.Thresholds.Flag,
		"rate_limit": cfg.RiskScorer.Thresholds.RateLimit,
		"tarpit":     cfg.RiskScorer.Thresholds.Tarpit,
		"block":      cfg.RiskScorer.Thresholds.Block,
		"ban":        cfg.RiskScorer.Thresholds.Ban,
	}
	expectedHostnames := StringSliceToSet(cfg.SNIAnalyzer.ExpectedHostnames)
	return &security.PipelineConfig{
		FailOpen:                    cfg.SecurityPolicy.FailOpen,
		SubsystemsFailOpen:          cfg.SecurityPolicy.Subsystems,
		CircuitBreakerFailureThresh: cfg.SecurityPolicy.CircuitBreaker.FailureThreshold,
		CircuitBreakerCooldownSec:   cfg.SecurityPolicy.CircuitBreaker.CooldownSeconds,
		ALPNBrowserBypass:           cfg.SecurityPolicy.ALPNBrowserBypass.Enabled,
		JA4WhitelistBypass:          cfg.SecurityPolicy.JA4WhitelistBypass.Enabled,
		JA4BlockingEnabled:          cfg.SecurityPolicy.JA4BlockingEnabled.Enabled,
		MTLSBypass:                  cfg.SecurityPolicy.MTLSBypass.Enabled,
		CountryBlockingEnabled:      cfg.SecurityPolicy.CountryBlockingEnabled.Enabled && cfg.GeoIP.CountryBlacklistEnabled,
		Whitelist:                   whitelist,
		WhitelistSuffs:              cfg.Security.WhitelistPatterns,
		Blacklist:                   blacklist,
		Thresholds:                  thresholds,
		TLSVersionBypassEnabled:     cfg.SecurityPolicy.TLSVersionBypass.Enabled,
		BlockTLS10:                  cfg.TLSEnforcer.BlockTLS10,
		BlockTLS11:                  cfg.TLSEnforcer.BlockTLS11,
		FlagTLS12:                   cfg.TLSEnforcer.FlagTLS12,
		BlockWeakCiphers:            cfg.TLSEnforcer.BlockWeakCiphers,
		// Phase 875a: new TLS version policy keys.
		TLSEnforcerDisabled:       cfg.TLSEnforcer.Enabled != nil && !*cfg.TLSEnforcer.Enabled,
		MinTLSVersion:             cfg.TLSEnforcer.MinTLSVersion,
		MinTLSVersionMode:         cfg.TLSEnforcer.MinTLSVersionMode,
		MinTLSVersionAcknowledged: cfg.TLSEnforcer.MinTLSVersionAcknowledged,
		VersionMatchMode:          cfg.TLSEnforcer.VersionMatchMode,
		BlockUnparsedTLS:          cfg.TLSEnforcer.BlockUnparsedTLS != nil && *cfg.TLSEnforcer.BlockUnparsedTLS,
		// Phase 875b: declarative connection policy.
		ConnectionPolicy:     cfg.ConnectionPolicy,
		MissingSNIEnabled:    cfg.SNIAnalyzer.MissingSNI.Enabled,
		MissingSNIScore:      cfg.SNIAnalyzer.MissingSNI.Score,
		IPLiteralSNIEnabled:  cfg.SNIAnalyzer.IPLiteralSNI.Enabled,
		IPLiteralSNIScore:    cfg.SNIAnalyzer.IPLiteralSNI.Score,
		DGAEnabled:           cfg.SNIAnalyzer.DGADetection.Enabled,
		DGAScoreCap:          cfg.SNIAnalyzer.DGADetection.ScoreCap,
		UnexpectedSNIEnabled: cfg.SNIAnalyzer.UnexpectedSNI.Enabled,
		UnexpectedSNIScore:   cfg.SNIAnalyzer.UnexpectedSNI.Score,
		MaliciousSNIEnabled:  cfg.SNIAnalyzer.MaliciousSNI.Enabled,
		MaliciousSNIScore:    cfg.SNIAnalyzer.MaliciousSNI.Score,
		ExpectedHostnames:    expectedHostnames,

		RateLimiterEnabled: cfg.RateLimiter.Enabled,
		RateLimiterByIP: security.StrategyConfig{
			Enabled:    cfg.RateLimiter.ByIP.Enabled,
			Suspicious: cfg.RateLimiter.ByIP.Suspicious,
			Block:      cfg.RateLimiter.ByIP.Block,
			Ban:        cfg.RateLimiter.ByIP.Ban,
			Window:     cfg.RateLimiter.ByIP.Window,
			TTL:        cfg.RateLimiter.ByIP.TTL,
		},
		RateLimiterByJA4: security.StrategyConfig{
			Enabled:    cfg.RateLimiter.ByJA4.Enabled,
			Suspicious: cfg.RateLimiter.ByJA4.Suspicious,
			Block:      cfg.RateLimiter.ByJA4.Block,
			Ban:        cfg.RateLimiter.ByJA4.Ban,
			Window:     cfg.RateLimiter.ByJA4.Window,
			TTL:        cfg.RateLimiter.ByJA4.TTL,
		},
		RateLimiterByIPJA4: security.StrategyConfig{
			Enabled:    cfg.RateLimiter.ByIPJA4.Enabled,
			Suspicious: cfg.RateLimiter.ByIPJA4.Suspicious,
			Block:      cfg.RateLimiter.ByIPJA4.Block,
			Ban:        cfg.RateLimiter.ByIPJA4.Ban,
			Window:     cfg.RateLimiter.ByIPJA4.Window,
			TTL:        cfg.RateLimiter.ByIPJA4.TTL,
		},

		TCPAnalyzerEnabled:                   cfg.TCPAnalyzer.Enabled,
		TCPAnalyzerSessionResumptionEnabled:  cfg.TCPAnalyzer.SessionResumptionEnabled,
		TCPAnalyzerMinConnectionsForSession:  cfg.TCPAnalyzer.MinConnectionsForSessionCheck,
		TCPAnalyzerShortLifespanEnabled:      cfg.TCPAnalyzer.ShortLifespanEnabled,
		TCPAnalyzerShortLifespanThresholdMS:  cfg.TCPAnalyzer.ShortLifespanThresholdMS,
		TCPAnalyzerConcurrencyEnabled:        cfg.TCPAnalyzer.ConcurrencyEnabled,
		TCPAnalyzerConcurrencyModerate:       cfg.TCPAnalyzer.ConcurrencyModerate,
		TCPAnalyzerConcurrencyHigh:           cfg.TCPAnalyzer.ConcurrencyHigh,
		TCPAnalyzerConcurrencySevere:         cfg.TCPAnalyzer.ConcurrencySevere,
		TCPAnalyzerReturnVisitorEnabled:      cfg.TCPAnalyzer.ReturnVisitorEnabled,
		TCPAnalyzerReturnVisitorMinDays:      cfg.TCPAnalyzer.ReturnVisitorMinDays,
		TCPAnalyzerReturnVisitorMinAllowRate: cfg.TCPAnalyzer.ReturnVisitorMinAllowRate,

		// ASN classifier (Group 4)
		ASNClassifierEnabled:            cfg.ASNClassifier.Enabled,
		ASNDBPath:                       firstNonEmpty(cfg.ASNClassifier.MaxMindDBPath, cfg.GeoIP.ASNDBPath),
		TorExitListPath:                 cfg.ASNClassifier.TorExitListPath,
		ASNClassifierDatacenterListPath: cfg.ASNClassifier.DatacenterListPath,
		DatacenterScore:                 cfg.ASNClassifier.RiskContributions.Datacenter,
		TorScore:                        cfg.ASNClassifier.RiskContributions.Tor,
		VPNScore:                        cfg.ASNClassifier.RiskContributions.VPN,
		UnknownScore:                    cfg.ASNClassifier.RiskContributions.Unknown,
		DatacenterASNs:                  uintSliceToSet(cfg.ASNClassifier.DatacenterASNs),
		DatacenterOrgs:                  cfg.ASNClassifier.DatacenterOrgs,

		// DNS enrichment (Group 4)
		DNSEnrichmentEnabled: cfg.DNSEnrichment.Enabled && cfg.DNSEnrichment.FCrDNS.Enabled,
		DNSEnrichmentWorkers: cfg.DNSEnrichment.WorkerCount,
		DNSNoPTRScore:        cfg.DNSEnrichment.FCrDNS.NoPTRScore,
		DNSFCrDNSFailedScore: cfg.DNSEnrichment.FCrDNS.FCrDNSFailedScore,
		DNSResidentialScore:  cfg.DNSEnrichment.FCrDNS.ResidentialScoreReduction,
		DNSTTL:               firstPositiveInt(cfg.DNSEnrichment.FCrDNS.CacheTTLSeconds, cfg.DNSEnrichment.TTLSeconds),

		// Blocklists (Group 4)
		BlocklistFeeds: BuildBlocklistFeeds(cfg.Blocklists.Feeds),

		// Beaconing detector (Group 5)
		BeaconingEnabled:         cfg.Beaconing.Enabled,
		BeaconingScoreCap:        cfg.Beaconing.Score,
		BeaconingMinObservations: cfg.Beaconing.MinObservations,
		BeaconingShortWindowSec:  float64(cfg.Beaconing.ObservationWindowSeconds),
		BeaconingLongWindowSec:   longWindowSec(cfg.Beaconing.LongWindow.Enabled, cfg.Beaconing.LongWindow.WindowSeconds),

		// AbuseIPDB (Group 5)
		AbuseIPDBEnabled:           cfg.AbuseIPDB.Enabled,
		AbuseIPDBAPIKey:            cfg.AbuseIPDB.APIKey,
		AbuseIPDBScoreCap:          cfg.AbuseIPDB.ScoreCap,
		AbuseIPDBSharedIPThreshold: cfg.AbuseIPDB.SharedIPThreshold,
		AbuseIPDBLocalCacheSize:    firstPositiveInt(cfg.AbuseIPDB.LocalCacheSize, cfg.LocalCache.AbuseIPDBScores.MaxSize),
		AbuseIPDBWorkers:           cfg.AbuseIPDB.WorkerCount,
		AbuseIPDBAPIURL:            cfg.AbuseIPDB.APIURL,

		// RDAP enrichment (Group 5)
		RDAPEnabled:               cfg.RDAPEnrichment.Enabled,
		RDAPMinTriggerScore:       cfg.RDAPEnrichment.MinEnqueueScore,
		RDAPNewNetblockMaxAgeDays: cfg.RDAPEnrichment.NewNetblockFlagging.MaxAgeDays,
		RDAPNewNetblockScore:      cfg.RDAPEnrichment.NewNetblockFlagging.Score,
		RDAPKnownBadOrgScore:      cfg.RDAPEnrichment.OrgReputation.Score,
		RDAPRequireKnownBadOrg:    cfg.RDAPEnrichment.BlockExpansion.RequireKnownBadOrg,
		RDAPBlockExpansionEnabled: cfg.RDAPEnrichment.BlockExpansion.Enabled,
		RDAPKnownBadOrgsPath:      cfg.RDAPEnrichment.KnownBadOrgsPath,

		// Static IP allowlist (Group 6)
		StaticIPAllowlistEnabled: cfg.SecurityPolicy.StaticIPAllowlist.Enabled && cfg.StaticAllowlist.Enabled,
		StaticIPAllowlist:        BuildStaticAllowlist(cfg.StaticAllowlist.IPs),

		// Country blacklist (Group 6) — gated on geoip.country_blacklist_enabled
		// so shipped proxy.yml (enabled: false with [KP,RU,CN,IR]) never blocks
		// until the operator enables it explicitly.
		CountryBlacklist: StringSliceToSet(cfg.GeoIP.CountryBlacklist),

		// JA4X configuration (Group 6)
		JA4XEnabled:         cfg.Fingerprinting.JA4X.Enabled,
		JA4XWhitelistBypass: cfg.SecurityPolicy.JA4WhitelistBypass.Enabled && cfg.Fingerprinting.JA4X.Enabled,
		JA4XBlockingEnabled: cfg.SecurityPolicy.JA4BlockingEnabled.Enabled && cfg.Fingerprinting.JA4X.Enabled,
		JA4XBlacklistScore:  cfg.Fingerprinting.JA4X.BlacklistScore,

		// Phase 203a — TAP JA4T OS mismatch consumer
		TapConsumerEnabled:          cfg.TapConsumer.Enabled,
		TapConsumerScore:            cfg.TapConsumer.SignalScore,
		TapConsumerRedisTimeout:     cfg.TapConsumer.RedisTimeoutMs,
		TapConsumerCacheTTL:         cfg.TapConsumer.CacheTTLSeconds,
		TapConsumerMaxAge:           cfg.TapConsumer.MaxAgeSeconds,
		TapConsumerNegativeCacheTTL: cfg.TapConsumer.NegativeCacheTTLSeconds,

		// Phase 316c — TAP JA4T blocklist consumer
		JA4TConsumerEnabled:          cfg.JA4TConsumer.Enabled,
		JA4TConsumerScore:            cfg.JA4TConsumer.SignalScore,
		JA4TConsumerRedisTimeout:     cfg.JA4TConsumer.RedisTimeoutMs,
		JA4TConsumerCacheTTL:         cfg.JA4TConsumer.CacheTTLSeconds,
		JA4TConsumerNegativeCacheTTL: cfg.JA4TConsumer.NegativeCacheTTLSeconds,
		JA4TBlocklist:                cfg.JA4TConsumer.Blocklist,

		// Phase 248 / 249 / 515
		AutoEscalate:                 cfg.AutoEscalate,
		DatacenterPolicy:             cfg.DatacenterPolicy,
		DecisionCacheAllowTTLSeconds: cfg.DecisionCache.AllowTTLSeconds,
		DecisionCacheBlockTTLSeconds: cfg.DecisionCache.BlockTTLSeconds,
		DecisionCacheMaxEntries:      cfg.DecisionCache.MaxEntries,
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func firstPositiveInt(a, b int) int {
	if a > 0 {
		return a
	}
	return b
}

func longWindowSec(enabled bool, sec int) float64 {
	if !enabled {
		return 0
	}
	return float64(sec)
}

func uintSliceToSet(in []uint) map[uint]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[uint]bool, len(in))
	for _, v := range in {
		out[v] = true
	}
	return out
}

var maxMindMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// OpenGeoIPDatabase validates that path is a MaxMind .mmdb database (rejecting
// IP2Location .BIN files early with an explicit error and metric) before
// opening it via geoip2.Open (Phase 878b, [SEC-01]).
func OpenGeoIPDatabase(path string, log *logrus.Logger) (*geoip2.Reader, error) {
	if strings.HasSuffix(strings.ToLower(path), ".bin") {
		metrics.GeoIPLoadErrorsTotal.Inc()
		err := fmt.Errorf("geoip: %q appears to be an IP2Location .BIN file, which is incompatible with the MaxMind .mmdb reader; supply GeoLite2-Country.mmdb", path)
		if log != nil {
			log.WithError(err).Error("geoip: unsupported database format")
		}
		return nil, err
	}
	f, err := os.Open(path) // #nosec G304 -- operator-configured GeoIP path
	if err != nil {
		metrics.GeoIPLoadErrorsTotal.Inc()
		return nil, err
	}
	stat, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		metrics.GeoIPLoadErrorsTotal.Inc()
		return nil, statErr
	}
	// MaxMind metadata marker sits in the final 128 KiB of valid .mmdb files.
	const tailWindow int64 = 128 * 1024
	offset := stat.Size() - tailWindow
	if offset < 0 {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		_ = f.Close()
		metrics.GeoIPLoadErrorsTotal.Inc()
		return nil, err
	}
	tail, err := io.ReadAll(io.LimitReader(f, tailWindow))
	_ = f.Close()
	if err != nil {
		metrics.GeoIPLoadErrorsTotal.Inc()
		return nil, err
	}
	if !bytes.Contains(tail, maxMindMetadataMarker) {
		metrics.GeoIPLoadErrorsTotal.Inc()
		err := fmt.Errorf("geoip: %q is missing MaxMind .mmdb metadata marker (IP2Location .BIN or corrupt file is not supported)", path)
		if log != nil {
			log.WithError(err).Error("geoip: invalid database magic")
		}
		return nil, err
	}
	reader, err := geoip2.Open(path)
	if err != nil {
		metrics.GeoIPLoadErrorsTotal.Inc()
		return nil, err
	}
	return reader, nil
}

func SeedSecurityLists(ctx context.Context, rc *redisclient.Client, cfg *config.Config) {
	if rc == nil {
		return
	}
	for _, fp := range cfg.Security.Whitelist {
		rc.SAdd(ctx, "ja4:whitelist", fp)
	}
	for _, fp := range cfg.Security.Blacklist {
		rc.SAdd(ctx, "ja4:blacklist", fp)
	}
	for _, cidr := range cfg.GeoIP.CountryBlacklist {
		if strings.Contains(cidr, "/") || strings.Contains(cidr, ".") || strings.Contains(cidr, ":") {
			rc.SAdd(ctx, "geoip:blocked_cidrs", cidr)
		}
	}
}

func LoadSecurityLists(ctx context.Context, rc *redisclient.Client, p *security.Pipeline) {
	LoadSecurityListsWithConfig(ctx, rc, p, nil)
}

// LoadSecurityListsWithConfig fetches JA4 whitelist/blacklist and blocked CIDRs
// from Redis. On ANY Redis error it preserves the previous in-memory sets and
// increments ja4proxy_security_list_reload_errors_total (Phase 879c, [STATE-04]).
// When cfg is non-nil, static proxy.yml whitelist/blacklist entries are always
// unioned onto the loaded snapshot so reloads never drop configured entries.
func LoadSecurityListsWithConfig(ctx context.Context, rc *redisclient.Client, p *security.Pipeline, cfg *config.Config) {
	if rc == nil || p == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	wlRaw, wlErr := rc.SMembersErr(ctx, "ja4:whitelist")
	blRaw, blErr := rc.SMembersErr(ctx, "ja4:blacklist")
	cidrRaw, cidrErr := rc.SMembersErr(ctx, "geoip:blocked_cidrs")
	var banCIDRs map[string]string
	var banCIDRErr error
	if raw := rc.Raw(); raw != nil {
		banCIDRs, banCIDRErr = raw.HGetAll(ctx, "ja4proxy:ban_cidrs").Result()
	} else {
		banCIDRs = rc.HGetAll(ctx, "ja4proxy:ban_cidrs")
	}
	if wlErr != nil || blErr != nil || cidrErr != nil || banCIDRErr != nil {
		metrics.SecurityListReloadErrorsTotal.Inc()
		logrus.WithFields(logrus.Fields{
			"wl_err":       wlErr,
			"bl_err":       blErr,
			"cidr_err":     cidrErr,
			"ban_cidr_err": banCIDRErr,
		}).Error("security lists reload failed; preserving last-known-good in-memory sets")
		return
	}

	nowUnix := float64(time.Now().Unix())
	activeBanCIDRs := 0
	for cidr, rawMeta := range banCIDRs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		var meta struct {
			ExpiresAt float64 `json:"expires_at"`
		}
		if err := json.Unmarshal([]byte(rawMeta), &meta); err == nil && meta.ExpiresAt > 0 && meta.ExpiresAt <= nowUnix {
			continue
		}
		cidrRaw = append(cidrRaw, cidr)
		activeBanCIDRs++
	}

	wl := make(map[string]bool, len(wlRaw))
	for _, fp := range wlRaw {
		wl[fp] = true
	}
	bl := make(map[string]bool, len(blRaw))
	for _, fp := range blRaw {
		bl[fp] = true
	}
	if cfg != nil {
		for _, fp := range cfg.Security.Whitelist {
			wl[fp] = true
		}
		for _, fp := range cfg.Security.Blacklist {
			bl[fp] = true
		}
	}

	p.UpdateSets(wl, bl)
	p.UpdateDynamicCIDRs(cidrRaw)

	logrus.WithFields(logrus.Fields{
		"whitelist": len(wl),
		"blacklist": len(bl),
		"cidrs":     len(cidrRaw),
	}).Info("security lists loaded from Redis")
}

func CheckAndLogRedisACL(cfg *config.Config, log *logrus.Logger) {
	aclStatus := config.CheckRedisACLStatus(cfg)
	if aclStatus == config.RedisACLEnabled {
		metrics.RedisACLEnabled.Set(1)
	} else {
		metrics.RedisACLEnabled.Set(0)
	}
	if aclStatus != config.RedisACLDisabledRemote || log == nil {
		return
	}
	host := ""
	if cfg != nil {
		host = cfg.Redis.Host
		if host == "" && len(cfg.Redis.Sentinels) > 0 {
			host = cfg.Redis.Sentinels[0]
		}
	}
	log.WithFields(logrus.Fields{
		"finding": "JA4PROXY-2026-0050",
		"host":    host,
		"status":  aclStatus.String(),
	}).Warn(
		"Redis ACL users disabled with a remote Redis target — the proxy " +
			"is connecting as the 'default' user which has full Redis " +
			"authority. Run scripts/redis-acl-setup.sh and set " +
			"redis.acl_users.enabled: true. See docs/security/findings.yaml " +
			"JA4PROXY-2026-0050.",
	)
}

func ClassifyConnError(source string, err error) string {
	if err == nil {
		return "unknown"
	}
	s := strings.ToLower(err.Error())

	if strings.Contains(s, "connection refused") || strings.Contains(s, "no route") {
		if source == "backend_dial" {
			return "backend_refused"
		}
		return "connection_refused"
	}
	if strings.Contains(s, "out of memory") || strings.Contains(s, "cannot allocate") {
		return "oom"
	}

	isTimeout := errors.Is(err, context.DeadlineExceeded) || strings.Contains(s, "i/o timeout") || strings.Contains(s, "deadline exceeded")

	switch source {
	case "client_read":
		if isTimeout {
			return "client_read_timeout"
		}
		return "client_read_error"
	case "client_read_post_proxy_hdr":
		if isTimeout {
			return "client_read_post_proxy_timeout"
		}
		return "client_read_post_proxy_error"
	case "backend_proxy_header":
		if isTimeout {
			return "backend_proxy_header_timeout"
		}
		return "backend_proxy_header_error"
	case "backend_write":
		if isTimeout {
			return "backend_write_timeout"
		}
		return "backend_write_error"
	case "backend_dial":
		if isTimeout {
			return "backend_dial_timeout"
		}
		return "backend_dial_error"
	case "redis":
		if isTimeout {
			return "redis_timeout"
		}
		return "redis_error"
	default:
		if isTimeout {
			return "timeout"
		}
		return "unknown"
	}
}

func UpdateTLSCertExpiryGauge(certPath string, log *logrus.Logger) {
	if certPath == "" {
		return
	}
	pemBytes, err := os.ReadFile(certPath) // #nosec
	if err != nil {
		metrics.TLSCertExpiryTimestampSeconds.Set(0)
		if log != nil {
			log.WithError(err).WithField("path", certPath).Warn("phase-63: failed to read TLS cert for expiry gauge")
		}
		return
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		metrics.TLSCertExpiryTimestampSeconds.Set(0)
		if log != nil {
			log.WithField("path", certPath).Warn("phase-63: TLS cert PEM decode failed")
		}
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		metrics.TLSCertExpiryTimestampSeconds.Set(0)
		if log != nil {
			log.WithError(err).WithField("path", certPath).Warn("phase-63: x509 parse failed")
		}
		return
	}
	metrics.TLSCertExpiryTimestampSeconds.Set(float64(cert.NotAfter.Unix()))
	if log != nil {
		log.WithFields(logrus.Fields{
			"path":      certPath,
			"not_after": cert.NotAfter.Format(time.RFC3339),
		}).Info("phase-63: TLS cert expiry gauge updated")
	}
}

func StringSliceToSet(ss []string) map[string]bool {
	if len(ss) == 0 {
		return nil
	}
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return m
}

func DedupStrings(ss []string) []string {
	seen := make(map[string]bool, len(ss))
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func RemoteIP(conn net.Conn) (string, net.IP) {
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return addr.IP.String(), addr.IP
	}
	s := conn.RemoteAddr().String()
	return s, net.ParseIP(s)
}

func RemotePort(conn net.Conn) int {
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return addr.Port
	}
	return 0
}

func sanitizeString(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// cloneUint16Slice returns an owned copy of src, or nil when src is empty.
// Used to detach connCtx fields from the pooled read buffer (phase-875a).
func cloneUint16Slice(src []uint16) []uint16 {
	if len(src) == 0 {
		return nil
	}
	out := make([]uint16, len(src))
	copy(out, src)
	return out
}

// cloneStringSlice returns a fully owned copy of every element of src, or nil
// when src is empty. Elements are content-copied (strings.Clone), not merely
// header-copied: the parser builds ALPN entries with unsafeString, so the
// source strings alias the pooled read buffer. A header copy would keep that
// alias and a later BufferPool reuse would rewrite the contents under the
// escaped connCtx (phase-875b, extending JA4PROXY-2026-0092).
func cloneStringSlice(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	for i := range src {
		out[i] = strings.Clone(src[i])
	}
	return out
}

// sniPolicyValid reports whether the raw SNI is safe for policy matching:
// non-empty, no control bytes, no non-ASCII bytes, and no empty label ("..").
// IP literals ("192.0.2.1") and underscores remain valid — only TLS framing,
// control, non-ASCII and ".." violations fail it (phase-875a spec :110).
func sniPolicyValid(sni string) bool {
	if sni == "" || strings.Contains(sni, "..") {
		return false
	}
	for i := 0; i < len(sni); i++ {
		c := sni[i]
		if c < 0x20 || c == 0x7f || c > 0x7e {
			return false
		}
	}
	return true
}

// PopulateTLSFingerprints copies the parsed ClientHello facts onto the
// connection context. Every string and slice stored here is a deep copy —
// never an alias of the pooled read buffer or of hello.Raw — because the
// connCtx escapes to the async scorer after BufferPool.Put (phase-875a,
// extending JA4PROXY-2026-0092). TLSVersion is the EffectiveTLSVersion
// (0x002b-aware, forged-0x0304 capped), not the raw LegacyVersion.
func PopulateTLSFingerprints(connCtx *security.ConnectionContext, hello *tlsparse.ClientHelloInfo) {
	connCtx.JA4 = tlsparse.ComputeJA4(hello)
	connCtx.ClientHelloParsed = true
	connCtx.TLSVersion = int(tlsparse.EffectiveTLSVersion(hello))
	connCtx.LegacyTLSVersion = hello.LegacyVersion

	connCtx.CipherSuites = cloneUint16Slice(hello.CipherSuites)
	connCtx.CipherList = make([]int, len(hello.CipherSuites))
	for i, cs := range hello.CipherSuites {
		connCtx.CipherList[i] = int(cs)
	}

	connCtx.SNIPresent = hello.SNIPresent
	connCtx.SNI = sanitizeString(hello.SNI)
	connCtx.SNIValid = !hello.SNIMalformed && !hello.DuplicateSNI && sniPolicyValid(hello.SNI)

	if len(hello.ALPNProtocols) > 0 {
		connCtx.ALPN = sanitizeString(hello.ALPNProtocols[0])
	}
	connCtx.ALPNProtocols = cloneStringSlice(hello.ALPNProtocols)
	connCtx.ALPNValid = !hello.ALPNMalformed && !hello.DuplicateALPN

	connCtx.SupportedVersions = cloneUint16Slice(hello.SupportedVersions)
	connCtx.FilteredSupportedVersions = tlsparse.FilteredSupportedVersions(hello)
	connCtx.SupportedVersionsAnomaly = hello.SupportedVersionsMalformed || hello.DuplicateSupportedVersions
	connCtx.SessionResumed = hello.SessionResumed
}

func BuildBlocklistFeeds(feeds []config.BlocklistFeedConfigYAML) []security.BlocklistFeedConfig {
	out := make([]security.BlocklistFeedConfig, len(feeds))
	for i, f := range feeds {
		path := f.Path
		if path == "" && f.Name != "" {
			path = "data/feeds/" + f.Name + ".txt"
		}
		out[i] = security.BlocklistFeedConfig{
			Name:                   f.Name,
			URL:                    f.URL,
			Format:                 f.Format,
			IsBypass:               f.IsBypass,
			Action:                 f.Action,
			Score:                  f.Score,
			RefreshIntervalSeconds: f.RefreshIntervalSeconds,
			Enabled:                f.Enabled,
			Path:                   path,
		}
	}
	return out
}

func BuildStaticAllowlist(ips []config.StaticIPConfigYAML) map[string]bool {
	out := make(map[string]bool, len(ips))
	for _, entry := range ips {
		out[entry.IP] = true
	}
	return out
}
