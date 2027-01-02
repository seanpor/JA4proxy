// Package config provides configuration loading for the JA4proxy Go proxy.
// It reads the same proxy.yml schema used by the Python proxy and supports
// ${VAR:-default} environment variable expansion.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"go.yaml.in/yaml/v3"
)

// FlexInt is an int that can be unmarshaled from either a YAML integer or a YAML string
// containing a decimal integer. This is needed because env-var expansion converts
// port numbers (e.g. "${BACKEND_PORT:-443}") into quoted strings in YAML.
type FlexInt int

// Int returns the FlexInt as a plain int.
func (f FlexInt) Int() int { return int(f) }

// UnmarshalYAML implements yaml.Unmarshaler for FlexInt.
func (f *FlexInt) UnmarshalYAML(value *yaml.Node) error {
	// Try as int first (normal YAML integer node)
	var i int
	if err := value.Decode(&i); err == nil {
		*f = FlexInt(i)
		return nil
	}
	// Try as string containing a decimal integer
	var s string
	if err := value.Decode(&s); err != nil {
		return fmt.Errorf("FlexInt: cannot unmarshal %q", value.Value)
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("FlexInt: %q is not an integer", s)
	}
	*f = FlexInt(n)
	return nil
}

func boolPtr(b bool) *bool {
	return &b
}

// envVarPattern matches ${VAR} and ${VAR:-default} substitution syntax.
var envVarPattern = regexp.MustCompile(`\$\{([^}:]+)(?::-([^}]*))?\}`)

// Load reads proxy.yml from path, expands environment variables, and returns
// a Config. Unknown YAML keys are silently ignored (they are logged at DEBUG
// level when a logger is wired in — not done here to keep the package lean).
//
// Fails open: missing keys return Go zero values / struct defaults.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("config: read %q: %w", path, err)
	}

	// Expand ${VAR:-default} before parsing so the YAML parser sees real values.
	expanded := expandEnvVars(string(raw))

	cfg := DefaultConfig()
	if strings.TrimSpace(expanded) == "" {
		// Empty config file — return defaults
		return cfg, nil
	}
	// Phase 875b: two-stage decode. The document is parsed into a retained
	// node first so root near-misses ("connection_polcy", "tls_enforser")
	// can be WARNed at load time (PHASE_875.md :216). Node.Decode keeps
	// KnownFields(false) semantics — unknown root keys stay silently
	// ignored — and behaves identically to the previous NewDecoder path for
	// null/scalar/sequence-root documents.
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(expanded), &root); err != nil {
		return nil, fmt.Errorf("config: parse %q: %w", path, err)
	}
	if root.Kind == 0 {
		// Empty document after expansion — return defaults
		return cfg, nil
	}
	if err := root.Decode(cfg); err != nil {
		return nil, fmt.Errorf("config: parse %q: %w", path, err)
	}
	warnRootNearMisses(&root)
	// Validate datacenter_policy.action — unknown values default to "score".
	switch cfg.DatacenterPolicy.Action {
	case "score", "tarpit", "block", "":
		if cfg.DatacenterPolicy.Action == "" {
			cfg.DatacenterPolicy.Action = "score"
		}
	default:
		logrus.WithField("value", cfg.DatacenterPolicy.Action).
			Warn("config: unknown datacenter_policy.action — defaulting to 'score'")
		cfg.DatacenterPolicy.Action = "score"
	}

	// Phase 875a: tls_enforcer normalization. Fail-open: every invalid or
	// missing value resolves to a safe default; this never fails the load.
	te := &cfg.TLSEnforcer
	if te.Enabled == nil {
		enabled := true
		te.Enabled = &enabled
	}
	switch te.MinTLSVersionMode {
	case "":
		// Omitted: enforce when a minimum is set, otherwise shadow.
		if te.MinTLSVersion != "" {
			te.MinTLSVersionMode = "enforce"
		} else {
			te.MinTLSVersionMode = "shadow"
		}
	case "enforce", "shadow":
	default:
		logrus.WithField("value", te.MinTLSVersionMode).
			Warn("config: unknown tls_enforcer.min_tls_version_mode — defaulting to 'shadow' (fail-open)")
		te.MinTLSVersionMode = "shadow"
	}
	switch te.VersionMatchMode {
	case "":
		te.VersionMatchMode = "highest"
	case "highest", "strict_all":
	default:
		logrus.WithField("value", te.VersionMatchMode).
			Warn("config: unknown tls_enforcer.version_match_mode — defaulting to 'highest' (fail-open)")
		te.VersionMatchMode = "highest"
	}
	// Dial=0 lockout safety (spec §2): enforcing min_tls_version in
	// {"1.2","1.3"} at dial==0 without acknowledgement would silently lock
	// out all real traffic. Demote to shadow with a WARN instead — never a
	// load failure, never a silent lockout.
	if te.MinTLSVersionMode == "enforce" &&
		(te.MinTLSVersion == "1.2" || te.MinTLSVersion == "1.3") &&
		!te.MinTLSVersionAcknowledged &&
		cfg.MonitorMode.Dial == 0 {
		logrus.Warn("config: tls_enforcer.min_tls_version_mode demoted to 'shadow' — min_tls_version " +
			"\"1.2\"/\"1.3\" in enforce mode requires min_tls_version_acknowledged: true while " +
			"monitor_mode.dial == 0 (set acknowledged: true to enforce, or accept shadow observation)")
		te.MinTLSVersionMode = "shadow"
	}
	// block_unparsed_tls nil default: true when a minimum is configured and
	// enforcement is active, otherwise false. Resolved AFTER demotion so a
	// demoted policy never blocks unparsed TLS.
	if te.BlockUnparsedTLS == nil {
		v := te.MinTLSVersion != "" && te.MinTLSVersionMode == "enforce"
		te.BlockUnparsedTLS = &v
	}

	// Phase 843: Ensure SecurityPolicy.FailOpen default and environment overrides
	if envFO := os.Getenv("JA4PROXY_SECURITY_POLICY_FAIL_OPEN"); envFO != "" {
		fo := strings.ToLower(strings.TrimSpace(envFO)) == "true" || envFO == "1"
		cfg.SecurityPolicy.FailOpen = &fo
	}
	if cfg.SecurityPolicy.FailOpen == nil {
		fo := true
		cfg.SecurityPolicy.FailOpen = &fo
	}
	if cfg.SecurityPolicy.CircuitBreaker.FailureThreshold <= 0 {
		cfg.SecurityPolicy.CircuitBreaker.FailureThreshold = 5
	}
	if cfg.SecurityPolicy.CircuitBreaker.CooldownSeconds <= 0 {
		cfg.SecurityPolicy.CircuitBreaker.CooldownSeconds = 10
	}

	// Phase 875b: connection-policy normalization and validation.
	// Normalization resolves nil/empty defaults and fails open on garbage
	// enum values; validation enforces the PHASE_875.md :188-190 and
	// :215-219 guardrails and fails the load on violations. The same
	// validation runs in Config.Validate() so SIGHUP reload and the
	// management API path are covered too (PHASE_875.md :219).
	normalizeConnectionPolicy(cfg)
	if err := validateConnectionPolicy(cfg); err != nil {
		return nil, err
	}
	// Phase 878b ([SEC-01]): bridge proxy.yml nested rate_limit_strategies and
	// nested tcp_analyzer sub-blocks into the flat Go runtime structs when the
	// flat forms were not supplied explicitly.
	normalizeNestedRuntimeBlocks(cfg, &root)
	return cfg, nil
}

// normalizeNestedRuntimeBlocks bridges config/proxy.yml nested blocks
// (security.rate_limit_strategies and tcp_analyzer.{session_resumption,...})
// into cfg.RateLimiter and cfg.TCPAnalyzer flat fields (Phase 878b).
func normalizeNestedRuntimeBlocks(cfg *Config, root *yaml.Node) {
	if cfg == nil {
		return
	}
	// Determine whether top-level rate_limiter: was present in the YAML doc.
	hasTopRateLimiter := false
	if root != nil && root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		m := root.Content[0]
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == "rate_limiter" {
				hasTopRateLimiter = true
				break
			}
		}
	}
	if !hasTopRateLimiter && cfg.Security.RateLimiting {
		strats := cfg.Security.RateLimitStrategies
		if strats.ByIP.Enabled || strats.ByJA4.Enabled || strats.ByIPJA4Pair.Enabled {
			cfg.RateLimiter.Enabled = true
			if strats.ByIP.Enabled {
				cfg.RateLimiter.ByIP = bridgeRateStrategy(strats.ByIP)
			}
			if strats.ByJA4.Enabled {
				cfg.RateLimiter.ByJA4 = bridgeRateStrategy(strats.ByJA4)
			}
			if strats.ByIPJA4Pair.Enabled {
				cfg.RateLimiter.ByIPJA4 = bridgeRateStrategy(strats.ByIPJA4Pair)
			}
		}
	}
	// Support both by_ip_ja4 and by_ip_ja4_pair on top-level rate_limiter.
	if cfg.RateLimiter.ByIPJA4 == (RateLimiterStrategyYAML{}) && cfg.RateLimiter.ByIPJA4Pair != (RateLimiterStrategyYAML{}) {
		cfg.RateLimiter.ByIPJA4 = cfg.RateLimiter.ByIPJA4Pair
	}
	// Bridge nested tcp_analyzer sub-blocks when present.
	ta := &cfg.TCPAnalyzer
	if ta.SessionResumption != nil {
		ta.SessionResumptionEnabled = ta.SessionResumption.Enabled
		if ta.SessionResumption.MinConnections > 0 {
			ta.MinConnectionsForSessionCheck = ta.SessionResumption.MinConnections
		}
	}
	if ta.ConnectionLifespan != nil {
		ta.ShortLifespanEnabled = ta.ConnectionLifespan.Enabled
		if ta.ConnectionLifespan.ThresholdMS > 0 {
			ta.ShortLifespanThresholdMS = ta.ConnectionLifespan.ThresholdMS
		}
	}
	if ta.ConcurrentConnections != nil {
		ta.ConcurrencyEnabled = ta.ConcurrentConnections.Enabled
		if ta.ConcurrentConnections.Thresholds.Moderate > 0 {
			ta.ConcurrencyModerate = ta.ConcurrentConnections.Thresholds.Moderate
		}
		if ta.ConcurrentConnections.Thresholds.High > 0 {
			ta.ConcurrencyHigh = ta.ConcurrentConnections.Thresholds.High
		}
		if ta.ConcurrentConnections.Thresholds.Severe > 0 {
			ta.ConcurrencySevere = ta.ConcurrentConnections.Thresholds.Severe
		}
	}
	if ta.ReturnVisitor != nil {
		ta.ReturnVisitorEnabled = ta.ReturnVisitor.Enabled
		if ta.ReturnVisitor.TrustedDays > 0 {
			ta.ReturnVisitorMinDays = ta.ReturnVisitor.TrustedDays
		}
		if ta.ReturnVisitor.TrustedAllowRate > 0 {
			ta.ReturnVisitorMinAllowRate = ta.ReturnVisitor.TrustedAllowRate
		}
	}
}

func bridgeRateStrategy(s SecurityRateStrategyYAML) RateLimiterStrategyYAML {
	window := s.Window
	if window <= 0 {
		window = 1.0
	}
	return RateLimiterStrategyYAML{
		Enabled:    s.Enabled,
		Suspicious: s.Thresholds.Suspicious,
		Block:      s.Thresholds.Block,
		Ban:        s.Thresholds.Ban,
		Window:     window,
		TTL:        s.BanDuration,
	}
}

// expandEnvVars replaces ${VAR} and ${VAR:-default} in s with the corresponding
// environment variable value (or the default if the variable is unset/empty).
// If VAR is unset or empty, it also checks for ${VAR}_FILE and reads that file's
// content (trimming whitespace), enabling direct Docker/Kubernetes secrets
// integration without requiring a shell wrapper.
func expandEnvVars(s string) string {
	return envVarPattern.ReplaceAllStringFunc(s, func(match string) string {
		sub := envVarPattern.FindStringSubmatch(match)
		if sub == nil {
			return match
		}
		varName := sub[1]
		defaultVal := sub[2]
		if val, ok := os.LookupEnv(varName); ok && val != "" {
			return val
		}
		// Check for ${VAR}_FILE if $VAR is unset/empty
		if filePath, ok := os.LookupEnv(varName + "_FILE"); ok && filePath != "" {
			if data, err := os.ReadFile(filePath); err == nil {
				fileVal := strings.TrimSpace(string(data))
				if fileVal != "" {
					return fileVal
				}
			}
		}
		return defaultVal
	})
}

// DefaultConfig returns a Config with conservative defaults matching proxy.yml.
// Exported for use in tests (Phase 200a).
func DefaultConfig() *Config {
	return &Config{
		Proxy: ProxyConfig{
			BindHost:            "0.0.0.0",
			BindPort:            FlexInt(8080),
			BackendHost:         "backend",
			BackendPort:         FlexInt(443),
			TarpitHost:          "tarpit",
			TarpitPort:          FlexInt(8888),
			MaxConnections:      1000,
			DrainTimeoutSeconds: 30,
			ConnectionTimeout:   30,
			ReadTimeout:         30,
			WriteTimeout:        30,
			ProxyProtocol:       true,
			BufferSize:          8192,
			// phase-231a: off by default (fail-open); v1 if enabled without a version.
			WriteProxyProtocol:        false,
			WriteProxyProtocolVersion: 1,
			StreamMaxLen:              100000,
		},
		Redis: RedisConfig{
			Host:    "redis",
			Port:    6379,
			DB:      0,
			Timeout: 5,
			SSL:     false,
		},
		Security: SecurityConfig{
			WhitelistEnabled: true,
			BlacklistEnabled: true,
			RateLimiting:     true,
			TarpitEnabled:    true,
			BanDuration:      604800,
		},
		MonitorMode: MonitorModeConfig{
			Dial:                 0,
			BlockingAcknowledged: false,
			MaxDialChangePerHour: 25,
		},
		RiskScorer: RiskScorerConfig{
			Thresholds: ThresholdsConfig{
				Flag:      20,
				RateLimit: 35,
				Tarpit:    55,
				Block:     70,
				Ban:       85,
			},
		},
		SecurityPolicy: SecurityPolicyConfig{
			FailOpen: boolPtr(true),
			Subsystems: map[string]bool{
				"redis_failure":           true,
				"queue_saturation":        true,
				"geo_enrichment_failure":  true,
				"reputation_feed_failure": true,
			},
			CircuitBreaker: CircuitBreakerConfig{
				FailureThreshold: 5,
				CooldownSeconds:  10,
			},
			// JA4PROXY-2026-0004: ALPN is attacker-controlled. Default OFF.
			ALPNBrowserBypass:      BypassConfig{Enabled: false},
			JA4WhitelistBypass:     BypassConfig{Enabled: true},
			JA4BlockingEnabled:     BypassConfig{Enabled: true},
			MTLSBypass:             BypassConfig{Enabled: true},
			StaticIPAllowlist:      BypassConfig{Enabled: true},
			CountryBlockingEnabled: BypassConfig{Enabled: true},
			SpamhausBypass:         BypassConfig{Enabled: true},
			TLSVersionBypass:       BypassConfig{Enabled: true},
		},
		Logging: LoggingConfig{
			Level:       "INFO",
			JSONEnabled: false,
			Format:      "legacy",
		},
		Metrics: MetricsConfig{
			Enabled:        true,
			Port:           9090,
			BindHost:       "127.0.0.1",
			RateLimitRPS:   20,
			RateLimitBurst: 40,
		},
		Monitoring: MonitoringConfig{
			Enabled:                 false,
			NTPCheckIntervalSeconds: 60,
			MaxDriftSeconds:         0.05,
		},
		Sync: SyncAgentConfig{
			DCID:                 "dc-a",
			ListenAddr:           ":7379",
			RPCListenAddr:        ":7380",
			BufferMaxLen:         50000,
			InboundConsumerGroup: "sync-group",
		},
		Tarpit: TarpitConfig{
			MaxActiveConnections:     500,
			MaxPerIP:                 3,
			OverflowAction:           "block",
			InactivityTimeoutSeconds: 60,
			MaxLifetimeSeconds:       300,
		},
		ASNClassifier: ASNClassifierConfigYAML{
			Enabled:            true,
			DatacenterListPath: "config/asn_datacenter_list.yml",
			MaxMindDBPath:      "config/GeoLite2-ASN.mmdb",
			TorExitList: struct {
				Enabled                bool   `yaml:"enabled"`
				RefreshIntervalSeconds int    `yaml:"refresh_interval_seconds"`
				DownloadURL            string `yaml:"download_url"`
			}{
				Enabled:                true,
				RefreshIntervalSeconds: 3600,
				DownloadURL:            "https://check.torproject.org/tor-exit-consensus",
			},
			RiskContributions: struct {
				Tor         int `yaml:"tor"`
				Datacenter  int `yaml:"datacenter"`
				VPN         int `yaml:"vpn"`
				Unknown     int `yaml:"unknown"`
				Residential int `yaml:"residential"`
				Mobile      int `yaml:"mobile"`
			}{
				Tor:         40,
				Datacenter:  20,
				VPN:         10,
				Unknown:     5,
				Residential: 0,
				Mobile:      0,
			},
		},
		DNSEnrichment: DNSEnrichmentConfigYAML{
			Enabled:                true,
			QueueSize:              1000,
			WorkerCount:            5,
			TTLSeconds:             86400,
			ResolverTimeoutSeconds: 5,
			FCrDNS: struct {
				Enabled                   bool `yaml:"enabled"`
				CacheTTLSeconds           int  `yaml:"cache_ttl_seconds"`
				NoPTRScore                int  `yaml:"no_ptr_score"`
				FCrDNSFailedScore         int  `yaml:"fcrdns_failed_score"`
				ResidentialScoreReduction int  `yaml:"residential_score_reduction"`
			}{
				Enabled:                   true,
				CacheTTLSeconds:           21600,
				NoPTRScore:                15,
				FCrDNSFailedScore:         20,
				ResidentialScoreReduction: 10,
			},
		},
		Beaconing: BeaconingConfigYAML{
			Enabled:                  true,
			MinObservations:          8,
			WindowSize:               20,
			ObservationWindowSeconds: 3600,
			Score:                    35,
			LongWindow: struct {
				Enabled         bool `yaml:"enabled"`
				WindowSeconds   int  `yaml:"window_seconds"`
				MinObservations int  `yaml:"min_observations"`
				Score           int  `yaml:"score"`
			}{
				Enabled:         true,
				WindowSeconds:   86400,
				MinObservations: 5,
				Score:           20,
			},
		},
		AbuseIPDB: AbuseIPDBConfigYAML{
			Enabled:           false,
			APIURL:            "https://api.abuseipdb.com/api/v2/check",
			CacheTTLSeconds:   14400,
			SharedIPThreshold: 50,
			QueueSize:         500,
			WorkerCount:       3,
			ScoreCap:          40,
		},
		RDAPEnrichment: RDAPConfigYAML{
			Enabled:          true,
			QueueSize:        500,
			WorkerCount:      3,
			MinEnqueueScore:  20,
			KnownBadOrgsPath: "config/known_bad_orgs.yml",
			OrgReputation: struct {
				Enabled bool `yaml:"enabled"`
				Score   int  `yaml:"score"`
			}{
				Enabled: true,
				Score:   45,
			},
			NewNetblockFlagging: struct {
				Enabled    bool `yaml:"enabled"`
				MaxAgeDays int  `yaml:"max_age_days"`
				Score      int  `yaml:"score"`
			}{
				Enabled:    true,
				MaxAgeDays: 90,
				Score:      20,
			},
			BlockExpansion: struct {
				Enabled                 bool `yaml:"enabled"`
				MinTriggerScore         int  `yaml:"min_trigger_score"`
				MaxPrefixLengthV4       int  `yaml:"max_prefix_length_v4"`
				MaxPrefixLengthV6       int  `yaml:"max_prefix_length_v6"`
				RequireNoBrowserTraffic bool `yaml:"require_no_browser_traffic"`
				RequireKnownBadOrg      bool `yaml:"require_known_bad_org"`
				ExpansionBanDuration    int  `yaml:"expansion_ban_duration"`
				MaxExpansionsPerHour    int  `yaml:"max_expansions_per_hour"`
			}{
				Enabled: false,
			},
		},
		Fingerprinting: FingerprintingConfigYAML{
			JA4X: struct {
				Enabled        bool `yaml:"enabled"`
				BlacklistScore int  `yaml:"blacklist_score"`
				EmitInLogs     bool `yaml:"emit_in_logs"`
			}{
				Enabled:        true,
				BlacklistScore: 80,
				EmitInLogs:     true,
			},
		},
		TCPAnalyzer: TCPAnalyzerConfigYAML{
			Enabled:                       true,
			SessionResumptionEnabled:      true,
			MinConnectionsForSessionCheck: 10,
			ShortLifespanEnabled:          true,
			ShortLifespanThresholdMS:      500,
			ConcurrencyEnabled:            true,
			ConcurrencyModerate:           20,
			ConcurrencyHigh:               50,
			ConcurrencySevere:             100,
			ReturnVisitorEnabled:          true,
			ReturnVisitorMinDays:          7,
			ReturnVisitorMinAllowRate:     0.90,
		},
		StaticAllowlist: StaticAllowlistConfigYAML{
			Enabled: true,
			IPs:     []StaticIPConfigYAML{},
		},
		Webhooks: WebhooksConfig{
			Enabled:                   false,
			StreamKey:                 "events:connection",
			DLQKey:                    "webhooks:dlq",
			Endpoints:                 []WebhookEndpointConfig{},
			StreamQueueCapacity:       4096,
			StreamWorkers:             4,
			StreamWriteTimeoutSeconds: 2.0,
		},
		AutoEscalate: AutoEscalateConfig{
			Enabled:               false,
			TarpitAtOffense:       1,
			BlockAtOffense:        3,
			BanAtOffense:          5,
			BanHours:              24,
			OffenseTTLHours:       48,
			SharedIPCIDRThreshold: 10,
		},
		DatacenterPolicy: DatacenterPolicyConfig{
			Action:     "score",
			Exceptions: []uint{13335, 54113, 20940}, // Cloudflare, Fastly, Akamai
			LogActions: true,
		},
	}
}

// ── Config struct hierarchy ───────────────────────────────────────────────

// Config is the top-level configuration structure. Field names match proxy.yml.
type Config struct {
	Proxy                  ProxyConfig                  `yaml:"proxy"`
	Backend                BackendConfig                `yaml:"backend"` // phase-880c
	Redis                  RedisConfig                  `yaml:"redis"`
	Security               SecurityConfig               `yaml:"security"`
	MonitorMode            MonitorModeConfig            `yaml:"monitor_mode"`
	SecurityPolicy         SecurityPolicyConfig         `yaml:"security_policy"`
	RiskScorer             RiskScorerConfig             `yaml:"risk_scorer"`
	Logging                LoggingConfig                `yaml:"logging"`
	Metrics                MetricsConfig                `yaml:"metrics"`
	Tarpit                 TarpitConfig                 `yaml:"tarpit"`
	TLSEnforcer            TLSEnforcerConfigYAML        `yaml:"tls_enforcer"`
	SNIAnalyzer            SNIAnalyzerConfigYAML        `yaml:"sni_analyzer"`
	GeoIP                  GeoIPConfigYAML              `yaml:"geoip"`
	TCPAnalyzer            TCPAnalyzerConfigYAML        `yaml:"tcp_analyzer"`
	RateLimiter            RateLimiterConfigYAML        `yaml:"rate_limiter"`
	ASNClassifier          ASNClassifierConfigYAML      `yaml:"asn_classifier"`
	DNSEnrichment          DNSEnrichmentConfigYAML      `yaml:"dns_enrichment"`
	Blocklists             BlocklistsConfigYAML         `yaml:"blocklists"`
	Beaconing              BeaconingConfigYAML          `yaml:"beaconing_detector"`
	AbuseIPDB              AbuseIPDBConfigYAML          `yaml:"abuseipdb"`
	RDAPEnrichment         RDAPConfigYAML               `yaml:"rdap_enrichment"`
	Fingerprinting         FingerprintingConfigYAML     `yaml:"fingerprinting"`
	StaticAllowlist        StaticAllowlistConfigYAML    `yaml:"static_allowlist"`
	Webhooks               WebhooksConfig               `yaml:"webhooks"`                 // phase-80
	Monitoring             MonitoringConfig             `yaml:"monitoring"`               // phase-88
	Sync                   SyncAgentConfig              `yaml:"sync"`                     // phase-88
	TrustedUpstreamSources TrustedUpstreamSourcesConfig `yaml:"trusted_upstream_sources"` // phase-94i2
	UpstreamTrust          UpstreamTrustConfig          `yaml:"upstream_trust"`           // phase-878c
	LocalCache             LocalCacheConfigYAML         `yaml:"local_cache"`              // phase-878b
	MTLS                   MTLSConfigYAML               `yaml:"mtls"`                     // phase-878b
	TapConsumer            TapConsumerConfigYAML        `yaml:"tap_consumer"`             // phase-203a
	JA4TConsumer           JA4TConsumerConfigYAML       `yaml:"ja4t_consumer"`            // phase-316c
	AutoEscalate           AutoEscalateConfig           `yaml:"auto_escalate"`            // phase-248
	DatacenterPolicy       DatacenterPolicyConfig       `yaml:"datacenter_policy"`        // phase-249
	DecisionCache          DecisionCacheConfig          `yaml:"decision_cache"`           // phase-515
	ConnectionPolicy       ConnectionPolicyConfig       `yaml:"connection_policy"`        // phase-875b

	// Shared config/proxy.yml sections consumed by Python management/analytics
	// services or standalone cmd/ja4-tap (Phase 878b KnownFields(true) parity).
	Backup             map[string]any `yaml:"backup"`
	Management         map[string]any `yaml:"management"`
	ConfigSection      map[string]any `yaml:"config"`
	EDL                map[string]any `yaml:"edl"`
	Attribution        map[string]any `yaml:"attribution"`
	Behavioral         map[string]any `yaml:"behavioral"`
	GreyNoise          map[string]any `yaml:"greynoise"`
	AlienVault         map[string]any `yaml:"alienvault"`
	MISP               map[string]any `yaml:"misp"`
	ThreatFox          map[string]any `yaml:"threatfox"`
	VirusTotal         map[string]any `yaml:"virustotal"`
	ThreatIntelligence map[string]any `yaml:"threat_intelligence"`
	Telemetry          map[string]any `yaml:"telemetry"`
	Deception          map[string]any `yaml:"deception"`
	Runtime            map[string]any `yaml:"runtime"`
	Integrity          map[string]any `yaml:"integrity"`
	GDPR               map[string]any `yaml:"gdpr"`
	Reporting          map[string]any `yaml:"reporting"`
	ThreatIntel        map[string]any `yaml:"threat_intel"`
	Tap                map[string]any `yaml:"tap"`
}

// UpstreamTrustEnabled reports whether PROXY protocol trust is explicitly
// enabled via top-level upstream_trust.enabled or legacy proxy.upstream_trust.enabled
// (Phase 878c, [SEC-02]).
func (c *Config) UpstreamTrustEnabled() bool {
	if c == nil {
		return false
	}
	return c.UpstreamTrust.Enabled || c.Proxy.UpstreamTrust.Enabled
}

// BuildTrustedCIDRs returns the effective list of trusted PROXY protocol source
// CIDRs. Returns nil unconditionally when UpstreamTrustEnabled() is false so
// static_cidrs can never be trusted by default (Phase 878c, [SEC-02]).
func BuildTrustedCIDRs(cfg *Config) []string {
	if cfg == nil || !cfg.UpstreamTrustEnabled() {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, list := range [][]string{
		cfg.UpstreamTrust.TrustedCIDRs,
		cfg.Proxy.UpstreamTrust.TrustedCIDRs,
		cfg.TrustedUpstreamSources.StaticCIDRs,
	} {
		for _, c := range list {
			c = strings.TrimSpace(c)
			if c == "" || seen[c] {
				continue
			}
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// LocalCacheEntryYAML describes one cache tier under local_cache:.
type LocalCacheEntryYAML struct {
	MaxSize    int `yaml:"max_size"`
	TTLSeconds int `yaml:"ttl_seconds"`
}

// LocalCacheConfigYAML holds local_cache settings from proxy.yml.
type LocalCacheConfigYAML struct {
	WhitelistDecisions LocalCacheEntryYAML `yaml:"whitelist_decisions"`
	BlockDecisions     LocalCacheEntryYAML `yaml:"block_decisions"`
	AbuseIPDBScores    LocalCacheEntryYAML `yaml:"abuseipdb_scores"`
	ASNClass           LocalCacheEntryYAML `yaml:"asn_class"`
}

// MTLSConfigYAML holds mTLS settings from proxy.yml.
type MTLSConfigYAML struct {
	Enabled           bool     `yaml:"enabled"`
	CACertPath        string   `yaml:"ca_cert_path"`
	RequireClientCert bool     `yaml:"require_client_cert"`
	CertCNAllowlist   []string `yaml:"cert_cn_allowlist"`
}

// ── Phase 875b: declarative connection policy (Layer 2) ───────────────────

// ConnectionPolicyConfig is the top-level `connection_policy:` block — a
// declarative, stateless allow/block/tarpit gate evaluated synchronously in
// the pipeline before the async scoring queue (PHASE_875.md :147-220).
//
// Strict typed parsing: `UnmarshalYAML` rejects unknown and duplicate keys.
// Every field has a fail-open default resolved in `normalizeConnectionPolicy`
// so an omitted or garbage block never fails the load.
type ConnectionPolicyConfig struct {
	// Enabled is nil→true (phase-875b): the policy engine is inert unless a
	// compiled policy exists, so enabling by default is safe — with zero rules
	// Evaluate() is a no-op. Operators disable it explicitly with
	// `enabled: false`.
	Enabled *bool `yaml:"enabled"`
	// Mode is "enforce" (default) or "shadow". Shadow evaluates every rule for
	// telemetry only and never mutates the live verdict.
	Mode string `yaml:"mode"`
	// DefaultAction applies when no rule matches: "pipeline" (default — normal
	// scoring), "allow", "block", or "tarpit". block/tarpit require
	// DefaultDenyAcknowledged under enforce mode.
	DefaultAction string `yaml:"default_action"`
	// DefaultDenyAcknowledged must be true when mode is enforce and
	// DefaultAction is block or tarpit (PHASE_875.md :189).
	DefaultDenyAcknowledged bool `yaml:"default_deny_acknowledged"`
	// RequireGeoIPForCountryRules defaults to true: an enabled enforced rule
	// referencing country/country_known aborts startup/reload when the GeoIP
	// DB is missing (PHASE_875.md :279). Resolved from nil in normalization.
	RequireGeoIPForCountryRules *bool `yaml:"require_geoip_for_country_rules"`
	// AllowUnknownCountry makes unknown-country connections match no country
	// predicate, including negated ones (fail-open). When false (default), a
	// negated country matches an unknown country (naive).
	AllowUnknownCountry bool `yaml:"allow_unknown_country"`
	// Rules is the ordered rule list, evaluated top to bottom; first enforced
	// terminal match wins. Max 256 rules (PHASE_875.md :218).
	Rules []PolicyRuleConfig `yaml:"rules"`
}

// connectionPolicyAllowedKeys is the phase-875b allowlist of keys accepted
// under connection_policy:. Anything else is rejected at load time.
var connectionPolicyAllowedKeys = map[string]bool{
	"enabled":                         true,
	"mode":                            true,
	"default_action":                  true,
	"default_deny_acknowledged":       true,
	"require_geoip_for_country_rules": true,
	"allow_unknown_country":           true,
	"rules":                           true,
}

// UnmarshalYAML implements strict decoding for connection_policy: — unknown
// keys and duplicate keys are rejected, and every value must decode into its
// documented Go type.
func (c *ConnectionPolicyConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("connection_policy: expected a mapping, got kind %d", value.Kind)
	}
	seen := make(map[string]bool, len(value.Content)/2)
	for i := 0; i < len(value.Content); i += 2 {
		key := value.Content[i].Value
		if !connectionPolicyAllowedKeys[key] {
			return fmt.Errorf("connection_policy: unknown key %q (allowed: enabled, mode, default_action, default_deny_acknowledged, require_geoip_for_country_rules, allow_unknown_country, rules)", key)
		}
		if seen[key] {
			return fmt.Errorf("connection_policy: duplicate key %q", key)
		}
		seen[key] = true
	}
	type plain ConnectionPolicyConfig
	var v plain
	if err := value.Decode(&v); err != nil {
		return err
	}
	*c = ConnectionPolicyConfig(v)
	return nil
}

// PolicyRuleConfig is one declarative rule: a match predicate tree and the
// action taken when it matches (PHASE_875.md :158-171).
//
// Strict typed parsing: `UnmarshalYAML` rejects unknown and duplicate keys.
type PolicyRuleConfig struct {
	// Name is unique, matching ^[a-z0-9][a-z0-9_-]{0,63}$ (PHASE_875.md :218).
	Name string `yaml:"name"`
	// Enabled is nil→true (phase-875b).
	Enabled *bool `yaml:"enabled"`
	// Mode is "" (inherit the policy mode) or "shadow" (per-rule shadow under
	// a top-level enforce mode; PHASE_875.md :187).
	Mode string `yaml:"mode"`
	// Match is the predicate tree; sibling keys within a match map are AND-ed.
	Match PolicyMatchYAML `yaml:"match"`
	// Action is allow | pipeline | block | tarpit | flag | score.
	Action string `yaml:"action"`
	// Score is required non-zero in [-100,100] for action score, and must be 0
	// for action flag (PHASE_875.md :182).
	Score int `yaml:"score"`
	// BypassTLSEnforcer skips the TLSEnforcer check entirely for this rule's
	// verdict (PHASE_875.md :180, :254).
	BypassTLSEnforcer bool `yaml:"bypass_tls_enforcer"`
}

// policyRuleAllowedKeys is the phase-875b allowlist of keys accepted under a
// rule. Anything else is rejected at load time.
var policyRuleAllowedKeys = map[string]bool{
	"name":                true,
	"enabled":             true,
	"mode":                true,
	"match":               true,
	"action":              true,
	"score":               true,
	"bypass_tls_enforcer": true,
}

// UnmarshalYAML implements strict decoding for a policy rule — unknown keys
// and duplicate keys are rejected, and every value must decode into its
// documented Go type.
func (r *PolicyRuleConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("policy rule: expected a mapping, got kind %d", value.Kind)
	}
	seen := make(map[string]bool, len(value.Content)/2)
	for i := 0; i < len(value.Content); i += 2 {
		key := value.Content[i].Value
		if !policyRuleAllowedKeys[key] {
			return fmt.Errorf("policy rule: unknown key %q (allowed: name, enabled, mode, match, action, score, bypass_tls_enforcer)", key)
		}
		if seen[key] {
			return fmt.Errorf("policy rule: duplicate key %q", key)
		}
		seen[key] = true
	}
	type plain PolicyRuleConfig
	var v plain
	if err := value.Decode(&v); err != nil {
		return err
	}
	*r = PolicyRuleConfig(v)
	return nil
}

// policyMaxMatchDepth is the maximum AST nesting depth (PHASE_875.md :218).
const policyMaxMatchDepth = 4

// policyStringList accepts either a scalar or a sequence YAML value for
// predicate fields whose grammar is `string | []string` (PHASE_875.md
// :198-212). Scalars are kept as the single element; sequences decode into
// the slice. Semantic validation (version comparators, CIDR shape, hex
// ciphers, alpha-2 codes) happens in validateConnectionPolicy, not here.
type policyStringList []string

// UnmarshalYAML implements yaml.Unmarshaler for policyStringList.
func (l *policyStringList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		// yaml.v3 resolves plain scalars (e.g. `1.3` → !!float) but keeps
		// the raw text in value.Value, so a scalar is always taken verbatim.
		*l = append(*l, value.Value)
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := value.Decode(&items); err != nil {
			return err
		}
		*l = items
		return nil
	default:
		return fmt.Errorf("expected a string or a list of strings, got YAML kind %d", value.Kind)
	}
}

// PolicyMatchYAML is the predicate tree of a rule. Every predicate is
// optional; sibling keys present in one match map are AND-ed. Combinators:
// `all` (list of match maps, all must match), `any` (at least one), `not`
// (negation of one match map). Unknown and duplicate keys are rejected.
//
// Values accept both scalar and list forms where the grammar allows
// (`string | []string`), via policyStringList.
type PolicyMatchYAML struct {
	TLSParsed             *bool             `yaml:"tls_parsed"`
	TLSVersion            policyStringList  `yaml:"tls_version"`
	LegacyTLSVersion      policyStringList  `yaml:"legacy_tls_version"`
	SupportedVersionsHas  policyStringList  `yaml:"supported_versions_has"`
	SupportedVersionsOnly policyStringList  `yaml:"supported_versions_only"`
	HasWeakCipher         *bool             `yaml:"has_weak_cipher"`
	CipherSuitesHas       policyStringList  `yaml:"cipher_suites_has"`
	CipherSuitesOnly      policyStringList  `yaml:"cipher_suites_only"`
	SNIPresent            *bool             `yaml:"sni_present"`
	SNI                   policyStringList  `yaml:"sni"`
	SNISuffix             policyStringList  `yaml:"sni_suffix"`
	ALPN                  policyStringList  `yaml:"alpn"`
	JA4                   policyStringList  `yaml:"ja4"`
	JA4Prefix             policyStringList  `yaml:"ja4_prefix"`
	CIDR                  policyStringList  `yaml:"cidr"`
	CountryKnown          *bool             `yaml:"country_known"`
	Country               []string          `yaml:"country"`
	All                   []PolicyMatchYAML `yaml:"all"`
	Any                   []PolicyMatchYAML `yaml:"any"`
	Not                   *PolicyMatchYAML  `yaml:"not"`
}

// policyMatchAllowedKeys is the phase-875b allowlist of predicate and
// combinator keys accepted inside a `match:` map (PHASE_875.md :195-213).
// Anything else is rejected at load time.
var policyMatchAllowedKeys = map[string]bool{
	"tls_parsed":              true,
	"tls_version":             true,
	"legacy_tls_version":      true,
	"supported_versions_has":  true,
	"supported_versions_only": true,
	"has_weak_cipher":         true,
	"cipher_suites_has":       true,
	"cipher_suites_only":      true,
	"sni_present":             true,
	"sni":                     true,
	"sni_suffix":              true,
	"alpn":                    true,
	"ja4":                     true,
	"ja4_prefix":              true,
	"cidr":                    true,
	"country_known":           true,
	"country":                 true,
	"all":                     true,
	"any":                     true,
	"not":                     true,
}

// UnmarshalYAML implements strict decoding for a `match:` map — unknown keys
// and duplicate keys are rejected, and every value must decode into its
// documented Go type. Nested `all`/`any`/`not` combinators recurse through
// this same unmarshaler because the plain-alias decode retains field types
// (and their methods).
func (m *PolicyMatchYAML) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("policy match: expected a mapping, got kind %d", value.Kind)
	}
	seen := make(map[string]bool, len(value.Content)/2)
	for i := 0; i < len(value.Content); i += 2 {
		key := value.Content[i].Value
		if !policyMatchAllowedKeys[key] {
			return fmt.Errorf("policy match: unknown key %q (allowed: tls_parsed, tls_version, legacy_tls_version, supported_versions_has, supported_versions_only, has_weak_cipher, cipher_suites_has, cipher_suites_only, sni_present, sni, sni_suffix, alpn, ja4, ja4_prefix, cidr, country_known, country, all, any, not)", key)
		}
		if seen[key] {
			return fmt.Errorf("policy match: duplicate key %q", key)
		}
		seen[key] = true
	}
	type plain PolicyMatchYAML
	var v plain
	if err := value.Decode(&v); err != nil {
		return err
	}
	*m = PolicyMatchYAML(v)
	return nil
}

// ── Phase 875b: root near-miss detection ──────────────────────────────────

// configRootKeys is the set of known top-level config keys, derived by
// reflection from the Config struct's yaml tags so it can never drift from
// the schema (PHASE_875.md :216). Built once at package init.
var configRootKeys = buildConfigRootKeys()

func buildConfigRootKeys() map[string]bool {
	keys := make(map[string]bool)
	t := reflect.TypeOf(Config{})
	for i := 0; i < t.NumField(); i++ {
		tag, ok := t.Field(i).Tag.Lookup("yaml")
		if !ok {
			continue
		}
		name := tag
		if idx := strings.IndexByte(tag, ','); idx >= 0 {
			name = tag[:idx]
		}
		if name != "" && name != "-" {
			keys[name] = true
		}
	}
	return keys
}

// warnRootNearMisses WARNs when an unknown root-level config key is within
// Levenshtein distance 2 of a known key — catching typos like
// "connection_polcy" or "tls_enforser" that the decoder would silently
// ignore (PHASE_875.md :216). Keys farther than 2 edits away stay silent,
// preserving the unknown-keys-are-ignored contract (TestLoad_UnknownKeysIgnored).
// Non-mapping roots (null/scalar/sequence documents) are skipped: scalar and
// sequence roots already fail Decode earlier in Load.
func warnRootNearMisses(root *yaml.Node) {
	if root == nil || root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return
	}
	child := root.Content[0]
	if child == nil || child.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i < len(child.Content); i += 2 {
		key := child.Content[i].Value
		if key == "" || configRootKeys[key] {
			continue
		}
		best, bestDist := "", 0
		for known := range configRootKeys {
			d := levenshteinDistance(key, known)
			if bestDist == 0 || d < bestDist {
				best, bestDist = known, d
			}
		}
		if bestDist <= 2 {
			logrus.WithFields(logrus.Fields{
				"key":     key,
				"closest": best,
			}).Warn("config: unknown top-level key — did you mean it? (silently ignored)")
		}
	}
}

// levenshteinDistance returns the edit distance between a and b. Both inputs
// are short config keys; a simple two-row DP is sufficient.
func levenshteinDistance(a, b string) int {
	if a == b {
		return 0
	}
	la, lb := len(a), len(b)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			m := prev[j] + 1 // deletion
			if v := prev[j-1] + cost; v < m {
				m = v
			} // substitution
			if v := cur[j-1] + 1; v < m {
				m = v
			} // insertion
			cur[j] = m
		}
		prev, cur = cur, prev
	}
	return prev[lb]
}

// ── Phase 875b: connection-policy normalization & validation ──────────────

// policyNamePattern is the rule-name grammar: ^[a-z0-9][a-z0-9_-]{0,63}$
// (PHASE_875.md :218).
var policyNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// policyVersionComparatorPattern matches a tls_version / legacy_tls_version
// entry: a comparator (<, <=, =, >=, >) followed by a canonical version name
// (PHASE_875.md :198-199).
var policyVersionComparatorPattern = regexp.MustCompile(`^(<=|>=|=|<|>)(ssl3|1\.0|1\.1|1\.2|1\.3)$`)

// policyCipherHexPattern matches a cipher_suites_has/only entry: hex 0xHHHH
// (PHASE_875.md :203-204).
var policyCipherHexPattern = regexp.MustCompile(`^0x[0-9a-fA-F]{4}$`)

// policyAlpha2Pattern matches an ISO-3166 alpha-2 country code (PHASE_875.md :212).
var policyAlpha2Pattern = regexp.MustCompile(`^[A-Za-z]{2}$`)

// policyVersionNames is the accepted canonical version-name set for
// supported_versions_has / supported_versions_only entries (PHASE_875.md :200-201).
var policyVersionNames = map[string]bool{
	"ssl3": true,
	"1.0":  true,
	"1.1":  true,
	"1.2":  true,
	"1.3":  true,
}

// normalizeConnectionPolicy resolves every nil/empty field of the connection
// policy to its documented default and fails open on garbage enum values
// (PHASE_875.md :147-190). It never fails the load: invalid mode /
// default_action values resolve to safe defaults with a WARN, mirroring the
// tls_enforcer normalization pattern in Load.
func normalizeConnectionPolicy(cfg *Config) {
	cp := &cfg.ConnectionPolicy
	if cp.Enabled == nil {
		cp.Enabled = boolPtr(true)
	}
	switch cp.Mode {
	case "":
		cp.Mode = "enforce"
	case "enforce", "shadow":
	default:
		logrus.WithField("value", cp.Mode).
			Warn("config: unknown connection_policy.mode — defaulting to 'enforce' (fail-open)")
		cp.Mode = "enforce"
	}
	switch cp.DefaultAction {
	case "":
		cp.DefaultAction = "pipeline"
	case "pipeline", "allow", "block", "tarpit":
	default:
		logrus.WithField("value", cp.DefaultAction).
			Warn("config: unknown connection_policy.default_action — defaulting to 'pipeline' (fail-open)")
		cp.DefaultAction = "pipeline"
	}
	if cp.RequireGeoIPForCountryRules == nil {
		cp.RequireGeoIPForCountryRules = boolPtr(true)
	}
	// PHASE_875.md :184 — default_action: allow under enforce bypasses
	// scoring entirely; warn so the bypass is visible at startup/reload.
	if cp.Mode == "enforce" && cp.DefaultAction == "allow" {
		logrus.Warn("config: connection_policy.default_action: allow under mode: enforce — " +
			"unmatched connections bypass scoring entirely (BypassReason \"policy:default_allow\")")
	}
	for i := range cp.Rules {
		r := &cp.Rules[i]
		if r.Enabled == nil {
			r.Enabled = boolPtr(true)
		}
		switch r.Mode {
		case "":
			r.Mode = cp.Mode // inherit the top-level mode
		case "enforce", "shadow":
		default:
			logrus.WithFields(logrus.Fields{"rule": r.Name, "value": r.Mode}).
				Warn("config: unknown policy rule mode — inheriting policy mode (fail-open)")
			r.Mode = cp.Mode
		}
	}
}

// validateConnectionPolicy enforces the PHASE_875.md :176-219 guardrails on a
// normalized policy and returns a load/reload error on violations. It is a
// no-op when the policy is disabled (an inert gate cannot misbehave).
//
// Guardrails enforced:
//   - max 256 rules, AST depth <= 4, <= 1024 nodes, unique names matching
//     ^[a-z0-9][a-z0-9_-]{0,63}$, non-empty predicates/combinators (:218);
//   - enforce + default_action block|tarpit requires default_deny_acknowledged (:189);
//   - score/flag rules under enforce + default block|tarpit require a terminal
//     allow/pipeline rule, else every connection is denied before the
//     non-terminal rules ever run (:190);
//   - per-rule mode: shadow on allow/pipeline rules rejected when
//     default_action is block|tarpit (:187);
//   - not: { country: ... } rejected unless country_known: true in the negated
//     match or allow_unknown_country: true at the top level (:212);
//   - WARN when a negative-score rule matches only client-controlled bytes
//     without cidr/ja4 (:183);
//   - WARN when the worst-case cumulative negative score is below the -50
//     runtime clamp (:183 — the evaluator clamps the live contribution).
func validateConnectionPolicy(cfg *Config) error {
	cp := &cfg.ConnectionPolicy
	if cp.Enabled == nil || !*cp.Enabled {
		return nil
	}
	if len(cp.Rules) > 256 {
		return fmt.Errorf("connection_policy: %d rules exceeds the maximum of 256", len(cp.Rules))
	}

	totalNodes := 0
	seenNames := make(map[string]bool, len(cp.Rules))
	for i := range cp.Rules {
		r := &cp.Rules[i]
		if !policyNamePattern.MatchString(r.Name) {
			return fmt.Errorf("connection_policy: rule %d: name %q must match ^[a-z0-9][a-z0-9_-]{0,63}$", i, r.Name)
		}
		if seenNames[r.Name] {
			return fmt.Errorf("connection_policy: duplicate rule name %q", r.Name)
		}
		seenNames[r.Name] = true

		switch r.Action {
		case "allow", "pipeline", "block", "tarpit", "flag", "score":
		default:
			return fmt.Errorf("connection_policy: rule %q: unknown action %q (allowed: allow, pipeline, block, tarpit, flag, score)", r.Name, r.Action)
		}
		switch r.Action {
		case "score":
			if r.Score == 0 {
				return fmt.Errorf("connection_policy: rule %q: action score requires a non-zero score", r.Name)
			}
			if r.Score < -100 || r.Score > 100 {
				return fmt.Errorf("connection_policy: rule %q: score %d outside [-100, 100]", r.Name, r.Score)
			}
		case "flag":
			if r.Score != 0 {
				return fmt.Errorf("connection_policy: rule %q: action flag requires score: 0, got %d", r.Name, r.Score)
			}
		}
		// PHASE_875.md :187 — per-rule shadow is meaningless for terminal
		// pass-through rules when the default denies.
		if r.Mode == "shadow" && (r.Action == "allow" || r.Action == "pipeline") &&
			(cp.DefaultAction == "block" || cp.DefaultAction == "tarpit") {
			return fmt.Errorf("connection_policy: rule %q: per-rule mode: shadow on an %s rule is rejected when default_action is %s",
				r.Name, r.Action, cp.DefaultAction)
		}

		if err := validatePolicyMatch(&r.Match, 1, &totalNodes, cp); err != nil {
			return fmt.Errorf("connection_policy: rule %q: %w", r.Name, err)
		}
	}
	if totalNodes > 1024 {
		return fmt.Errorf("connection_policy: %d match nodes exceeds the maximum of 1024", totalNodes)
	}

	// PHASE_875.md :189 — default deny under enforce requires acknowledgement.
	if cp.Mode == "enforce" && (cp.DefaultAction == "block" || cp.DefaultAction == "tarpit") &&
		!cp.DefaultDenyAcknowledged {
		return fmt.Errorf("connection_policy: mode: enforce with default_action: %s requires default_deny_acknowledged: true",
			cp.DefaultAction)
	}

	// PHASE_875.md :190 — under enforce + default deny, non-terminal-only rules
	// never get a chance to run because every connection is denied at the gate.
	if cp.Mode == "enforce" && (cp.DefaultAction == "block" || cp.DefaultAction == "tarpit") {
		hasNonTerminal, hasTerminal := false, false
		for i := range cp.Rules {
			r := &cp.Rules[i]
			if r.Enabled != nil && !*r.Enabled {
				continue
			}
			switch r.Action {
			case "score", "flag":
				hasNonTerminal = true
			case "allow", "pipeline":
				hasTerminal = true
			}
		}
		if hasNonTerminal && !hasTerminal {
			return fmt.Errorf("connection_policy: score/flag rules under mode: enforce with default_action: %s require at least one terminal allow or pipeline rule (otherwise every connection is denied before the non-terminal rules can run)",
				cp.DefaultAction)
		}
	}

	// PHASE_875.md :183 — WARN on spoofable negative-score rules and on a
	// worst-case cumulative negative score below the -50 runtime clamp.
	totalNegative := 0
	for i := range cp.Rules {
		r := &cp.Rules[i]
		if r.Enabled != nil && !*r.Enabled {
			continue
		}
		if (r.Action == "score" || r.Action == "flag") && r.Score < 0 {
			totalNegative += r.Score
			if matchUsesOnlyClientControlledBytes(&r.Match) {
				logrus.WithFields(logrus.Fields{"rule": r.Name, "score": r.Score}).
					Warn("config: negative-score policy rule matches only client-controlled bytes (alpn/sni/tls_version family) without cidr/ja4 — the score is spoofable")
			}
		}
	}
	if totalNegative < -50 {
		logrus.WithField("total", totalNegative).
			Warn("config: cumulative negative policy score exceeds the -50 clamp — runtime contribution will be clamped to >= -50")
	}
	return nil
}

// validatePolicyMatch recursively validates one match map. depth is 1 for the
// rule's top-level match and increments per all/any/not level (max
// policyMaxMatchDepth, PHASE_875.md :218). totalNodes accumulates across all
// rules for the 1024-node budget.
func validatePolicyMatch(m *PolicyMatchYAML, depth int, totalNodes *int, cp *ConnectionPolicyConfig) error {
	return validatePolicyMatchWithCtx(m, depth, totalNodes, cp, false)
}

func validatePolicyMatchWithCtx(m *PolicyMatchYAML, depth int, totalNodes *int, cp *ConnectionPolicyConfig, outerCountryKnown bool) error {
	*totalNodes++
	if depth > policyMaxMatchDepth {
		return fmt.Errorf("match nesting depth %d exceeds the maximum of %d", depth, policyMaxMatchDepth)
	}
	present := 0
	if m.TLSParsed != nil {
		present++
	}
	if len(m.TLSVersion) > 0 {
		present++
		for _, v := range m.TLSVersion {
			if !policyVersionComparatorPattern.MatchString(v) {
				return fmt.Errorf("tls_version: %q must match <,<=,=,>=,> followed by ssl3, 1.0, 1.1, 1.2 or 1.3", v)
			}
		}
	}
	if len(m.LegacyTLSVersion) > 0 {
		present++
		for _, v := range m.LegacyTLSVersion {
			if !policyVersionComparatorPattern.MatchString(v) {
				return fmt.Errorf("legacy_tls_version: %q must match <,<=,=,>=,> followed by ssl3, 1.0, 1.1, 1.2 or 1.3", v)
			}
		}
	}
	if len(m.SupportedVersionsHas) > 0 || (m.SupportedVersionsHas != nil && len(m.SupportedVersionsHas) == 0) {
		if len(m.SupportedVersionsHas) == 0 {
			return fmt.Errorf("supported_versions_has: must contain at least one entry")
		}
		present++
		for _, v := range m.SupportedVersionsHas {
			if !policyVersionNames[v] {
				return fmt.Errorf("supported_versions_has: %q must be one of ssl3, 1.0, 1.1, 1.2, 1.3", v)
			}
		}
	}
	if len(m.SupportedVersionsOnly) > 0 || (m.SupportedVersionsOnly != nil && len(m.SupportedVersionsOnly) == 0) {
		if len(m.SupportedVersionsOnly) == 0 {
			return fmt.Errorf("supported_versions_only: must contain at least one entry")
		}
		present++
		for _, v := range m.SupportedVersionsOnly {
			if !policyVersionNames[v] {
				return fmt.Errorf("supported_versions_only: %q must be one of ssl3, 1.0, 1.1, 1.2, 1.3", v)
			}
		}
	}
	if m.HasWeakCipher != nil {
		present++
	}
	if len(m.CipherSuitesHas) > 0 || (m.CipherSuitesHas != nil && len(m.CipherSuitesHas) == 0) {
		if len(m.CipherSuitesHas) == 0 {
			return fmt.Errorf("cipher_suites_has: must contain at least one entry")
		}
		present++
		for _, v := range m.CipherSuitesHas {
			if !policyCipherHexPattern.MatchString(v) {
				return fmt.Errorf("cipher_suites_has: %q must be hex 0xHHHH", v)
			}
		}
	}
	if len(m.CipherSuitesOnly) > 0 || (m.CipherSuitesOnly != nil && len(m.CipherSuitesOnly) == 0) {
		if len(m.CipherSuitesOnly) == 0 {
			return fmt.Errorf("cipher_suites_only: must contain at least one entry")
		}
		present++
		for _, v := range m.CipherSuitesOnly {
			if !policyCipherHexPattern.MatchString(v) {
				return fmt.Errorf("cipher_suites_only: %q must be hex 0xHHHH", v)
			}
		}
	}
	if m.SNIPresent != nil {
		present++
	}
	if m.SNI != nil {
		if len(m.SNI) == 0 {
			return fmt.Errorf("sni: must contain at least one entry")
		}
		present++
		if err := validatePolicyNonEmptyStrings("sni", m.SNI); err != nil {
			return err
		}
	}
	if m.SNISuffix != nil {
		if len(m.SNISuffix) == 0 {
			return fmt.Errorf("sni_suffix: must contain at least one entry")
		}
		present++
		if err := validatePolicyNonEmptyStrings("sni_suffix", m.SNISuffix); err != nil {
			return err
		}
	}
	if m.ALPN != nil {
		if len(m.ALPN) == 0 {
			return fmt.Errorf("alpn: must contain at least one entry")
		}
		present++
		if err := validatePolicyNonEmptyStrings("alpn", m.ALPN); err != nil {
			return err
		}
	}
	if m.JA4 != nil {
		if len(m.JA4) == 0 {
			return fmt.Errorf("ja4: must contain at least one entry")
		}
		present++
		if err := validatePolicyNonEmptyStrings("ja4", m.JA4); err != nil {
			return err
		}
	}
	if m.JA4Prefix != nil {
		if len(m.JA4Prefix) == 0 {
			return fmt.Errorf("ja4_prefix: must contain at least one entry")
		}
		present++
		if err := validatePolicyNonEmptyStrings("ja4_prefix", m.JA4Prefix); err != nil {
			return err
		}
	}
	if m.CIDR != nil {
		if len(m.CIDR) == 0 {
			return fmt.Errorf("cidr: must contain at least one entry")
		}
		present++
		for _, v := range m.CIDR {
			if err := validatePolicyCIDR(v); err != nil {
				return err
			}
		}
	}
	if m.CountryKnown != nil {
		present++
	}
	if m.Country != nil {
		if len(m.Country) == 0 {
			return fmt.Errorf("country: must contain at least one entry")
		}
		present++
		for _, v := range m.Country {
			if !policyAlpha2Pattern.MatchString(v) {
				return fmt.Errorf("country: %q must be an ISO-3166 alpha-2 code", v)
			}
		}
	}
	if present == 0 && m.All == nil && m.Any == nil && m.Not == nil {
		return fmt.Errorf("empty match: at least one predicate or combinator is required")
	}
	hereKnown := outerCountryKnown || (m.CountryKnown != nil && *m.CountryKnown)
	if m.All != nil {
		if len(m.All) == 0 {
			return fmt.Errorf("all: must contain at least one match")
		}
		allKnown := hereKnown
		for i := range m.All {
			if m.All[i].CountryKnown != nil && *m.All[i].CountryKnown {
				allKnown = true
				break
			}
		}
		for i := range m.All {
			if err := validatePolicyMatchWithCtx(&m.All[i], depth+1, totalNodes, cp, allKnown); err != nil {
				return fmt.Errorf("all[%d]: %w", i, err)
			}
		}
	}
	if m.Any != nil {
		if len(m.Any) == 0 {
			return fmt.Errorf("any: must contain at least one match")
		}
		for i := range m.Any {
			if err := validatePolicyMatchWithCtx(&m.Any[i], depth+1, totalNodes, cp, hereKnown); err != nil {
				return fmt.Errorf("any[%d]: %w", i, err)
			}
		}
	}
	if m.Not != nil {
		// JA4PROXY-2027-0146 ([TLS-03]): placing country_known: true INSIDE
		// `not:` matches 100% of unknown-country connections by De Morgan's Law
		// (!(country == X && country_known) == (country != X || !country_known)).
		// Require country_known: true as an outer AND sibling of `not:` instead
		// (or explicit allow_unknown_country: true at the policy level).
		if matchContainsCountry(m.Not) && !cp.AllowUnknownCountry {
			if m.Not.CountryKnown != nil && *m.Not.CountryKnown {
				return fmt.Errorf("not: placing country_known: true inside 'not:' matches all unknown-country connections by De Morgan's Law; move 'country_known: true' outside 'not:' as an AND sibling or set allow_unknown_country: true")
			}
			if !hereKnown {
				return fmt.Errorf("not: negates a country predicate without an outer AND sibling 'country_known: true' or allow_unknown_country: true at the policy level — unknown-country connections would match the negation naively")
			}
		}
		if err := validatePolicyMatchWithCtx(m.Not, depth+1, totalNodes, cp, hereKnown); err != nil {
			return fmt.Errorf("not: %w", err)
		}
	}
	return nil
}

func validatePolicyNonEmptyStrings(field string, vals policyStringList) error {
	for _, v := range vals {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s: empty entry", field)
		}
	}
	return nil
}

// validatePolicyCIDR accepts a CIDR prefix or a bare IP and rejects v4-mapped
// forms that overlap the unmapped client-address space (PHASE_875.md :210 —
// "::ffff:0:0/96" is rejected in config).
func validatePolicyCIDR(v string) error {
	if p, err := netip.ParsePrefix(v); err == nil {
		if p.Addr().Is4In6() && p.Bits() <= 96 {
			return fmt.Errorf("cidr %q: v4-mapped range ::ffff:0:0/96 (or broader) is rejected — use the IPv4 form", v)
		}
		return nil
	}
	if a, err := netip.ParseAddr(v); err == nil {
		if a.Is4In6() {
			return fmt.Errorf("cidr %q: v4-mapped address — use the IPv4 form", v)
		}
		return nil
	}
	return fmt.Errorf("cidr %q: not a valid CIDR prefix or IP address", v)
}

// matchContainsCountry reports whether the match tree contains any country
// predicate (including under combinators).
func matchContainsCountry(m *PolicyMatchYAML) bool {
	if m == nil {
		return false
	}
	if len(m.Country) > 0 {
		return true
	}
	for i := range m.All {
		if matchContainsCountry(&m.All[i]) {
			return true
		}
	}
	for i := range m.Any {
		if matchContainsCountry(&m.Any[i]) {
			return true
		}
	}
	return matchContainsCountry(m.Not)
}

// matchUsesOnlyClientControlledBytes reports whether every predicate in the
// tree is drawn from the client-controlled key set (PHASE_875.md :183). An
// empty tree or a tree mixing in cidr/ja4/country returns false.
func matchUsesOnlyClientControlledBytes(m *PolicyMatchYAML) bool {
	if m == nil {
		return false
	}
	// At least one client-controlled predicate must be present.
	found := len(m.ALPN) > 0 || len(m.SNI) > 0 || len(m.SNISuffix) > 0 ||
		len(m.TLSVersion) > 0 || len(m.LegacyTLSVersion) > 0
	// Any non-client-controlled predicate disqualifies the WARN.
	if m.TLSParsed != nil || m.HasWeakCipher != nil || m.SNIPresent != nil ||
		m.CountryKnown != nil || len(m.Country) > 0 || len(m.CIDR) > 0 ||
		len(m.JA4) > 0 || len(m.JA4Prefix) > 0 ||
		len(m.SupportedVersionsHas) > 0 || len(m.SupportedVersionsOnly) > 0 ||
		len(m.CipherSuitesHas) > 0 || len(m.CipherSuitesOnly) > 0 {
		return false
	}
	if !found {
		return false
	}
	for i := range m.All {
		if !matchUsesOnlyClientControlledBytes(&m.All[i]) {
			return false
		}
	}
	for i := range m.Any {
		if !matchUsesOnlyClientControlledBytes(&m.Any[i]) {
			return false
		}
	}
	if m.Not != nil && !matchUsesOnlyClientControlledBytes(m.Not) {
		return false
	}
	return true
}

// DecisionCacheConfig configures the in-process per-connection decision cache
// (ADR-003). Zero/absent values fall back to the ADR-003 defaults in
// security.NewDecisionCache (ALLOW 30m, BLOCK 30s, 10000 entries), so the
// asymmetric-TTL behaviour holds even when the block is omitted. phase-515.
type DecisionCacheConfig struct {
	AllowTTLSeconds int `yaml:"allow_ttl_seconds"` // ALLOW cached long (ADR-003; default 1800)
	BlockTTLSeconds int `yaml:"block_ttl_seconds"` // BLOCK/other cached short (ADR-003; default 30)
	MaxEntries      int `yaml:"max_entries"`       // cap on cached decisions (default 10000)
}

// AutoEscalateConfig configures auto-escalating IP defense (Phase 248).
// Off by default. Enabled by setting auto_escalate.enabled: true in proxy.yml,
// or by Attack Mode activation (which sets attack_mode:escalate in Redis).
type AutoEscalateConfig struct {
	Enabled               bool `yaml:"enabled"`
	TarpitAtOffense       int  `yaml:"tarpit_at_offense"`
	BlockAtOffense        int  `yaml:"block_at_offense"`
	BanAtOffense          int  `yaml:"ban_at_offense"`
	BanHours              int  `yaml:"ban_hours"`
	OffenseTTLHours       int  `yaml:"offense_ttl_hours"`
	SharedIPCIDRThreshold int  `yaml:"shared_ip_cidr_threshold"`
}

// DatacenterPolicyConfig controls how traffic from datacenter ASNs is handled (Phase 249).
type DatacenterPolicyConfig struct {
	// Action: "score" (default) | "tarpit" | "block"
	// Unknown values are normalised to "score" on load.
	Action     string `yaml:"action"`
	Exceptions []uint `yaml:"exceptions"` // ASN numbers exempt from the policy
	LogActions bool   `yaml:"log_actions"`
}

// TapConsumerConfigYAML configures the phase-203a TAP JA4T OS-mismatch consumer.
// Default: disabled. Requires Phase 20 TAP node to be deployed.
type TapConsumerConfigYAML struct {
	Enabled                 bool `yaml:"enabled"`
	SignalScore             int  `yaml:"signal_score"`
	RedisTimeoutMs          int  `yaml:"redis_timeout_ms"`
	CacheTTLSeconds         int  `yaml:"cache_ttl_seconds"`
	MaxAgeSeconds           int  `yaml:"max_age_seconds"`
	NegativeCacheTTLSeconds int  `yaml:"negative_cache_ttl_seconds"` // phase-809, D-002
}

// JA4TConsumerConfigYAML configures the phase-316c TAP JA4T blocklist consumer.
// Default: disabled with an empty blocklist (silent). Requires the Go TAP sensor
// (Phase 316a/c) to be deployed writing fp:ja4t:ip:{ip}.
type JA4TConsumerConfigYAML struct {
	Enabled                 bool     `yaml:"enabled"`
	SignalScore             int      `yaml:"signal_score"`
	RedisTimeoutMs          int      `yaml:"redis_timeout_ms"`
	CacheTTLSeconds         int      `yaml:"cache_ttl_seconds"`
	NegativeCacheTTLSeconds int      `yaml:"negative_cache_ttl_seconds"` // phase-809, D-002
	Blocklist               []string `yaml:"blocklist"`
}

// MonitoringConfig holds multi-DC observability settings.
type MonitoringConfig struct {
	Enabled                 bool    `yaml:"enabled"`
	NTPCheckIntervalSeconds int     `yaml:"ntp_check_interval_seconds"`
	MaxDriftSeconds         float64 `yaml:"max_drift_seconds"`
}

// SyncAgentConfig holds cross-DC replication settings.
type SyncAgentConfig struct {
	DCID                 string   `yaml:"dc_id"`
	ListenAddr           string   `yaml:"listen_addr"`
	RPCListenAddr        string   `yaml:"rpc_listen_addr"`
	RemotePeers          []string `yaml:"remote_peers"`
	BufferMaxLen         int      `yaml:"buffer_maxlen"`
	InboundConsumerGroup string   `yaml:"inbound_consumer_group"`
	CertFile             string   `yaml:"cert_file"`
	KeyFile              string   `yaml:"key_file"`
	CAFile               string   `yaml:"ca_file"`
	IntegrityKeyFile     string   `yaml:"integrity_key_file"`
	IntegrityPubFile     string   `yaml:"integrity_pub_file"`
}

// UpstreamTrustConfig holds PROXY protocol trust settings (Phase 200a).
type UpstreamTrustConfig struct {
	Enabled      bool     `yaml:"enabled"`
	TrustedCIDRs []string `yaml:"trusted_cidrs"`
}

// TrustedUpstreamSourcesConfig holds dynamic trusted-upstream provider settings (phase-94i2).
type TrustedUpstreamSourcesConfig struct {
	NetBox      NetBoxSourceConfig `yaml:"netbox"`
	StaticCIDRs []string           `yaml:"static_cidrs"`
}

// NetBoxSourceConfig holds NetBox IPAM integration settings (phase-94i2).
type NetBoxSourceConfig struct {
	Enabled         bool   `yaml:"enabled"`
	URL             string `yaml:"url"`
	Token           string `yaml:"token"`
	Tag             string `yaml:"tag"`
	RefreshOnSIGHUP bool   `yaml:"refresh_on_sighup"`
}

// BackendConfig holds optional outbound backend pool/egress settings (Phase 880c).
type BackendConfig struct {
	SourceIPs []string `yaml:"source_ips"`
}

// ProxyConfig holds network listener and connection settings.
// BackendPort and BackendHost use FlexInt/FlexString to handle env var expansion
// which can produce quoted strings in YAML (e.g. "${BACKEND_PORT:-443}" → "443").
type ProxyConfig struct {
	Mode                         string              `yaml:"mode"`
	BindHost                     string              `yaml:"bind_host"`
	BindPort                     FlexInt             `yaml:"bind_port"`
	BackendHost                  string              `yaml:"backend_host"`
	BackendPort                  FlexInt             `yaml:"backend_port"`
	TarpitHost                   string              `yaml:"tarpit_host"`
	TarpitPort                   FlexInt             `yaml:"tarpit_port"`
	MaxConnections               int                 `yaml:"max_connections"`
	DrainTimeoutSeconds          int                 `yaml:"drain_timeout_seconds"`
	ConnectionTimeout            int                 `yaml:"connection_timeout"`
	ReadTimeout                  int                 `yaml:"read_timeout"`
	WriteTimeout                 int                 `yaml:"write_timeout"`
	KeepaliveTimeout             int                 `yaml:"keepalive_timeout"`
	BackendConnectTimeoutSeconds int                 `yaml:"backend_connect_timeout_seconds"`
	ProxyProtocol                bool                `yaml:"proxy_protocol"`
	BufferSize                   int                 `yaml:"buffer_size"`
	UpstreamTrust                UpstreamTrustConfig `yaml:"upstream_trust"`
	// phase-231a: write a PROXY protocol header to the backend so a passthrough
	// deployment preserves the real client IP without TLS decryption. Off by
	// default; a config missing these fields loads with the safe defaults.
	WriteProxyProtocol        bool  `yaml:"write_proxy_protocol"`
	WriteProxyProtocolVersion int   `yaml:"write_proxy_protocol_version"`
	StreamMaxLen              int64 `yaml:"stream_max_len"`
}

// RedisConfig holds Redis connection settings.
type RedisConfig struct {
	Host           string   `yaml:"host"`
	Port           FlexInt  `yaml:"port"`
	UnixSocketPath string   `yaml:"unix_socket_path"`
	MasterName     string   `yaml:"master_name"`
	Sentinels      []string `yaml:"sentinels"`
	DB             int      `yaml:"db"`
	Password       string   `yaml:"password"`
	Username       string   `yaml:"username"`
	Timeout        FlexInt  `yaml:"timeout"`
	SSL            bool     `yaml:"ssl"`
	SSLCertReqs    string   `yaml:"ssl_cert_reqs"`
	// JA4PROXY-2026-0019 — HMAC-SHA256 secret for authenticating Redis
	// pub/sub messages on security-critical channels (dial change, JA4
	// whitelist/blacklist mutations, RDAP CIDR bans). When set, the Go
	// subscriber refuses any message on a critical channel that is not
	// signed with this secret. When empty, all messages are accepted —
	// operators are warned at startup. Must match the Python publisher.
	PubSubHMACSecret string `yaml:"pubsub_hmac_secret"`

	// JA4PROXY-2026-0050 — per-service Redis ACL users. When Enabled is
	// false (the historical default), the proxy connects as the "default"
	// user which in a stock Redis install has `+@all ~*` — the exact
	// authority required to rewrite ban lists, whitelists, the dial, and
	// anything else. Leaving the default user unrestricted turns a stolen
	// Redis password (or a process compromise) into full write access to
	// security state. We do NOT flip the default to true because that would
	// break every existing deployment that has not run
	// scripts/redis-acl-setup.sh, but we DO refuse to silently accept a
	// remote unauthenticated-by-ACL Redis: ValidateRedisACL emits a loud
	// startup WARN and sets the ja4proxy_redis_acl_enabled gauge to 0 so
	// dashboards can alert on it.
	ACLUsers ACLUsersConfig `yaml:"acl_users"`
}

// ACLUsersConfig configures per-service Redis ACL usernames. See
// scripts/redis-acl-setup.sh for the matching Redis-side commands.
// JA4PROXY-2026-0050.
type ACLUsersConfig struct {
	Enabled       bool   `yaml:"enabled"`
	ProxyUser     string `yaml:"proxy_user"`
	AnalyticsUser string `yaml:"analytics_user"`
}

// SecurityRateStrategyYAML matches proxy.yml security.rate_limit_strategies.*.
type SecurityRateStrategyYAML struct {
	Enabled    bool `yaml:"enabled"`
	Thresholds struct {
		Suspicious int `yaml:"suspicious"`
		Block      int `yaml:"block"`
		Ban        int `yaml:"ban"`
	} `yaml:"thresholds"`
	Action      string  `yaml:"action"`
	Window      float64 `yaml:"window"`
	BanDuration int     `yaml:"ban_duration"`
}

// SecurityConfig holds security-related settings including JA4 lists.
type SecurityConfig struct {
	WhitelistEnabled    bool   `yaml:"whitelist_enabled"`
	BlacklistEnabled    bool   `yaml:"blacklist_enabled"`
	RateLimiting        bool   `yaml:"rate_limiting"`
	MaxRequestsPerMin   int    `yaml:"max_requests_per_minute"`
	OnUnknownJA4        string `yaml:"on_unknown_ja4"`
	BlockUnknownJA4     bool   `yaml:"block_unknown_ja4"`
	TarpitEnabled       bool   `yaml:"tarpit_enabled"`
	TarpitDuration      int    `yaml:"tarpit_duration"`
	BlockAction         string `yaml:"block_action"`
	BanDuration         int    `yaml:"ban_duration"`
	PermanentBan        bool   `yaml:"permanent_ban"`
	MaxBanDuration      int    `yaml:"max_ban_duration"`
	MultiStrategyPolicy string `yaml:"multi_strategy_policy"`
	Thresholds          struct {
		Suspicious int `yaml:"suspicious"`
		Block      int `yaml:"block"`
		Ban        int `yaml:"ban"`
	} `yaml:"thresholds"`
	RateLimitStrategies struct {
		ByIP        SecurityRateStrategyYAML `yaml:"by_ip"`
		ByJA4       SecurityRateStrategyYAML `yaml:"by_ja4"`
		ByIPJA4Pair SecurityRateStrategyYAML `yaml:"by_ip_ja4_pair"`
	} `yaml:"rate_limit_strategies"`
	RateLimiter struct {
		Adaptive struct {
			Enabled           bool    `yaml:"enabled"`
			MinThresholdRPS   int     `yaml:"min_threshold_rps"`
			MaxThresholdRPS   int     `yaml:"max_threshold_rps"`
			ConfidenceMinimum float64 `yaml:"confidence_minimum"`
			FallbackToStatic  bool    `yaml:"fallback_to_static"`
		} `yaml:"adaptive"`
	} `yaml:"rate_limiter"`
	Whitelist         []string          `yaml:"whitelist"`
	WhitelistPatterns []string          `yaml:"whitelist_patterns"`
	Blacklist         []string          `yaml:"blacklist"`
	FingerprintLabels map[string]string `yaml:"fingerprint_labels"`
	// JA4PROXY-2026-0011 — TLS protocol lockdown. When true (default), any
	// connection whose first byte after PROXY-header strip is not 0x16
	// (TLS Handshake content type) is dropped immediately. Blocks HTTP
	// smuggling, SSH injection, and subsequent PROXY-header smuggling on
	// what is supposed to be a TLS-aware passthrough listener. Operators
	// who intentionally proxy non-TLS protocols on the listen port can
	// set this to false to preserve the pre-fix scoring-only behavior.
	EnforceTLSRecord *bool `yaml:"enforce_tls_record"`
}

// ProtocolLockdownEnabled reports whether TLS protocol lockdown should be
// enforced on the connection hot path. Centralised here so the default
// (true) lives next to the field docs, and so callers do not scatter
// "if sec.EnforceTLSRecord == nil || *sec.EnforceTLSRecord" across the
// codebase. JA4PROXY-2026-0011.
func (s SecurityConfig) ProtocolLockdownEnabled() bool {
	if s.EnforceTLSRecord == nil {
		return true
	}
	return *s.EnforceTLSRecord
}

// RiskScorerConfig holds scoring threshold settings.
type RiskScorerConfig struct {
	Enabled            *bool            `yaml:"enabled"`
	Thresholds         ThresholdsConfig `yaml:"thresholds"`
	BanDurationSeconds int              `yaml:"ban_duration_seconds"`
}

// MonitorModeConfig holds dial and monitor mode settings.
type MonitorModeConfig struct {
	Dial                     int   `yaml:"dial"`
	DialFailClosed           bool  `yaml:"dial_fail_closed"`
	BlockingAcknowledged     bool  `yaml:"blocking_acknowledged"`
	LogCounterfactuals       bool  `yaml:"log_counterfactuals"`
	CounterfactualThresholds []int `yaml:"counterfactual_thresholds"`
	MaxDialChangePerHour     int   `yaml:"max_dial_change_per_hour"`
	AlertOnDialChange        bool  `yaml:"alert_on_dial_change"`
}

// SecurityPolicyConfig holds per-bypass toggle settings and fail-open policies.
type SecurityPolicyConfig struct {
	FailOpen               *bool                `yaml:"fail_open"`
	Subsystems             map[string]bool      `yaml:"subsystems"`
	CircuitBreaker         CircuitBreakerConfig `yaml:"circuit_breaker"`
	ALPNBrowserBypass      BypassConfig         `yaml:"alpn_browser_bypass"`
	JA4WhitelistBypass     BypassConfig         `yaml:"ja4_whitelist_bypass"`
	JA4BlockingEnabled     BypassConfig         `yaml:"ja4_blocking_enabled"`
	MTLSBypass             BypassConfig         `yaml:"mtls_bypass"`
	StaticIPAllowlist      BypassConfig         `yaml:"static_ip_allowlist"`
	CountryBlockingEnabled BypassConfig         `yaml:"country_blocking_enabled"`
	SpamhausBypass         BypassConfig         `yaml:"spamhaus_bypass"`
	TLSVersionBypass       BypassConfig         `yaml:"tls_version_bypass"`
}

// CircuitBreakerConfig defines threshold parameters for fast-failing during outages.
type CircuitBreakerConfig struct {
	FailureThreshold int `yaml:"failure_threshold"`
	CooldownSeconds  int `yaml:"cooldown_seconds"`
}

// BypassConfig holds the enabled toggle for a single bypass rule.
type BypassConfig struct {
	Enabled bool `yaml:"enabled"`
}

// ThresholdsConfig holds the action thresholds.
type ThresholdsConfig struct {
	Flag      int `yaml:"flag"`
	RateLimit int `yaml:"rate_limit"`
	Tarpit    int `yaml:"tarpit"`
	Block     int `yaml:"block"`
	Ban       int `yaml:"ban"`
}

// LoggingConfig holds logging settings.
type LoggingConfig struct {
	Level       string `yaml:"level"`
	JSONEnabled bool   `yaml:"json_enabled"`
	// Format controls the log output format: "legacy" (default) or "ecs".
	// "ecs" emits ECS 8.x-compliant JSON for SIEM ingestion.
	Format string `yaml:"format"` // phase-80
	// DualOutput, when true and Format is "ecs", emits both legacy and ECS
	// JSON lines per log entry — useful during SIEM dashboard migration.
	// Python-only feature; Go logs a warning and uses ECS-only.
	DualOutput bool `yaml:"dual_output"` // phase-80
}

// MetricsConfig holds Prometheus metrics settings.
//
// BindHost controls the interface the metrics HTTP server listens on.
// The secure default is "127.0.0.1" (loopback only): operators who want
// remote scraping must set it explicitly AND supply an AuthToken.
// JA4PROXY-2026-0008 — a 0.0.0.0 bind with no auth exposes ban rates,
// dial setting, cert expiry and the full Prometheus scrape to anyone on
// the network, which is reconnaissance-grade intelligence.
type MetricsConfig struct {
	Enabled   bool    `yaml:"enabled"`
	Port      FlexInt `yaml:"port"`
	BindHost  string  `yaml:"bind_host"`
	AuthToken string  `yaml:"auth_token"`
	// RateLimitRPS caps requests-per-second across all observability endpoints
	// (/metrics, /health, /health/deep, /metrics/summary) per remote IP. 0
	// disables the limiter. JA4PROXY-2026-0026 — without this an attacker (or
	// a misbehaving scraper) can spam the endpoints to flood logs, churn
	// Redis pings, and recycle Prometheus scrape state. Loopback is exempted
	// so co-located Prometheus sidecars are never throttled.
	RateLimitRPS float64 `yaml:"rate_limit_rps"`
	// RateLimitBurst is the token-bucket burst size; a short spike up to this
	// size is allowed before the RPS cap kicks in. 0 means use 2×RateLimitRPS.
	RateLimitBurst int `yaml:"rate_limit_burst"`
}

// TarpitConfig holds tarpit self-protection settings.
type TarpitConfig struct {
	MaxActiveConnections int    `yaml:"max_concurrent_connections"`
	MaxPerIP             int    `yaml:"max_per_ip"`
	OverflowAction       string `yaml:"overflow_action"`
	OverflowLog          bool   `yaml:"overflow_log"`
	WorkerCount          int    `yaml:"worker_count"`
	// InactivityTimeoutSeconds bounds how long a tarpit copy loop will block
	// in Read() with no data. Defaults to 60s. JA4PROXY-2026-0013: without
	// this bound an attacker can send one byte and hang forever, pinning a
	// tarpit slot and eventually exhausting the pool.
	InactivityTimeoutSeconds int `yaml:"inactivity_timeout_seconds"`
	// MaxLifetimeSeconds is the hard cap on total tarpit-hold duration.
	// Even an actively-trickling client is dropped after this many seconds.
	// Defaults to 300s.
	MaxLifetimeSeconds int `yaml:"max_lifetime_seconds"`
}

// TLSEnforcerConfigYAML holds TLS enforcement settings from proxy.yml.
//
// Phase 875a: strict typed parsing. `UnmarshalYAML` rejects unknown keys and
// duplicate keys at load time — a near-miss root key like "tls_enforser" (or
// a typo'd `min_tls_vesion`) now fails the load with a clear message instead
// of being silently dropped by KnownFields(false). The allowlist matches the
// documented keys in config/proxy.yml exactly.
type TLSEnforcerConfigYAML struct {
	Enabled                   *bool    `yaml:"enabled"`
	BlockSSL3                 bool     `yaml:"block_ssl3"`
	BlockTLS10                bool     `yaml:"block_tls_10"`
	BlockTLS11                bool     `yaml:"block_tls_11"`
	FlagTLS12                 bool     `yaml:"flag_tls_12"`
	Score                     int      `yaml:"score"`
	BlockWeakCiphers          bool     `yaml:"block_weak_ciphers"`
	WeakCipherScore           int      `yaml:"weak_cipher_score"`
	WeakCiphers               []string `yaml:"weak_ciphers"`
	MinTLSVersion             string   `yaml:"min_tls_version"`
	MinTLSVersionMode         string   `yaml:"min_tls_version_mode"`
	MinTLSVersionAcknowledged bool     `yaml:"min_tls_version_acknowledged"`
	VersionMatchMode          string   `yaml:"version_match_mode"`
	BlockUnparsedTLS          *bool    `yaml:"block_unparsed_tls"`
}

// tlsEnforcerAllowedKeys is the Phase 875a allowlist of keys accepted under
// tls_enforcer:. Anything else is rejected at load time.
var tlsEnforcerAllowedKeys = map[string]bool{
	"enabled":                      true,
	"block_ssl3":                   true,
	"block_tls_10":                 true,
	"block_tls_11":                 true,
	"flag_tls_12":                  true,
	"score":                        true,
	"block_weak_ciphers":           true,
	"weak_cipher_score":            true,
	"weak_ciphers":                 true,
	"min_tls_version":              true,
	"min_tls_version_mode":         true,
	"min_tls_version_acknowledged": true,
	"version_match_mode":           true,
	"block_unparsed_tls":           true,
}

// UnmarshalYAML implements strict decoding for tls_enforcer: — unknown keys
// and duplicate keys are rejected, and every value must decode into its
// documented Go type.
func (c *TLSEnforcerConfigYAML) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("tls_enforcer: expected a mapping, got kind %d", value.Kind)
	}
	seen := make(map[string]bool, len(value.Content)/2)
	for i := 0; i < len(value.Content); i += 2 {
		key := value.Content[i].Value
		if !tlsEnforcerAllowedKeys[key] {
			return fmt.Errorf("tls_enforcer: unknown key %q (allowed: enabled, block_ssl3, block_tls_10, block_tls_11, flag_tls_12, score, block_weak_ciphers, weak_cipher_score, weak_ciphers, min_tls_version, min_tls_version_mode, min_tls_version_acknowledged, version_match_mode, block_unparsed_tls)", key)
		}
		if seen[key] {
			return fmt.Errorf("tls_enforcer: duplicate key %q", key)
		}
		seen[key] = true
	}
	// Decode through a method-less alias so the standard struct decoder runs
	// with the allowlist already validated above (Node.Decode defaults to
	// KnownFields(true), which is safe here).
	type plain TLSEnforcerConfigYAML
	var v plain
	if err := value.Decode(&v); err != nil {
		return err
	}
	*c = TLSEnforcerConfigYAML(v)
	return nil
}

// SNIAnalyzerConfigYAML holds SNI analysis settings from proxy.yml.
type SNIAnalyzerConfigYAML struct {
	MissingSNI struct {
		Enabled bool `yaml:"enabled"`
		Score   int  `yaml:"score"`
	} `yaml:"missing_sni"`
	IPLiteralSNI struct {
		Enabled bool `yaml:"enabled"`
		Score   int  `yaml:"score"`
	} `yaml:"ip_literal_sni"`
	DGADetection struct {
		Enabled  bool `yaml:"enabled"`
		ScoreCap int  `yaml:"score_cap"`
	} `yaml:"dga_detection"`
	UnexpectedSNI struct {
		Enabled bool `yaml:"enabled"`
		Score   int  `yaml:"score"`
	} `yaml:"unexpected_sni"`
	MaliciousSNI struct {
		Enabled bool `yaml:"enabled"`
		Score   int  `yaml:"score"`
	} `yaml:"malicious_sni"`
	ExpectedHostnames []string `yaml:"expected_hostnames"`
}

// GeoIPConfigYAML holds GeoIP database settings from proxy.yml.
type GeoIPConfigYAML struct {
	DBPath                  string   `yaml:"database_path"`
	ASNDBPath               string   `yaml:"asn_db_path"`
	CountryWhitelistEnabled bool     `yaml:"country_whitelist_enabled"`
	CountryWhitelist        []string `yaml:"country_whitelist"`
	CountryBlacklistEnabled bool     `yaml:"country_blacklist_enabled"`
	CountryBlacklist        []string `yaml:"country_blacklist"`
	SafeCountries           []string `yaml:"safe_countries"`
}

// TCPAnalyzerConfigYAML holds TCP analyzer settings from proxy.yml.
// Supports both legacy flat Go keys and the nested blocks shipped in config/proxy.yml.
type TCPAnalyzerConfigYAML struct {
	Enabled                       bool    `yaml:"enabled"`
	SessionResumptionEnabled      bool    `yaml:"session_resumption_enabled"`
	MinConnectionsForSessionCheck int     `yaml:"min_connections_for_session_check"`
	ShortLifespanEnabled          bool    `yaml:"short_lifespan_enabled"`
	ShortLifespanThresholdMS      int     `yaml:"short_lifespan_threshold_ms"`
	ConcurrencyEnabled            bool    `yaml:"concurrency_enabled"`
	ConcurrencyModerate           int     `yaml:"concurrency_moderate"`
	ConcurrencyHigh               int     `yaml:"concurrency_high"`
	ConcurrencySevere             int     `yaml:"concurrency_severe"`
	ReturnVisitorEnabled          bool    `yaml:"return_visitor_enabled"`
	ReturnVisitorMinDays          int     `yaml:"return_visitor_min_days"`
	ReturnVisitorMinAllowRate     float64 `yaml:"return_visitor_min_allow_rate"`

	// Nested config/proxy.yml blocks (bridged into the flat fields in Load).
	TCPFingerprinting *struct {
		Enabled bool `yaml:"enabled"`
		Score   int  `yaml:"score"`
	} `yaml:"tcp_fingerprinting"`
	SessionResumption *struct {
		Enabled        bool `yaml:"enabled"`
		MinConnections int  `yaml:"min_connections"`
		Score          int  `yaml:"score"`
	} `yaml:"session_resumption"`
	ConnectionLifespan *struct {
		Enabled        bool `yaml:"enabled"`
		ThresholdMS    int  `yaml:"threshold_ms"`
		MinConnections int  `yaml:"min_connections"`
		Score          int  `yaml:"score"`
	} `yaml:"connection_lifespan"`
	ConcurrentConnections *struct {
		Enabled    bool `yaml:"enabled"`
		Thresholds struct {
			Moderate int `yaml:"moderate"`
			High     int `yaml:"high"`
			Severe   int `yaml:"severe"`
		} `yaml:"thresholds"`
		RiskScores struct {
			Moderate int `yaml:"moderate"`
			High     int `yaml:"high"`
			Severe   int `yaml:"severe"`
		} `yaml:"risk_scores"`
	} `yaml:"concurrent_connections"`
	ReturnVisitor *struct {
		Enabled           bool    `yaml:"enabled"`
		TrustedDays       int     `yaml:"trusted_days"`
		TrustedAllowRate  float64 `yaml:"trusted_allow_rate"`
		ScoreReductionPct int     `yaml:"score_reduction_pct"`
	} `yaml:"return_visitor"`
	TLSAlerts *struct {
		Enabled       bool `yaml:"enabled"`
		RateThreshold int  `yaml:"rate_threshold"`
		Score         int  `yaml:"score"`
	} `yaml:"tls_alerts"`
}

// RateLimiterStrategyYAML holds a single rate limiter strategy from proxy.yml.
type RateLimiterStrategyYAML struct {
	Enabled    bool    `yaml:"enabled"`
	Suspicious int     `yaml:"suspicious"`
	Block      int     `yaml:"block"`
	Ban        int     `yaml:"ban"`
	Window     float64 `yaml:"window"`
	TTL        int     `yaml:"ttl"`
}

// RateLimiterConfigYAML holds rate limiter settings from proxy.yml.
type RateLimiterConfigYAML struct {
	Enabled     bool                    `yaml:"enabled"`
	ByIP        RateLimiterStrategyYAML `yaml:"by_ip"`
	ByJA4       RateLimiterStrategyYAML `yaml:"by_ja4"`
	ByIPJA4     RateLimiterStrategyYAML `yaml:"by_ip_ja4"`
	ByIPJA4Pair RateLimiterStrategyYAML `yaml:"by_ip_ja4_pair"`
}

// ASNClassifierConfigYAML holds ASN classifier settings from proxy.yml.
type ASNClassifierConfigYAML struct {
	Enabled            bool     `yaml:"enabled"`
	DatacenterListPath string   `yaml:"datacenter_list_path"`
	MaxMindDBPath      string   `yaml:"maxmind_db_path"`
	TorExitListPath    string   `yaml:"tor_exit_list_path"`
	DatacenterASNs     []uint   `yaml:"datacenter_asns"`
	DatacenterOrgs     []string `yaml:"datacenter_orgs"`
	TorExitList        struct {
		Enabled                bool   `yaml:"enabled"`
		RefreshIntervalSeconds int    `yaml:"refresh_interval_seconds"`
		DownloadURL            string `yaml:"download_url"`
	} `yaml:"tor_exit_list"`
	RiskContributions struct {
		Tor         int `yaml:"tor"`
		Datacenter  int `yaml:"datacenter"`
		VPN         int `yaml:"vpn"`
		Unknown     int `yaml:"unknown"`
		Residential int `yaml:"residential"`
		Mobile      int `yaml:"mobile"`
	} `yaml:"risk_contributions"`
}

// DNSEnrichmentConfigYAML holds DNS enrichment settings from proxy.yml.
type DNSEnrichmentConfigYAML struct {
	Enabled                bool     `yaml:"enabled"`
	QueueSize              int      `yaml:"queue_size"`
	WorkerCount            int      `yaml:"worker_count"`
	TTLSeconds             int      `yaml:"ttl_seconds"`
	ResolverTimeoutSeconds int      `yaml:"resolver_timeout_seconds"`
	ResolverNameservers    []string `yaml:"resolver_nameservers"`
	FCrDNS                 struct {
		Enabled                   bool `yaml:"enabled"`
		CacheTTLSeconds           int  `yaml:"cache_ttl_seconds"`
		NoPTRScore                int  `yaml:"no_ptr_score"`
		FCrDNSFailedScore         int  `yaml:"fcrdns_failed_score"`
		ResidentialScoreReduction int  `yaml:"residential_score_reduction"`
	} `yaml:"fcrdns"`
	PassiveDNS struct {
		Enabled         bool   `yaml:"enabled"`
		Feed            string `yaml:"feed"`
		APIKey          string `yaml:"api_key"`
		CacheTTLSeconds int    `yaml:"cache_ttl_seconds"`
		NewDomainDays   int    `yaml:"new_domain_days"`
		Score           int    `yaml:"score"`
	} `yaml:"passive_dns"`
}

// BlocklistFeedConfigYAML holds a single blocklist feed config from proxy.yml.
type BlocklistFeedConfigYAML struct {
	Name                   string `yaml:"name"`
	URL                    string `yaml:"url"`
	Format                 string `yaml:"format"`
	IsBypass               bool   `yaml:"is_bypass"`
	Action                 string `yaml:"action"`
	Score                  int    `yaml:"score"`
	RefreshIntervalSeconds int    `yaml:"refresh_interval_seconds"`
	Enabled                bool   `yaml:"enabled"`
	// phase-309 WP-6: local cache path for the downloaded feed. Used for
	// warm-start at boot and rewritten on each successful refresh. If empty,
	// the proxy derives a default under /var/lib/ja4proxy/blocklists/.
	Path string `yaml:"path"`
}

// BlocklistsConfigYAML holds blocklist settings from proxy.yml.
type BlocklistsConfigYAML struct {
	Feeds []BlocklistFeedConfigYAML `yaml:"feeds"`
}

// BeaconingConfigYAML holds beaconing detector settings from proxy.yml.
type BeaconingConfigYAML struct {
	Enabled                  bool `yaml:"enabled"`
	MinObservations          int  `yaml:"min_observations"`
	WindowSize               int  `yaml:"window_size"`
	ObservationWindowSeconds int  `yaml:"observation_window_seconds"`
	Score                    int  `yaml:"score"`
	CVThresholds             struct {
		StrongBeacon   float64 `yaml:"strong_beacon"`
		ModerateBeacon float64 `yaml:"moderate_beacon"`
		WeakSignal     float64 `yaml:"weak_signal"`
	} `yaml:"cv_thresholds"`
	LongWindow struct {
		Enabled         bool `yaml:"enabled"`
		WindowSeconds   int  `yaml:"window_seconds"`
		MinObservations int  `yaml:"min_observations"`
		Score           int  `yaml:"score"`
	} `yaml:"long_window"`
	MaxSuspects int `yaml:"max_suspects"`
}

// AbuseIPDBConfigYAML holds AbuseIPDB settings from proxy.yml.
type AbuseIPDBConfigYAML struct {
	Enabled              bool   `yaml:"enabled"`
	APIKey               string `yaml:"api_key"`
	APIURL               string `yaml:"api_url"`
	MaxRequestsPerDay    int    `yaml:"max_requests_per_day"`
	CacheTTLSeconds      int    `yaml:"cache_ttl_seconds"`
	LookupTimeoutSeconds int    `yaml:"lookup_timeout_seconds"`
	SharedIPThreshold    int    `yaml:"shared_ip_threshold"`
	LocalCacheSize       int    `yaml:"local_cache_size"`
	QueueSize            int    `yaml:"queue_size"`
	WorkerCount          int    `yaml:"worker_count"`
	ScoreCap             int    `yaml:"score_cap"`
	DelegateToAnalytics  bool   `yaml:"delegate_to_analytics"`
}

// RDAPConfigYAML holds RDAP enrichment settings from proxy.yml.
type RDAPConfigYAML struct {
	Enabled              bool   `yaml:"enabled"`
	QueueSize            int    `yaml:"queue_size"`
	WorkerCount          int    `yaml:"worker_count"`
	MinEnqueueScore      int    `yaml:"min_enqueue_score"`
	LookupTimeoutSeconds int    `yaml:"lookup_timeout_seconds"`
	DelegateToAnalytics  bool   `yaml:"delegate_to_analytics"`
	KnownBadOrgsPath     string `yaml:"known_bad_orgs_path"`
	OrgReputation        struct {
		Enabled bool `yaml:"enabled"`
		Score   int  `yaml:"score"`
	} `yaml:"org_reputation"`
	NewNetblockFlagging struct {
		Enabled    bool `yaml:"enabled"`
		MaxAgeDays int  `yaml:"max_age_days"`
		Score      int  `yaml:"score"`
	} `yaml:"new_netblock_flagging"`
	BlockExpansion struct {
		Enabled                 bool `yaml:"enabled"`
		MinTriggerScore         int  `yaml:"min_trigger_score"`
		MaxPrefixLengthV4       int  `yaml:"max_prefix_length_v4"`
		MaxPrefixLengthV6       int  `yaml:"max_prefix_length_v6"`
		RequireNoBrowserTraffic bool `yaml:"require_no_browser_traffic"`
		RequireKnownBadOrg      bool `yaml:"require_known_bad_org"`
		ExpansionBanDuration    int  `yaml:"expansion_ban_duration"`
		MaxExpansionsPerHour    int  `yaml:"max_expansions_per_hour"`
	} `yaml:"block_expansion"`
}

// FingerprintingConfigYAML holds extended fingerprinting settings from proxy.yml.
type FingerprintingConfigYAML struct {
	JA4X struct {
		Enabled        bool `yaml:"enabled"`
		BlacklistScore int  `yaml:"blacklist_score"`
		EmitInLogs     bool `yaml:"emit_in_logs"`
	} `yaml:"ja4x"`
}

// StaticIPConfigYAML holds a single IP entry for the static allowlist.
type StaticIPConfigYAML struct {
	IP      string `yaml:"ip"`
	Comment string `yaml:"comment"`
}

// StaticAllowlistConfigYAML holds static allowlist settings from proxy.yml.
type StaticAllowlistConfigYAML struct {
	Enabled bool                 `yaml:"enabled"`
	IPs     []StaticIPConfigYAML `yaml:"ips"`
}

// WebhookEndpointConfig is one webhook delivery target.
type WebhookEndpointConfig struct {
	ID                  string   `yaml:"id"`
	URL                 string   `yaml:"url"`
	Secret              string   `yaml:"secret"`
	Events              []string `yaml:"events"`
	RetryAttempts       int      `yaml:"retry_attempts"`
	RetryBackoffSeconds float64  `yaml:"retry_backoff_seconds"`
	TimeoutSeconds      float64  `yaml:"timeout_seconds"`
}

// WebhooksConfig holds the webhook dispatcher configuration.
type WebhooksConfig struct {
	Enabled   bool                    `yaml:"enabled"`
	StreamKey string                  `yaml:"stream_key"`
	DLQKey    string                  `yaml:"dlq_key"`
	Endpoints []WebhookEndpointConfig `yaml:"endpoints"`
	// JA4PROXY-2026-0031 — bounded XADD queue parameters.
	//
	// StreamQueueCapacity is the hard cap on buffered connection events
	// waiting to be written to Redis. When the queue is full the event is
	// dropped (ja4proxy_stream_event_drops_total) — the connection is
	// handled normally, only the telemetry is shed.
	// StreamWorkers is the number of goroutines draining the queue; each
	// worker calls XAdd with a timeout of StreamWriteTimeoutSeconds.
	StreamQueueCapacity       int     `yaml:"stream_queue_capacity"`
	StreamWorkers             int     `yaml:"stream_workers"`
	StreamWriteTimeoutSeconds float64 `yaml:"stream_write_timeout_seconds"`

	// phase-826 — HMAC-SHA256 secret for signing connection events written to
	// StreamKey. The analytics node verifies this before ingesting an event;
	// with hmac_required (its default) an unsigned event is rejected.
	//
	// The signature covers the raw serialised ECS JSON bytes exactly as they
	// go on the wire — NOT a re-encoded object. Signing a reconstructed dict
	// would make the check depend on Go and Python agreeing on key order,
	// float formatting and unicode escaping, which they do not reliably do.
	//
	// Empty disables signing: events are still written, and the analytics node
	// will reject them unless it also has hmac_required=false. The proxy warns
	// at startup in that case rather than silently emitting unusable telemetry.
	StreamHMACSecret string `yaml:"stream_hmac_secret"`
}

// ErrRedisAuthRequired is returned by ValidateRedisAuth when the configured
// Redis host is remote but no password was supplied. JA4PROXY-2026-0010 —
// connecting to an unauthenticated remote Redis exposes ban lists, whitelists
// and the dial setting to any network peer who can reach the same Redis.
var ErrRedisAuthRequired = errors.New(
	"redis: password required for non-local host " +
		"(JA4PROXY-2026-0010 — set redis.password or point at 127.0.0.1/::1/localhost; " +
		"set JA4PROXY_ALLOW_UNAUTH_REDIS=1 to override for local test clusters)",
)

// committedInsecureRedisPasswords contains known default passwords and placeholders
// from quickstarts, documentation, and template environments.
var committedInsecureRedisPasswords = map[string]struct{}{
	"changeme":                        {},
	"REPLACE_ME_SECURELY":             {},
	"change_me_redis_strong_password": {},
	"test-fixtures-pw":                {},
	"admin":                           {},
	"password":                        {},
}

// ErrRedisCommittedDefaultPassword is returned by ValidateRedisAuth when a remote
// Redis is configured with a known committed default password.
var ErrRedisCommittedDefaultPassword = errors.New(
	"redis: committed default/placeholder password rejected for remote host " +
		"(JA4PROXY-2026-0125 — change redis.password to a strong, unique secret)",
)

// ValidateRedisAuth refuses to start the proxy against a remote Redis without
// credentials or with known committed default passwords. Local Redis (loopback
// host or unix socket) is permitted because it is presumed reachable only from
// the same host. The env-var escape hatch JA4PROXY_ALLOW_UNAUTH_REDIS=1 exists
// for integration tests that purposely run test Redis on non-loopback addresses.
func ValidateRedisAuth(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	pw := strings.TrimSpace(cfg.Redis.Password)
	if pw == "" {
		if strings.TrimSpace(cfg.Redis.UnixSocketPath) != "" {
			return nil
		}
		host := cfg.Redis.Host
		if host == "" && len(cfg.Redis.Sentinels) > 0 {
			host = cfg.Redis.Sentinels[0]
		}
		if isLocalRedisHost(host) {
			return nil
		}
		if os.Getenv("JA4PROXY_ALLOW_UNAUTH_REDIS") == "1" {
			return nil
		}
		return fmt.Errorf("%w (host=%q)", ErrRedisAuthRequired, host)
	}

	if _, isInsecure := committedInsecureRedisPasswords[pw]; isInsecure {
		if os.Getenv("JA4PROXY_ALLOW_UNAUTH_REDIS") == "1" {
			return nil
		}
		host := cfg.Redis.Host
		if host == "" && len(cfg.Redis.Sentinels) > 0 {
			host = cfg.Redis.Sentinels[0]
		}
		if !isLocalRedisHost(host) {
			return fmt.Errorf("%w on host=%q", ErrRedisCommittedDefaultPassword, host)
		}
	}
	return nil
}

// isLocalRedisHost returns true when the host string points at the same
// machine — loopback IPs, the "localhost" name, an empty string (which
// defaults to local in most clients), or a unix socket path.
func isLocalRedisHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return true
	}
	// Unix socket — never network-exposed.
	if strings.HasPrefix(h, "/") || strings.HasPrefix(h, "unix:") {
		return true
	}
	// Sentinel entries may be "host:port" — split.
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h, "::") {
		h = h[:i]
	}
	// Strip brackets from IPv6 literals.
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// RedisACLStatus describes whether per-service Redis ACL users are in use
// and, when they are not, whether the Redis target is local or remote.
// JA4PROXY-2026-0050.
type RedisACLStatus int

const (
	// RedisACLEnabled — acl_users.enabled is true. The proxy is expected to
	// connect with a non-"default" username, scoped to the key patterns and
	// commands its operation actually requires. Best posture.
	RedisACLEnabled RedisACLStatus = iota
	// RedisACLDisabledLocal — acl_users.enabled is false but the Redis
	// target is loopback / unix socket. Hardening is desirable but the
	// attack surface is limited to anyone with local host access.
	RedisACLDisabledLocal
	// RedisACLDisabledRemote — acl_users.enabled is false AND the Redis
	// target is network-reachable. Anyone with the Redis password can
	// rewrite ban lists, whitelists, and the dial. Callers emit a loud
	// startup WARN for this state and set the
	// ja4proxy_redis_acl_enabled=0 gauge.
	RedisACLDisabledRemote
)

// String returns a short identifier used in log fields and the regression
// test.
func (s RedisACLStatus) String() string {
	switch s {
	case RedisACLEnabled:
		return "enabled"
	case RedisACLDisabledLocal:
		return "disabled_local"
	case RedisACLDisabledRemote:
		return "disabled_remote"
	default:
		return "unknown"
	}
}

// CheckRedisACLStatus classifies the ACL configuration against the Redis
// target. Never fails — the ACL gap is a hardening concern, not a startup
// gate (flipping the default to on would break every existing deployment
// that has not yet run scripts/redis-acl-setup.sh). Callers decide how to
// react. See RedisACLStatus for semantics. JA4PROXY-2026-0050.
func CheckRedisACLStatus(cfg *Config) RedisACLStatus {
	if cfg == nil {
		return RedisACLEnabled
	}
	if cfg.Redis.ACLUsers.Enabled {
		return RedisACLEnabled
	}
	if strings.TrimSpace(cfg.Redis.UnixSocketPath) != "" {
		return RedisACLDisabledLocal
	}
	host := cfg.Redis.Host
	if host == "" && len(cfg.Redis.Sentinels) > 0 {
		host = cfg.Redis.Sentinels[0]
	}
	if isLocalRedisHost(host) {
		return RedisACLDisabledLocal
	}
	return RedisACLDisabledRemote
}

// ErrRedisACLUsernameMissing is returned by ValidateRedisACLConsistency
// when acl_users.enabled is true but acl_users.proxy_user is empty.
// Enabling ACLs without naming the proxy user silently downgrades the
// proxy's Redis connection back to the unrestricted "default" user —
// exactly the state the operator thought they were fixing.
// JA4PROXY-2026-0052.
var ErrRedisACLUsernameMissing = errors.New(
	"redis: acl_users.enabled is true but acl_users.proxy_user is empty " +
		"(JA4PROXY-2026-0052 — set redis.acl_users.proxy_user to the Redis " +
		"ACL username created by scripts/redis-acl-setup.sh, or set " +
		"acl_users.enabled: false to acknowledge the hardening gap)",
)

// ValidateRedisACLConsistency refuses to start the proxy when ACLs are
// enabled but no proxy_user is defined. Without this gate, the config
// reads as hardened (acl_users.enabled: true) but the actual Redis
// connection still opens as the "default" user with +@all ~*. Failing
// closed here forces the operator to either complete the ACL rollout or
// acknowledge the gap. JA4PROXY-2026-0052.
func ValidateRedisACLConsistency(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	if !cfg.Redis.ACLUsers.Enabled {
		return nil
	}
	if strings.TrimSpace(cfg.Redis.ACLUsers.ProxyUser) == "" {
		return ErrRedisACLUsernameMissing
	}
	return nil
}

// ResolveRedisUsername returns the Redis ACL username the proxy should
// authenticate as. When acl_users.enabled is true, the acl_users.proxy_user
// is preferred — that is the whole point of the ACL configuration. When
// ACLs are disabled, fall through to the historical redis.username field
// (which is "" by default and resolves to the Redis "default" user).
// JA4PROXY-2026-0052.
func ResolveRedisUsername(cfg *Config) string {
	if cfg == nil {
		return ""
	}
	if cfg.Redis.ACLUsers.Enabled {
		if u := strings.TrimSpace(cfg.Redis.ACLUsers.ProxyUser); u != "" {
			return u
		}
	}
	return cfg.Redis.Username
}

// ErrMetricsAuthRequired is returned by ValidateMetricsAccess when the
// metrics HTTP server is configured to bind to a non-loopback address with
// no AuthToken set. JA4PROXY-2026-0008 — /metrics and /health/deep leak
// dial setting, ban rates, cert expiry and active connection counts.
// An unauthenticated 0.0.0.0 bind gives any network peer reconnaissance
// before they launch an attack.
var ErrMetricsAuthRequired = errors.New(
	"metrics: auth_token required when bind_host is not loopback " +
		"(JA4PROXY-2026-0008 — set metrics.auth_token or bind to 127.0.0.1/::1; " +
		"set JA4PROXY_ALLOW_UNAUTH_METRICS=1 to override for trusted-network test clusters)",
)

// ValidateMetricsAccess refuses to start the proxy with a publicly-reachable
// metrics endpoint that has no authentication. If metrics is disabled the
// check is a no-op. A loopback bind is always accepted because it is
// presumed reachable only from the same host. The env-var escape hatch
// JA4PROXY_ALLOW_UNAUTH_METRICS=1 exists for internal test clusters where
// the metrics port is firewalled to a trusted scrape network.
func ValidateMetricsAccess(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	if !cfg.Metrics.Enabled {
		return nil
	}
	if strings.TrimSpace(cfg.Metrics.AuthToken) != "" {
		return nil
	}
	host := strings.TrimSpace(cfg.Metrics.BindHost)
	if isLocalMetricsBind(host) {
		return nil
	}
	if os.Getenv("JA4PROXY_ALLOW_UNAUTH_METRICS") == "1" {
		return nil
	}
	return fmt.Errorf("%w (bind_host=%q)", ErrMetricsAuthRequired, host)
}

// isLocalMetricsBind returns true for bind addresses that restrict the
// metrics server to the local host. "" defaults to loopback here (we flip
// the Go http default of 0.0.0.0 to loopback explicitly in DefaultConfig,
// but if an operator clears the field we still refuse to fail open).
func isLocalMetricsBind(host string) bool {
	h := strings.TrimSpace(host)
	// An empty bind_host means "listen on all interfaces" in net.Listen —
	// that's exactly the 0008 footgun, so treat it as NOT local.
	if h == "" {
		return false
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// MetricsRequestIsLocal reports whether an inbound HTTP request arrived from
// a loopback address. Used by the metrics auth middleware to exempt
// same-host scrapers (the common case for Prometheus running as a sidecar)
// from bearer-token checks.
func MetricsRequestIsLocal(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		// Not host:port — treat as untrusted.
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// Validate checks the configuration for logical errors and consistency.
// Validate checks the configuration for logical errors and consistency.

func (c *Config) Validate() error {
	if c.Proxy.BindPort.Int() <= 0 || c.Proxy.BindPort.Int() > 65535 {
		return fmt.Errorf("invalid proxy bind port: %d", c.Proxy.BindPort.Int())
	}
	if c.Proxy.BackendPort.Int() <= 0 || c.Proxy.BackendPort.Int() > 65535 {
		return fmt.Errorf("invalid proxy backend port: %d", c.Proxy.BackendPort.Int())
	}
	if c.Proxy.BackendHost == "" {
		return fmt.Errorf("proxy backend host is required")
	}
	if c.Proxy.MaxConnections <= 0 {
		return fmt.Errorf("proxy max_connections must be > 0, got %d", c.Proxy.MaxConnections)
	}
	if c.MonitorMode.Dial < 0 || c.MonitorMode.Dial > 100 {
		return fmt.Errorf("invalid security dial (0-100): %d", c.MonitorMode.Dial)
	}
	if c.Redis.Timeout.Int() <= 0 {
		return fmt.Errorf("redis timeout must be > 0, got %d", c.Redis.Timeout.Int())
	}
	if c.DNSEnrichment.Enabled {
		if c.DNSEnrichment.QueueSize <= 0 {
			return fmt.Errorf("dns_enrichment queue_size must be > 0, got %d", c.DNSEnrichment.QueueSize)
		}
		if c.DNSEnrichment.WorkerCount <= 0 {
			return fmt.Errorf("dns_enrichment worker_count must be > 0, got %d", c.DNSEnrichment.WorkerCount)
		}
		if c.DNSEnrichment.TTLSeconds < 0 {
			return fmt.Errorf("dns_enrichment ttl_seconds must be >= 0, got %d", c.DNSEnrichment.TTLSeconds)
		}
	}
	if err := c.validateRiskScorerThresholds(); err != nil {
		return err
	}
	if err := c.validateRateLimiterThresholds(); err != nil {
		return err
	}
	for _, feed := range c.Blocklists.Feeds {
		if feed.Enabled && feed.Name == "" {
			return fmt.Errorf("blocklist feed enabled but missing name")
		}
	}
	if c.AbuseIPDB.CacheTTLSeconds < 0 {
		return fmt.Errorf("abuseipdb cache_ttl_seconds must be >= 0, got %d", c.AbuseIPDB.CacheTTLSeconds)
	}
	if c.RDAPEnrichment.QueueSize < 0 {
		return fmt.Errorf("rdap_enrichment queue_size must be >= 0, got %d", c.RDAPEnrichment.QueueSize)
	}
	if c.RDAPEnrichment.WorkerCount < 0 {
		return fmt.Errorf("rdap_enrichment worker_count must be >= 0, got %d", c.RDAPEnrichment.WorkerCount)
	}
	if c.AbuseIPDB.QueueSize < 0 {
		return fmt.Errorf("abuseipdb queue_size must be >= 0, got %d", c.AbuseIPDB.QueueSize)
	}
	if c.AbuseIPDB.WorkerCount < 0 {
		return fmt.Errorf("abuseipdb worker_count must be >= 0, got %d", c.AbuseIPDB.WorkerCount)
	}
	if err := validateConnectionPolicy(c); err != nil {
		return err
	}
	return nil
}

func (c *Config) validateRiskScorerThresholds() error {
	th := c.RiskScorer.Thresholds
	fields := []struct {
		name  string
		value int
	}{
		{"flag", th.Flag},
		{"rate_limit", th.RateLimit},
		{"tarpit", th.Tarpit},
		{"block", th.Block},
		{"ban", th.Ban},
	}
	for _, f := range fields {
		if f.value < 0 || f.value > 100 {
			return fmt.Errorf("risk_scorer thresholds.%s must be in 0-100, got %d", f.name, f.value)
		}
	}
	if th.Flag > th.RateLimit || th.RateLimit > th.Tarpit || th.Tarpit > th.Block || th.Block > th.Ban {
		return fmt.Errorf("risk_scorer thresholds must be non-decreasing: flag(%d) <= rate_limit(%d) <= tarpit(%d) <= block(%d) <= ban(%d)",
			th.Flag, th.RateLimit, th.Tarpit, th.Block, th.Ban)
	}
	return nil
}

func (c *Config) validateRateLimiterThresholds() error {
	strategies := []struct {
		name     string
		strategy RateLimiterStrategyYAML
	}{
		{"by_ip", c.RateLimiter.ByIP},
		{"by_ja4", c.RateLimiter.ByJA4},
		{"by_ip_ja4", c.RateLimiter.ByIPJA4},
	}
	for _, s := range strategies {
		if !s.strategy.Enabled {
			continue
		}
		if s.strategy.Ban <= 0 {
			return fmt.Errorf("rate_limiter %s.ban must be > 0, got %d", s.name, s.strategy.Ban)
		}
		if s.strategy.Block <= 0 {
			return fmt.Errorf("rate_limiter %s.block must be > 0, got %d", s.name, s.strategy.Block)
		}
		if s.strategy.Suspicious <= 0 {
			return fmt.Errorf("rate_limiter %s.suspicious must be > 0, got %d", s.name, s.strategy.Suspicious)
		}
		if s.strategy.TTL < 0 {
			return fmt.Errorf("rate_limiter %s.ttl must be >= 0, got %d", s.name, s.strategy.TTL)
		}
	}
	return nil
}

// LoadPolicyOnlyForTest loads a bare connection_policy body — the content of
// a `connection_policy:` block WITHOUT the wrapper key (root keys like
// `mode:`, `rules:` map directly onto ConnectionPolicyConfig) — through the
// same strict decoding, normalization, and validation as Load. It exists so
// tests in other packages (e.g. the internal/security policy-engine tests)
// can exercise the config layer's guardrails without writing a temp file and
// calling Load.
//
// Mirrors Load's policy half: expandEnvVars, strict yaml.Unmarshal (the
// ConnectionPolicyConfig/PolicyRuleConfig UnmarshalYAML methods reject unknown
// and duplicate keys), then normalizeConnectionPolicy +
// validateConnectionPolicy. Errors are RETURNED, not t.Fatal'd — fuzz-style
// callers treat err != nil as "invalid policy shape, rejected by the config
// layer" and skip the input.
func LoadPolicyOnlyForTest(t *testing.T, yamlBody string) (*ConnectionPolicyConfig, error) {
	t.Helper()
	expanded := expandEnvVars(yamlBody)
	var cp ConnectionPolicyConfig
	if err := yaml.Unmarshal([]byte(expanded), &cp); err != nil {
		return nil, fmt.Errorf("connection_policy: %w", err)
	}
	cfg := Config{ConnectionPolicy: cp}
	normalizeConnectionPolicy(&cfg)
	if err := validateConnectionPolicy(&cfg); err != nil {
		return nil, err
	}
	return &cfg.ConnectionPolicy, nil
}
