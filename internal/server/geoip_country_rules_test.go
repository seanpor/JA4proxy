package server

// Phase 875c — require_geoip_for_country_rules fail-closed cold start/reload,
// GeoIP swap under geoIPMu with safe close, and reload rollback
// (PHASE_875.md :277-284, :337).

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/security"
)

// writeTestMMDB generates a minimal valid MaxMind DB (empty search tree,
// GeoLite2-Country metadata) that geoip2.Open accepts. The repo's fixture
// .mmdb is a 30-byte stub, so tests needing a real reader generate one here.
// Format: 16-byte data-section separator, metadata marker, metadata map.
func writeTestMMDB(t *testing.T) string {
	t.Helper()
	var meta []byte
	str := func(s string) {
		meta = append(meta, byte(0x40|len(s)))
		meta = append(meta, s...)
	}
	u16 := func(v uint16) {
		if v == 0 {
			meta = append(meta, 0xA0) // uint16, zero bytes
			return
		}
		meta = append(meta, 0xA1, byte(v))
	}
	meta = append(meta, 0xE9) // map, 9 keys
	str("node_count")
	meta = append(meta, 0xC0) // uint32 0
	str("record_size")
	u16(24)
	str("ip_version")
	u16(6)
	str("database_type")
	str("GeoLite2-Country")
	str("languages")
	meta = append(meta, 0x01, 0x04) // array(1), extended type 4
	str("en")
	str("binary_format_major_version")
	u16(2)
	str("binary_format_minor_version")
	u16(0)
	str("build_epoch")
	meta = append(meta, 0x04, 0x02, 0x65, 0x53, 0xF1, 0x00) // uint64, ext type 2, 4 bytes
	str("description")
	meta = append(meta, 0xE1) // map(1)
	str("en")
	str("Test country DB")

	buf := make([]byte, 16) // empty tree + data section; 16-byte separator
	buf = append(buf, 0xAB, 0xCD, 0xEF)
	buf = append(buf, "MaxMind.com"...)
	buf = append(buf, meta...)
	path := filepath.Join(t.TempDir(), "test-country.mmdb")
	if err := os.WriteFile(path, buf, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func countryRuleConfig() config.ConnectionPolicyConfig {
	enabled := true
	return config.ConnectionPolicyConfig{
		Enabled:       &enabled,
		Mode:          "enforce",
		DefaultAction: "pipeline",
		Rules: []config.PolicyRuleConfig{
			{Name: "block-ru", Action: "block", Match: config.PolicyMatchYAML{Country: []string{"RU"}}},
		},
	}
}

func TestPolicyUsesCountry(t *testing.T) {
	enabled := true
	disabled := false
	countryKnown := true
	cases := []struct {
		name string
		cp   *config.ConnectionPolicyConfig
		want bool
	}{
		{"nil", nil, false},
		{"disabled policy", &config.ConnectionPolicyConfig{Enabled: &disabled, Rules: []config.PolicyRuleConfig{
			{Name: "r", Action: "block", Match: config.PolicyMatchYAML{Country: []string{"RU"}}},
		}}, false},
		{"shadow policy", &config.ConnectionPolicyConfig{Enabled: &enabled, Mode: "shadow", Rules: []config.PolicyRuleConfig{
			{Name: "r", Action: "block", Match: config.PolicyMatchYAML{Country: []string{"RU"}}},
		}}, false},
		{"shadow rule", &config.ConnectionPolicyConfig{Enabled: &enabled, Rules: []config.PolicyRuleConfig{
			{Name: "r", Action: "block", Mode: "shadow", Match: config.PolicyMatchYAML{Country: []string{"RU"}}},
		}}, false},
		{"disabled rule", &config.ConnectionPolicyConfig{Enabled: &enabled, Rules: []config.PolicyRuleConfig{
			{Name: "r", Action: "block", Enabled: &disabled, Match: config.PolicyMatchYAML{Country: []string{"RU"}}},
		}}, false},
		{"country", &config.ConnectionPolicyConfig{Enabled: &enabled, Rules: []config.PolicyRuleConfig{
			{Name: "r", Action: "block", Match: config.PolicyMatchYAML{Country: []string{"RU"}}},
		}}, true},
		{"country_known", &config.ConnectionPolicyConfig{Enabled: &enabled, Rules: []config.PolicyRuleConfig{
			{Name: "r", Action: "flag", Match: config.PolicyMatchYAML{CountryKnown: &countryKnown}},
		}}, true},
		{"nested not/any", &config.ConnectionPolicyConfig{Enabled: &enabled, Rules: []config.PolicyRuleConfig{
			{Name: "r", Action: "block", Match: config.PolicyMatchYAML{
				Not: &config.PolicyMatchYAML{Any: []config.PolicyMatchYAML{
					{Country: []string{"DE"}},
				}},
			}},
		}}, true},
		{"no country", &config.ConnectionPolicyConfig{Enabled: &enabled, Rules: []config.PolicyRuleConfig{
			{Name: "r", Action: "block", Match: config.PolicyMatchYAML{JA4: []string{"abc"}}},
		}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := policyUsesCountry(tc.cp); got != tc.want {
				t.Fatalf("policyUsesCountry = %v, want %v", got, tc.want)
			}
		})
	}
}

// newColdStartConfig mirrors newTestServer's Redis setup so NewWithConfigPath
// passes its pre-flight validations without a live Redis.
func newColdStartConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Redis.Host = "127.0.0.1"
	cfg.Redis.Port = config.FlexInt(6379)
	cfg.Redis.Password = "test-secret"
	cfg.Redis.ACLUsers.Enabled = true
	cfg.Redis.ACLUsers.ProxyUser = "ja4proxy_app"
	cfg.GeoIP.DBPath = ""
	return cfg
}

func TestNewWithConfigPath_CountryRulesFailClosed(t *testing.T) {
	log := logrus.New()
	log.SetOutput(&bytes.Buffer{})

	// Country rule + no GeoIP DB + require (default true) → abort.
	cfg := newColdStartConfig(t)
	cfg.ConnectionPolicy = countryRuleConfig()
	if _, err := NewWithConfigPath(cfg, "", log); err == nil {
		t.Fatal("cold start must abort when country rules lack a GeoIP DB (require_geoip_for_country_rules)")
	} else if !strings.Contains(err.Error(), "GeoIP") {
		t.Fatalf("error must name the GeoIP requirement, got: %v", err)
	}

	// Explicit opt-out → fail open, startup succeeds.
	cfg2 := newColdStartConfig(t)
	cfg2.ConnectionPolicy = countryRuleConfig()
	optOut := false
	cfg2.ConnectionPolicy.RequireGeoIPForCountryRules = &optOut
	if _, err := NewWithConfigPath(cfg2, "", log); err != nil {
		t.Fatalf("require_geoip_for_country_rules=false must allow startup: %v", err)
	}

	// Valid MMDB → startup succeeds.
	cfg3 := newColdStartConfig(t)
	cfg3.ConnectionPolicy = countryRuleConfig()
	cfg3.GeoIP.DBPath = writeTestMMDB(t)
	srv, err := NewWithConfigPath(cfg3, "", log)
	if err != nil {
		t.Fatalf("country rules with a valid GeoIP DB must start: %v", err)
	}
	if srv.GeoIP == nil {
		t.Fatal("GeoIP reader must be loaded at cold start")
	}

	// Shadow-only country reference → no GeoIP requirement.
	cfg4 := newColdStartConfig(t)
	cp := countryRuleConfig()
	cp.Mode = "shadow"
	cfg4.ConnectionPolicy = cp
	if _, err := NewWithConfigPath(cfg4, "", log); err != nil {
		t.Fatalf("shadow country rules must not require GeoIP: %v", err)
	}
}

// writeReloadConfig writes a minimal loadable proxy.yml with the given extra
// YAML appended (connection_policy / geoip blocks).
func writeReloadConfig(t *testing.T, extra string) string {
	t.Helper()
	base := `
proxy:
  listen_port: 8443
  backend_host: "127.0.0.1"
  backend_port: 443
redis:
  host: "127.0.0.1"
  port: 6379
  password: "test-secret"
`
	path := filepath.Join(t.TempDir(), "proxy.yml")
	if err := os.WriteFile(path, []byte(base+extra), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

const countryRuleYAML = `
connection_policy:
  enabled: true
  mode: enforce
  default_action: pipeline
  rules:
    - name: block-ru
      action: block
      match:
        country: [RU]
`

func TestReload_CountryRulesFailClosedAndRollback(t *testing.T) {
	s, cfg := newTestServer(t)
	s.Pipeline = security.NewPipeline(BuildPipelineConfig(cfg), nil, s.Log)
	origCfg := s.Cfg

	// 1. Country rules without GeoIP → reload aborts, live config untouched.
	s.CfgPath = writeReloadConfig(t, countryRuleYAML)
	if err := s.Reload(); err == nil {
		t.Fatal("reload must abort when country rules lack a GeoIP DB")
	}
	if s.Cfg != origCfg {
		t.Fatal("failed reload must not swap s.Cfg (rollback)")
	}

	// 2. Explicit opt-out → reload succeeds.
	s.CfgPath = writeReloadConfig(t, countryRuleYAML+"  require_geoip_for_country_rules: false\n")
	if err := s.Reload(); err != nil {
		t.Fatalf("opt-out reload must succeed: %v", err)
	}

	// 3. GeoIP swap: load a generated MMDB; the reader appears under geoIPMu.
	s.CfgPath = writeReloadConfig(t, "geoip:\n  database_path: \""+writeTestMMDB(t)+"\"\n")
	if err := s.Reload(); err != nil {
		t.Fatalf("GeoIP reload must succeed: %v", err)
	}
	s.geoIPMu.RLock()
	loaded := s.GeoIP
	s.geoIPMu.RUnlock()
	if loaded == nil {
		t.Fatal("Reload must swap in the new GeoIP reader")
	}

	// 4. Rollback: country rules + a broken DB path must abort and leave the
	// previously loaded reader in place (no mutation on failure).
	cfgBefore := s.Cfg
	s.CfgPath = writeReloadConfig(t, countryRuleYAML+"geoip:\n  database_path: \"/nonexistent/nope.mmdb\"\n")
	if err := s.Reload(); err == nil {
		t.Fatal("reload with country rules and an unopenable GeoIP DB must abort")
	}
	if s.Cfg != cfgBefore {
		t.Fatal("failed reload must not swap s.Cfg")
	}
	s.geoIPMu.RLock()
	still := s.GeoIP
	s.geoIPMu.RUnlock()
	if still != loaded {
		t.Fatal("failed reload must keep the previous GeoIP reader (rollback)")
	}

	// 5. Removing the DB path swaps the reader out and closes the old one.
	s.CfgPath = writeReloadConfig(t, "")
	if err := s.Reload(); err != nil {
		t.Fatalf("reload removing GeoIP must succeed: %v", err)
	}
	s.geoIPMu.RLock()
	final := s.GeoIP
	s.geoIPMu.RUnlock()
	if final != nil {
		t.Fatal("reload with no database_path must clear the GeoIP reader")
	}
}
