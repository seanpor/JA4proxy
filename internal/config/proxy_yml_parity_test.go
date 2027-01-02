package config

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestProxyYML_StrictKnownFields decodes config/proxy.yml with KnownFields(true)
// so any schema drift or typo between proxy.yml and loader.go fails immediately
// (Phase 878b, [SEC-01]).
func TestProxyYML_StrictKnownFields(t *testing.T) {
	raw, err := os.ReadFile("../../config/proxy.yml")
	if err != nil {
		t.Fatalf("read proxy.yml: %v", err)
	}
	expanded := expandEnvVars(string(raw))
	cfg := DefaultConfig()
	dec := yaml.NewDecoder(bytes.NewBufferString(expanded))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		t.Fatalf("config/proxy.yml failed strict KnownFields(true) decode: %v", err)
	}
}

// TestProxyYML_ValidatesCleanly verifies the shipped config/proxy.yml passes
// cfg.Validate() and bridges nested rate_limit_strategies + tcp_analyzer keys
// into the Go runtime structs (Phase 878b, [SEC-01], [TEST-01]).
func TestProxyYML_ValidatesCleanly(t *testing.T) {
	cfg, err := Load("../../config/proxy.yml")
	if err != nil {
		t.Fatalf("Load(proxy.yml): %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() on shipped proxy.yml failed: %v", err)
	}
	if !cfg.RateLimiter.Enabled {
		t.Error("expected cfg.RateLimiter.Enabled == true from proxy.yml security.rate_limit_strategies")
	}
	if cfg.RateLimiter.ByIP.Suspicious != 50 || cfg.RateLimiter.ByIP.Block != 200 || cfg.RateLimiter.ByIP.Ban != 500 {
		t.Errorf("unexpected ByIP rate limits: %+v", cfg.RateLimiter.ByIP)
	}
	if cfg.RateLimiter.ByIPJA4.Suspicious != 20 || cfg.RateLimiter.ByIPJA4.Block != 50 || cfg.RateLimiter.ByIPJA4.Ban != 100 {
		t.Errorf("unexpected ByIPJA4 rate limits: %+v", cfg.RateLimiter.ByIPJA4)
	}
	if cfg.TCPAnalyzer.ShortLifespanThresholdMS != 500 {
		t.Errorf("TCPAnalyzer.ShortLifespanThresholdMS = %d, want 500", cfg.TCPAnalyzer.ShortLifespanThresholdMS)
	}
	if cfg.TCPAnalyzer.ConcurrencyModerate != 20 || cfg.TCPAnalyzer.ConcurrencyHigh != 50 || cfg.TCPAnalyzer.ConcurrencySevere != 100 {
		t.Errorf("unexpected TCPAnalyzer concurrency thresholds: %d/%d/%d",
			cfg.TCPAnalyzer.ConcurrencyModerate, cfg.TCPAnalyzer.ConcurrencyHigh, cfg.TCPAnalyzer.ConcurrencySevere)
	}
	if !strings.HasSuffix(cfg.GeoIP.DBPath, ".mmdb") {
		t.Errorf("geoip.database_path must default to a MaxMind .mmdb file, got %q", cfg.GeoIP.DBPath)
	}
}

// TestRedisConfig_UnixSocketPath verifies redis.unix_socket_path and
// REDIS_UNIX_SOCKET_PATH populate RedisConfig.UnixSocketPath and pass local
// auth checks (Phase 878b, [SEC-08]).
func TestRedisConfig_UnixSocketPath(t *testing.T) {
	t.Setenv("REDIS_UNIX_SOCKET_PATH", "/run/redis/redis.sock")
	cfg, err := loadFromString(`
redis:
  host: "redis.remote.internal"
  unix_socket_path: "${REDIS_UNIX_SOCKET_PATH}"
`)
	if err != nil {
		t.Fatalf("loadFromString: %v", err)
	}
	if cfg.Redis.UnixSocketPath != "/run/redis/redis.sock" {
		t.Fatalf("UnixSocketPath = %q, want /run/redis/redis.sock", cfg.Redis.UnixSocketPath)
	}
	if err := ValidateRedisAuth(cfg); err != nil {
		t.Errorf("ValidateRedisAuth should treat unix_socket_path as local: %v", err)
	}
}
