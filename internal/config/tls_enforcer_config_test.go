package config

// Phase 875a regression suite for:
//
//   JA4PROXY-2026-0140 — config/proxy.yml indented tcp_analyzer, mtls and
//   asn_classifier under tls_enforcer (two leading spaces swallowed them as
//   tls_enforcer sub-keys, so those sections silently never bound).
//
//   JA4PROXY-2026-0141 — TLSEnforcerConfigYAML silently dropped enabled,
//   block_ssl3, score and weak_ciphers (struct tags missing for some keys,
//   no strict decoding, so typos and dropped keys passed unnoticed).
//
// Every test below fails against the pre-875a code and passes against the
// fixed code.

import (
	"strings"
	"testing"
)

// TestLoad_TLSEnforcer_AllKeysBind pins that every documented tls_enforcer
// key binds into TLSEnforcerConfigYAML — including enabled, block_ssl3,
// score and weak_ciphers, which the pre-875a struct silently dropped
// (JA4PROXY-2026-0141).
func TestLoad_TLSEnforcer_AllKeysBind(t *testing.T) {
	yaml := `
tls_enforcer:
  enabled: false
  block_ssl3: true
  block_tls_10: true
  block_tls_11: false
  flag_tls_12: true
  score: 42
  block_weak_ciphers: true
  weak_cipher_score: 17
  weak_ciphers:
    - DES
    - 3DES
  min_tls_version: "1.2"
  min_tls_version_mode: "enforce"
  min_tls_version_acknowledged: true
  version_match_mode: "strict_all"
  block_unparsed_tls: true
`
	cfg, err := loadFromString(yaml)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	te := cfg.TLSEnforcer

	if te.Enabled == nil || *te.Enabled != false {
		t.Errorf("enabled: got %v, want false (silently dropped key)", te.Enabled)
	}
	if !te.BlockSSL3 {
		t.Error("block_ssl3: got false, want true (silently dropped key)")
	}
	if !te.BlockTLS10 {
		t.Error("block_tls_10: got false, want true")
	}
	if te.BlockTLS11 {
		t.Error("block_tls_11: got true, want false")
	}
	if !te.FlagTLS12 {
		t.Error("flag_tls_12: got false, want true")
	}
	if te.Score != 42 {
		t.Errorf("score: got %d, want 42 (silently dropped key)", te.Score)
	}
	if !te.BlockWeakCiphers {
		t.Error("block_weak_ciphers: got false, want true")
	}
	if te.WeakCipherScore != 17 {
		t.Errorf("weak_cipher_score: got %d, want 17", te.WeakCipherScore)
	}
	if len(te.WeakCiphers) != 2 || te.WeakCiphers[0] != "DES" || te.WeakCiphers[1] != "3DES" {
		t.Errorf("weak_ciphers: got %v, want [DES 3DES] (silently dropped key)", te.WeakCiphers)
	}
	if te.MinTLSVersion != "1.2" {
		t.Errorf("min_tls_version: got %q, want 1.2", te.MinTLSVersion)
	}
	if te.MinTLSVersionMode != "enforce" {
		t.Errorf("min_tls_version_mode: got %q, want enforce", te.MinTLSVersionMode)
	}
	if !te.MinTLSVersionAcknowledged {
		t.Error("min_tls_version_acknowledged: got false, want true")
	}
	if te.VersionMatchMode != "strict_all" {
		t.Errorf("version_match_mode: got %q, want strict_all", te.VersionMatchMode)
	}
	if te.BlockUnparsedTLS == nil || !*te.BlockUnparsedTLS {
		t.Errorf("block_unparsed_tls: got %v, want true", te.BlockUnparsedTLS)
	}
}

// TestLoad_TLSEnforcer_UnknownKeyRejected pins the strict allowlist: an
// unknown key under tls_enforcer is a load error, not a silent drop.
func TestLoad_TLSEnforcer_UnknownKeyRejected(t *testing.T) {
	yaml := `
tls_enforcer:
  score: 10
  block_tls_1: true
`
	_, err := loadFromString(yaml)
	if err == nil {
		t.Fatal("expected load error for unknown tls_enforcer key, got nil")
	}
	if !strings.Contains(err.Error(), "unknown key") {
		t.Errorf("expected 'unknown key' in error, got: %v", err)
	}
}

// TestLoad_TLSEnforcer_DuplicateKeyRejected pins duplicate-key detection:
// a repeated key is a load error, not last-one-wins.
func TestLoad_TLSEnforcer_DuplicateKeyRejected(t *testing.T) {
	yaml := `
tls_enforcer:
  score: 10
  score: 20
`
	_, err := loadFromString(yaml)
	if err == nil {
		t.Fatal("expected load error for duplicate tls_enforcer key, got nil")
	}
	if !strings.Contains(err.Error(), "duplicate key") {
		t.Errorf("expected 'duplicate key' in error, got: %v", err)
	}
}

// TestLoad_TLSEnforcer_NormalizationDefaults pins the fail-open defaults for
// a missing or empty tls_enforcer section: enabled defaults true, no minimum
// configured means shadow, version matching defaults to highest, and
// block_unparsed_tls defaults false. The load must never fail.
func TestLoad_TLSEnforcer_NormalizationDefaults(t *testing.T) {
	yaml := `
proxy:
  bind_port: 8080
`
	cfg, err := loadFromString(yaml)
	if err != nil {
		t.Fatalf("Load failed (must never fail on missing tls_enforcer): %v", err)
	}
	te := cfg.TLSEnforcer
	if te.Enabled == nil || !*te.Enabled {
		t.Errorf("enabled: got %v, want default true", te.Enabled)
	}
	if te.MinTLSVersionMode != "shadow" {
		t.Errorf("min_tls_version_mode: got %q, want shadow (no minimum configured)", te.MinTLSVersionMode)
	}
	if te.VersionMatchMode != "highest" {
		t.Errorf("version_match_mode: got %q, want highest", te.VersionMatchMode)
	}
	if te.BlockUnparsedTLS == nil || *te.BlockUnparsedTLS {
		t.Errorf("block_unparsed_tls: got %v, want default false", te.BlockUnparsedTLS)
	}
}

// TestLoad_TLSEnforcer_DialZeroDemotion pins the dial=0 lockout safety:
// enforcing min_tls_version "1.2"/"1.3" at dial==0 without acknowledgement
// demotes the mode to shadow (fail-open, never a silent lockout, never a
// load failure); acknowledgement or a raised dial keeps enforcement.
func TestLoad_TLSEnforcer_DialZeroDemotion(t *testing.T) {
	cases := []struct {
		name         string
		yaml         string
		wantMode     string
		wantUnparsed bool
	}{
		{
			name: "enforce 1.3 dial0 unacknowledged demotes to shadow",
			yaml: `
monitor_mode:
  dial: 0
tls_enforcer:
  min_tls_version: "1.3"
  min_tls_version_mode: "enforce"
  min_tls_version_acknowledged: false
`,
			wantMode:     "shadow",
			wantUnparsed: false, // resolved AFTER demotion
		},
		{
			name: "enforce 1.3 dial0 acknowledged stays enforce",
			yaml: `
monitor_mode:
  dial: 0
tls_enforcer:
  min_tls_version: "1.3"
  min_tls_version_mode: "enforce"
  min_tls_version_acknowledged: true
`,
			wantMode:     "enforce",
			wantUnparsed: true,
		},
		{
			name: "enforce 1.2 dial50 stays enforce without acknowledgement",
			yaml: `
monitor_mode:
  dial: 50
tls_enforcer:
  min_tls_version: "1.2"
  min_tls_version_mode: "enforce"
  min_tls_version_acknowledged: false
`,
			wantMode:     "enforce",
			wantUnparsed: true,
		},
		{
			name: "enforce 1.1 stays enforce at dial0 without acknowledgement",
			yaml: `
monitor_mode:
  dial: 0
tls_enforcer:
  min_tls_version: "1.1"
  min_tls_version_mode: "enforce"
  min_tls_version_acknowledged: false
`,
			wantMode:     "enforce",
			wantUnparsed: true,
		},
		{
			name: "omitted mode with minimum defaults enforce then demotes at dial0",
			yaml: `
monitor_mode:
  dial: 0
tls_enforcer:
  min_tls_version: "1.2"
`,
			wantMode:     "shadow",
			wantUnparsed: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadFromString(tc.yaml)
			if err != nil {
				t.Fatalf("Load failed (demotion must never fail the load): %v", err)
			}
			te := cfg.TLSEnforcer
			if te.MinTLSVersionMode != tc.wantMode {
				t.Errorf("min_tls_version_mode: got %q, want %q", te.MinTLSVersionMode, tc.wantMode)
			}
			if te.BlockUnparsedTLS == nil {
				t.Fatal("block_unparsed_tls: nil after normalization, want resolved bool")
			}
			if *te.BlockUnparsedTLS != tc.wantUnparsed {
				t.Errorf("block_unparsed_tls: got %v, want %v", *te.BlockUnparsedTLS, tc.wantUnparsed)
			}
		})
	}
}

// TestLoad_TLSEnforcer_InvalidModesFailOpen pins that unknown mode strings
// resolve to safe defaults with a warning instead of failing the load.
func TestLoad_TLSEnforcer_InvalidModesFailOpen(t *testing.T) {
	yaml := `
tls_enforcer:
  min_tls_version: "1.3"
  min_tls_version_mode: "enforce"
  min_tls_version_acknowledged: true
  version_match_mode: "bogus"
`
	cfg, err := loadFromString(yaml)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.TLSEnforcer.VersionMatchMode != "highest" {
		t.Errorf("version_match_mode: got %q, want fail-open default highest", cfg.TLSEnforcer.VersionMatchMode)
	}

	yaml2 := `
tls_enforcer:
  min_tls_version_mode: "bogus"
`
	cfg2, err := loadFromString(yaml2)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg2.TLSEnforcer.MinTLSVersionMode != "shadow" {
		t.Errorf("min_tls_version_mode: got %q, want fail-open default shadow", cfg2.TLSEnforcer.MinTLSVersionMode)
	}
}

// TestLoad_TLSEnforcer_ExplicitBlockUnparsedTLS pins that an explicit
// block_unparsed_tls value always wins over the nil default.
func TestLoad_TLSEnforcer_ExplicitBlockUnparsedTLS(t *testing.T) {
	// Explicit false with an enforce minimum → stays false.
	yaml := `
monitor_mode:
  dial: 0
tls_enforcer:
  min_tls_version: "1.3"
  min_tls_version_mode: "enforce"
  min_tls_version_acknowledged: true
  block_unparsed_tls: false
`
	cfg, err := loadFromString(yaml)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.TLSEnforcer.BlockUnparsedTLS == nil || *cfg.TLSEnforcer.BlockUnparsedTLS {
		t.Errorf("block_unparsed_tls: got %v, want explicit false preserved", cfg.TLSEnforcer.BlockUnparsedTLS)
	}

	// Explicit true with shadow mode and no minimum → stays true.
	yaml2 := `
tls_enforcer:
  block_unparsed_tls: true
`
	cfg2, err := loadFromString(yaml2)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg2.TLSEnforcer.BlockUnparsedTLS == nil || !*cfg2.TLSEnforcer.BlockUnparsedTLS {
		t.Errorf("block_unparsed_tls: got %v, want explicit true preserved", cfg2.TLSEnforcer.BlockUnparsedTLS)
	}
}

// TestLoad_ShippedProxyYMLSectionParity pins JA4PROXY-2026-0140: the shipped
// config/proxy.yml must load cleanly (the strict tls_enforcer decoder rejects
// any section still indented under it) and tcp_analyzer / asn_classifier must
// bind at top level rather than being swallowed as tls_enforcer sub-keys.
func TestLoad_ShippedProxyYMLSectionParity(t *testing.T) {
	cfg, err := Load("../../config/proxy.yml")
	if err != nil {
		t.Fatalf("Load(proxy.yml) failed — a section indented under tls_enforcer would be rejected by the strict decoder: %v", err)
	}
	if !cfg.TCPAnalyzer.Enabled {
		t.Error("tcp_analyzer.enabled: got false, want true — section swallowed by tls_enforcer?")
	}
	if !cfg.ASNClassifier.Enabled {
		t.Error("asn_classifier.enabled: got false, want true — section swallowed by tls_enforcer?")
	}
	if cfg.ASNClassifier.DatacenterListPath != "config/asn_datacenter_list.yml" {
		t.Errorf("asn_classifier.datacenter_list_path: got %q, want config/asn_datacenter_list.yml", cfg.ASNClassifier.DatacenterListPath)
	}

	// Shipped TLS posture: 1.3-only, acknowledged, enforced.
	te := cfg.TLSEnforcer
	if te.Enabled == nil || !*te.Enabled {
		t.Errorf("tls_enforcer.enabled: got %v, want true", te.Enabled)
	}
	if te.MinTLSVersion != "1.3" {
		t.Errorf("tls_enforcer.min_tls_version: got %q, want 1.3 (shipped default)", te.MinTLSVersion)
	}
	if !te.MinTLSVersionAcknowledged {
		t.Error("tls_enforcer.min_tls_version_acknowledged: got false, want true (shipped posture)")
	}
	// acknowledged: true keeps enforce even at dial==0.
	if te.MinTLSVersionMode != "enforce" {
		t.Errorf("tls_enforcer.min_tls_version_mode: got %q, want enforce (acknowledged)", te.MinTLSVersionMode)
	}
	if te.BlockUnparsedTLS == nil || !*te.BlockUnparsedTLS {
		t.Errorf("tls_enforcer.block_unparsed_tls: got %v, want true (min set + enforce)", te.BlockUnparsedTLS)
	}
}
