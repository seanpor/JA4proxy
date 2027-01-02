package config

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

// captureWarns redirects the standard logger into a buffer for the duration of
// fn and returns everything logged at WARN level or above.
func captureWarns(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	std := logrus.StandardLogger()
	oldOut := std.Out
	oldLvl := std.GetLevel()
	std.SetOutput(&buf)
	std.SetLevel(logrus.WarnLevel)
	defer func() {
		std.SetOutput(oldOut)
		std.SetLevel(oldLvl)
	}()
	fn()
	return buf.String()
}

// ── Defaults & normalization ───────────────────────────────────────────────

func TestConnectionPolicy_DefaultsAbsent(t *testing.T) {
	cfg, err := loadFromString("proxy:\n  bind_port: 8080\n")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	cp := cfg.ConnectionPolicy
	if cp.Enabled == nil || !*cp.Enabled {
		t.Error("Enabled must default to true")
	}
	if cp.Mode != "enforce" {
		t.Errorf("Mode: got %q, want enforce", cp.Mode)
	}
	if cp.DefaultAction != "pipeline" {
		t.Errorf("DefaultAction: got %q, want pipeline", cp.DefaultAction)
	}
	if cp.RequireGeoIPForCountryRules == nil || !*cp.RequireGeoIPForCountryRules {
		t.Error("RequireGeoIPForCountryRules must default to true")
	}
	if cp.DefaultDenyAcknowledged {
		t.Error("DefaultDenyAcknowledged must default to false")
	}
}

func TestConnectionPolicy_NormalizationResolvesDefaults(t *testing.T) {
	yaml := `
connection_policy:
  rules:
    - name: r1
      match:
        sni: example.com
      action: block
`
	cfg, err := loadFromString(yaml)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	cp := cfg.ConnectionPolicy
	if cp.Enabled == nil || !*cp.Enabled {
		t.Error("Enabled must default to true")
	}
	if cp.Mode != "enforce" {
		t.Errorf("Mode: got %q, want enforce", cp.Mode)
	}
	if cp.DefaultAction != "pipeline" {
		t.Errorf("DefaultAction: got %q, want pipeline", cp.DefaultAction)
	}
	r := cp.Rules[0]
	if r.Enabled == nil || !*r.Enabled {
		t.Error("rule Enabled must default to true")
	}
	if r.Mode != "enforce" {
		t.Errorf("rule Mode: got %q, want inherited enforce", r.Mode)
	}
}

func TestConnectionPolicy_FailOpenInvalidEnums(t *testing.T) {
	yaml := `
connection_policy:
  mode: bogus
  default_action: deny
  rules:
    - name: r1
      mode: weird
      match:
        sni: example.com
      action: block
`
	var err error
	var cfg *Config
	warns := captureWarns(t, func() {
		cfg, err = loadFromString(yaml)
	})
	if err != nil {
		t.Fatalf("invalid enums must fail open, got error: %v", err)
	}
	if cfg.ConnectionPolicy.Mode != "enforce" {
		t.Errorf("Mode: got %q, want enforce (fail-open)", cfg.ConnectionPolicy.Mode)
	}
	if cfg.ConnectionPolicy.DefaultAction != "pipeline" {
		t.Errorf("DefaultAction: got %q, want pipeline (fail-open)", cfg.ConnectionPolicy.DefaultAction)
	}
	if cfg.ConnectionPolicy.Rules[0].Mode != "enforce" {
		t.Errorf("rule Mode: got %q, want inherited enforce (fail-open)", cfg.ConnectionPolicy.Rules[0].Mode)
	}
	for _, want := range []string{"connection_policy.mode", "connection_policy.default_action", "policy rule mode"} {
		if !strings.Contains(warns, want) {
			t.Errorf("expected WARN mentioning %q, got:\n%s", want, warns)
		}
	}
}

// ── Strict key rejection ───────────────────────────────────────────────────

func TestConnectionPolicy_UnknownKeysRejected(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"policy-level", "connection_policy:\n  bogus_key: true\n"},
		{"rule-level", "connection_policy:\n  rules:\n    - name: r1\n      bogus_key: true\n      match:\n        sni: x\n      action: block\n"},
		{"match-level", "connection_policy:\n  rules:\n    - name: r1\n      match:\n        sni_valid: true\n      action: block\n"},
		{"match-level-2", "connection_policy:\n  rules:\n    - name: r1\n      match:\n        tls: \"1.3\"\n      action: block\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadFromString(tc.yaml)
			if err == nil {
				t.Fatalf("unknown key must be rejected, got no error")
			}
			if !strings.Contains(err.Error(), "unknown key") {
				t.Errorf("error must mention unknown key, got: %v", err)
			}
		})
	}
}

func TestConnectionPolicy_DuplicateKeysRejected(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"policy-level", "connection_policy:\n  mode: enforce\n  mode: shadow\n"},
		{"rule-level", "connection_policy:\n  rules:\n    - name: r1\n      name: r2\n      match:\n        sni: x\n      action: block\n"},
		{"match-level", "connection_policy:\n  rules:\n    - name: r1\n      match:\n        sni: x\n        sni: y\n      action: block\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadFromString(tc.yaml)
			if err == nil {
				t.Fatalf("duplicate key must be rejected, got no error")
			}
			if !strings.Contains(err.Error(), "duplicate") {
				t.Errorf("error must mention duplicate, got: %v", err)
			}
		})
	}
}

func TestConnectionPolicy_RootNearMissWarns(t *testing.T) {
	cases := []struct {
		name     string
		yaml     string
		wantWarn bool
	}{
		{"connection_polcy", "connection_polcy:\n  enabled: true\n", true},
		{"tls_enforser", "tls_enforser:\n  enabled: true\n", true},
		{"clean", "proxy:\n  bind_port: 8080\n", false},
		{"nested-unknown-quiet", "proxy:\n  unknown_key_foo: bar\n", false},
		{"far-miss-quiet", "metrics_export:\n  enabled: true\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			warns := captureWarns(t, func() {
				_, err := loadFromString(tc.yaml)
				if err != nil {
					t.Fatalf("Load failed: %v", err)
				}
			})
			hasWarn := strings.Contains(warns, "did you mean")
			if hasWarn != tc.wantWarn {
				t.Errorf("near-miss warn: got %v, want %v (log:\n%s)", hasWarn, tc.wantWarn, warns)
			}
		})
	}
}

// ── Spec example end-to-end ────────────────────────────────────────────────

func TestConnectionPolicy_SpecExampleLoads(t *testing.T) {
	yaml := `
connection_policy:
  enabled: true
  mode: enforce
  default_action: block
  default_deny_acknowledged: true
  require_geoip_for_country_rules: true
  rules:
    - name: allow-local-healthcheck
      match:
        cidr: ["127.0.0.1/32", "::1/128"]
      action: allow
      bypass_tls_enforcer: true

    - name: require-tls-13-for-pipeline
      match:
        all:
          - tls_parsed: true
          - tls_version: ">=1.3"
      action: pipeline
`
	cfg, err := loadFromString(yaml)
	if err != nil {
		t.Fatalf("spec example must load: %v", err)
	}
	cp := cfg.ConnectionPolicy
	if !*cp.Enabled || cp.Mode != "enforce" || cp.DefaultAction != "block" || !cp.DefaultDenyAcknowledged {
		t.Errorf("top-level fields wrong: %+v", cp)
	}
	if len(cp.Rules) != 2 {
		t.Fatalf("rules: got %d, want 2", len(cp.Rules))
	}
	r0 := cp.Rules[0]
	if r0.Name != "allow-local-healthcheck" || r0.Action != "allow" || !r0.BypassTLSEnforcer {
		t.Errorf("rule 0 wrong: %+v", r0)
	}
	if len(r0.Match.CIDR) != 2 || r0.Match.CIDR[0] != "127.0.0.1/32" || r0.Match.CIDR[1] != "::1/128" {
		t.Errorf("rule 0 CIDR wrong: %v", r0.Match.CIDR)
	}
	r1 := cp.Rules[1]
	if r1.Action != "pipeline" || len(r1.Match.All) != 2 {
		t.Errorf("rule 1 wrong: %+v", r1)
	}
	if len(r1.Match.All) == 2 {
		if r1.Match.All[0].TLSParsed == nil || !*r1.Match.All[0].TLSParsed {
			t.Error("rule 1 all[0] tls_parsed wrong")
		}
		if len(r1.Match.All[1].TLSVersion) != 1 || r1.Match.All[1].TLSVersion[0] != ">=1.3" {
			t.Errorf("rule 1 all[1] tls_version wrong: %v", r1.Match.All[1].TLSVersion)
		}
	}
}

// ── Guardrails ─────────────────────────────────────────────────────────────

func TestConnectionPolicy_GuardrailErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string // substring expected in the error
	}{
		{
			"enforce-block-no-ack",
			"connection_policy:\n  mode: enforce\n  default_action: block\n  rules: []\n",
			"default_deny_acknowledged",
		},
		{
			"enforce-tarpit-no-ack",
			"connection_policy:\n  mode: enforce\n  default_action: tarpit\n  rules: []\n",
			"default_deny_acknowledged",
		},
		{
			"shadow-block-no-ack-ok",
			"connection_policy:\n  mode: shadow\n  default_action: block\n  rules: []\n",
			"\x00", // no error
		},
		{
			"score-flag-no-terminal",
			"connection_policy:\n  mode: enforce\n  default_action: block\n  default_deny_acknowledged: true\n  rules:\n    - name: s1\n      match:\n        sni: x\n      action: score\n      score: -5\n",
			"terminal",
		},
		{
			"score-flag-with-terminal-ok",
			"connection_policy:\n  mode: enforce\n  default_action: block\n  default_deny_acknowledged: true\n  rules:\n    - name: s1\n      match:\n        sni: x\n      action: score\n      score: -5\n    - name: t1\n      match:\n        cidr: 127.0.0.1/32\n      action: pipeline\n",
			"\x00",
		},
		{
			"per-rule-shadow-on-allow-under-block",
			"connection_policy:\n  mode: enforce\n  default_action: block\n  default_deny_acknowledged: true\n  rules:\n    - name: a1\n      mode: shadow\n      match:\n        cidr: 127.0.0.1/32\n      action: allow\n",
			"shadow",
		},
		{
			"per-rule-shadow-on-pipeline-under-tarpit",
			"connection_policy:\n  mode: enforce\n  default_action: tarpit\n  default_deny_acknowledged: true\n  rules:\n    - name: p1\n      mode: shadow\n      match:\n        cidr: 127.0.0.1/32\n      action: pipeline\n",
			"shadow",
		},
		{
			"per-rule-shadow-on-score-ok",
			"connection_policy:\n  mode: enforce\n  default_action: block\n  default_deny_acknowledged: true\n  rules:\n    - name: s1\n      mode: shadow\n      match:\n        sni: x\n      action: score\n      score: -5\n    - name: t1\n      match:\n        cidr: 127.0.0.1/32\n      action: pipeline\n",
			"\x00",
		},
		{
			"not-country-no-country-known",
			"connection_policy:\n  rules:\n    - name: n1\n      match:\n        not:\n          country: [US]\n      action: block\n",
			"country_known",
		},
		{
			"not-country-with-outer-country-known-ok",
			"connection_policy:\n  rules:\n    - name: n1\n      match:\n        country_known: true\n        not:\n          country: [US]\n      action: block\n",
			"\x00",
		},
		{
			"not-country-with-inner-country-known-rejected",
			"connection_policy:\n  rules:\n    - name: n1\n      match:\n        not:\n          country: [US]\n          country_known: true\n      action: block\n",
			"De Morgan",
		},
		{
			"not-country-inside-all-with-sibling-country-known-ok",
			"connection_policy:\n  rules:\n    - name: n1\n      match:\n        all:\n          - country_known: true\n          - not:\n              country: [US]\n      action: block\n",
			"\x00",
		},
		{
			"not-country-inside-any-with-sibling-country-known-rejected",
			"connection_policy:\n  rules:\n    - name: n1\n      match:\n        any:\n          - country_known: true\n          - not:\n              country: [US]\n      action: block\n",
			"country_known",
		},
		{
			"not-country-with-allow-unknown-ok",
			"connection_policy:\n  allow_unknown_country: true\n  rules:\n    - name: n1\n      match:\n        not:\n          country: [US]\n      action: block\n",
			"\x00",
		},
		{
			"score-zero",
			"connection_policy:\n  rules:\n    - name: s1\n      match:\n        sni: x\n      action: score\n      score: 0\n",
			"non-zero",
		},
		{
			"score-out-of-range",
			"connection_policy:\n  rules:\n    - name: s1\n      match:\n        sni: x\n      action: score\n      score: 150\n",
			"[-100, 100]",
		},
		{
			"flag-nonzero-score",
			"connection_policy:\n  rules:\n    - name: f1\n      match:\n        sni: x\n      action: flag\n      score: 5\n",
			"score: 0",
		},
		{
			"bad-action",
			"connection_policy:\n  rules:\n    - name: r1\n      match:\n        sni: x\n      action: deny\n",
			"unknown action",
		},
		{
			"uppercase-name",
			"connection_policy:\n  rules:\n    - name: BadName\n      match:\n        sni: x\n      action: block\n",
			"^[a-z0-9]",
		},
		{
			"leading-hyphen-name",
			"connection_policy:\n  rules:\n    - name: -bad\n      match:\n        sni: x\n      action: block\n",
			"^[a-z0-9]",
		},
		{
			"duplicate-names",
			"connection_policy:\n  rules:\n    - name: dup\n      match:\n        sni: x\n      action: block\n    - name: dup\n      match:\n        sni: y\n      action: block\n",
			"duplicate",
		},
		{
			"empty-match",
			"connection_policy:\n  rules:\n    - name: e1\n      match: {}\n      action: block\n",
			"empty match",
		},
		{
			"empty-all",
			"connection_policy:\n  rules:\n    - name: e1\n      match:\n        all: []\n      action: block\n",
			"at least one match",
		},
		{
			"empty-any",
			"connection_policy:\n  rules:\n    - name: e1\n      match:\n        any: []\n      action: block\n",
			"at least one match",
		},
		{
			"empty-not",
			"connection_policy:\n  rules:\n    - name: e1\n      match:\n        not: {}\n      action: block\n",
			"empty match",
		},
		{
			"empty-list-predicate",
			"connection_policy:\n  rules:\n    - name: e1\n      match:\n        sni: []\n      action: block\n",
			"at least one entry",
		},
		{
			"bad-version-comparator",
			"connection_policy:\n  rules:\n    - name: v1\n      match:\n        tls_version: \"~1.3\"\n      action: block\n",
			"ssl3",
		},
		{
			"bad-version-no-comparator",
			"connection_policy:\n  rules:\n    - name: v1\n      match:\n        tls_version: \"1.3\"\n      action: block\n",
			"ssl3",
		},
		{
			"bad-supported-version",
			"connection_policy:\n  rules:\n    - name: v1\n      match:\n        supported_versions_has: [\"1.4\"]\n      action: block\n",
			"ssl3",
		},
		{
			"bad-cipher-hex",
			"connection_policy:\n  rules:\n    - name: c1\n      match:\n        cipher_suites_has: [\"0xZZZZ\"]\n      action: block\n",
			"0xHHHH",
		},
		{
			"bad-cipher-no-prefix",
			"connection_policy:\n  rules:\n    - name: c1\n      match:\n        cipher_suites_has: [\"1301\"]\n      action: block\n",
			"0xHHHH",
		},
		{
			"bad-country-code",
			"connection_policy:\n  rules:\n    - name: g1\n      match:\n        country: [USA]\n      action: block\n",
			"alpha-2",
		},
		{
			"bad-cidr-v4mapped",
			"connection_policy:\n  rules:\n    - name: i1\n      match:\n        cidr: \"::ffff:0:0/96\"\n      action: block\n",
			"IPv4 form",
		},
		{
			"bad-cidr-garbage",
			"connection_policy:\n  rules:\n    - name: i1\n      match:\n        cidr: \"not-a-cidr\"\n      action: block\n",
			"valid CIDR",
		},
		{
			"empty-sni-entry",
			"connection_policy:\n  rules:\n    - name: s1\n      match:\n        sni: \"\"\n      action: block\n",
			"empty entry",
		},
		{
			"depth-5-rejected",
			"connection_policy:\n  rules:\n    - name: d1\n      match:\n        all:\n          - any:\n              - all:\n                  - any:\n                      - sni: x\n      action: block\n",
			"nesting depth",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadFromString(tc.yaml)
			if tc.want == "\x00" {
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got none", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestConnectionPolicy_TooManyRules(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("connection_policy:\n  rules:\n")
	for i := 0; i < 257; i++ {
		sb.WriteString("    - name: rule-")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("\n      match:\n        sni: x\n      action: block\n")
	}
	_, err := loadFromString(sb.String())
	if err == nil {
		t.Fatal("257 rules must be rejected")
	}
	if !strings.Contains(err.Error(), "256") {
		t.Errorf("error must mention the 256 cap, got: %v", err)
	}
}

func TestConnectionPolicy_TooManyNodes(t *testing.T) {
	// 3 rules x (1 root + 341 any-leaves) = 1026 nodes > 1024.
	var sb strings.Builder
	sb.WriteString("connection_policy:\n  rules:\n")
	for r := 0; r < 3; r++ {
		sb.WriteString("    - name: rule-")
		sb.WriteString(strconv.Itoa(r))
		sb.WriteString("\n      match:\n        any:\n")
		for i := 0; i < 341; i++ {
			sb.WriteString("          - sni: x\n")
		}
		sb.WriteString("      action: block\n")
	}
	_, err := loadFromString(sb.String())
	if err == nil {
		t.Fatal("1026 nodes must be rejected")
	}
	if !strings.Contains(err.Error(), "1024") {
		t.Errorf("error must mention the 1024 cap, got: %v", err)
	}
}

func TestConnectionPolicy_DisabledPolicySkipsValidation(t *testing.T) {
	// Invalid guardrail config but enabled: false — an inert gate cannot
	// misbehave, so validation must be skipped.
	yaml := `
connection_policy:
  enabled: false
  mode: enforce
  default_action: block
  rules:
    - name: BAD NAME
      match:
        tls_version: "bogus"
      action: score
      score: 0
`
	if _, err := loadFromString(yaml); err != nil {
		t.Fatalf("disabled policy must skip validation, got: %v", err)
	}
}

// ── Guardrail warnings ─────────────────────────────────────────────────────

func TestConnectionPolicy_NegativeScoreWarnings(t *testing.T) {
	yaml := `
connection_policy:
  mode: enforce
  default_action: block
  default_deny_acknowledged: true
  rules:
    - name: spoofable
      match:
        sni: example.com
      action: score
      score: -30
    - name: anchored
      match:
        cidr: 10.0.0.0/8
        sni: example.com
      action: score
      score: -30
    - name: t1
      match:
        cidr: 127.0.0.1/32
      action: pipeline
`
	logs := captureWarns(t, func() {
		if _, err := loadFromString(yaml); err != nil {
			t.Fatalf("Load failed: %v", err)
		}
	})
	if !strings.Contains(logs, "spoofable") {
		t.Errorf("expected spoofable WARN, got:\n%s", logs)
	}
	if strings.Contains(logs, "anchored") {
		t.Errorf("anchored rule (cidr joined) must NOT warn, got:\n%s", logs)
	}
	if !strings.Contains(logs, "clamp") {
		t.Errorf("expected clamp WARN (total -60 below -50), got:\n%s", logs)
	}
}
