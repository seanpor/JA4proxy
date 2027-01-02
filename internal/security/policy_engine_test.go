package security

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"github.com/seanpor/ja4proxy/internal/config"
)

// policyStringList aliases the config layer's scalar-or-list YAML value type,
// which accepts both `foo: bar` and `foo: [bar, baz]` forms.
type policyStringList = []string

// parseIPAddr parses s, panicking on error (tests only use valid literals).
func parseIPAddr(s string) netip.Addr {
	return netip.MustParseAddr(s)
}

// Phase 875b: tests for the declarative connection policy engine
// (policy_engine.go) and its pipeline wiring.

// policyTestConn builds a ConnectionContext with the fields the policy engine
// reads. JA4 defaults to "" so the JA4-vs-TLS mismatch check is skipped.
func policyTestConn() *ConnectionContext {
	conn := &ConnectionContext{
		ClientAddr: parseIPAddr("10.0.0.1"),
		ClientIP:   "10.0.0.1",
	}
	conn.Country = "DE"
	return conn
}

func policyConfig(rules []config.PolicyRuleConfig) *config.ConnectionPolicyConfig {
	enabled := true
	return &config.ConnectionPolicyConfig{
		Enabled:       &enabled,
		Mode:          "enforce",
		DefaultAction: "pipeline",
		Rules:         rules,
	}
}

// TestPolicyEngineDisabled asserts CompilePolicy returns (nil, nil) for nil
// config and Enabled: false.
func TestPolicyEngineDisabled(t *testing.T) {
	eng, err := CompilePolicy(nil)
	if eng != nil || err != nil {
		t.Fatalf("nil config: want (nil, nil), got (%v, %v)", eng, err)
	}

	off := false
	eng, err = CompilePolicy(&config.ConnectionPolicyConfig{Enabled: &off})
	if eng != nil || err != nil {
		t.Fatalf("Enabled=false: want (nil, nil), got (%v, %v)", eng, err)
	}
}

// TestPolicyEngineEnabledNilBuilds asserts Enabled: nil builds an engine
// (defaults to enabled at the config layer).
func TestPolicyEngineEnabledNilBuilds(t *testing.T) {
	eng, err := CompilePolicy(&config.ConnectionPolicyConfig{DefaultAction: "pipeline"})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if eng == nil {
		t.Fatal("Enabled=nil should build an engine")
	}
	if eng.defaultAction != "pipeline" {
		t.Fatalf("defaultAction = %q, want pipeline", eng.defaultAction)
	}
}

// TestPolicyEngineNilEvaluate asserts a nil engine / nil conn evaluates to
// the pipeline action without claiming Evaluated.
func TestPolicyEngineNilEvaluate(t *testing.T) {
	var eng *PolicyEngine
	dec := eng.Evaluate(policyTestConn())
	if dec.Evaluated || dec.Action != "pipeline" {
		t.Fatalf("nil engine decision = %+v", dec)
	}
	eng, _ = CompilePolicy(policyConfig(nil))
	dec = eng.Evaluate(nil)
	if dec.Evaluated || dec.Action != "pipeline" {
		t.Fatalf("nil conn decision = %+v", dec)
	}
}

// TestPolicyEngineEnforceTerminalBlock asserts an enforce-mode terminal block
// rule sets the live verdict fields.
func TestPolicyEngineEnforceTerminalBlock(t *testing.T) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "block-ru", Action: "block", Match: config.PolicyMatchYAML{Country: policyStringList{"RU"}}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.Country = "RU"
	dec := eng.Evaluate(conn)
	if !dec.Evaluated || dec.Shadow || dec.Action != "block" || dec.RuleName != "block-ru" ||
		!dec.IsDefault == false || !dec.Terminal {
		t.Fatalf("decision = %+v", dec)
	}
	if conn.policyAction != "block" || conn.policyRuleName != "block-ru" || !conn.policyEvaluated {
		t.Fatalf("conn verdict = %+v", conn)
	}
}

// TestPolicyEngineEnforceNonTerminalFlag asserts non-terminal flag/score
// rules append signals and evaluation continues; default_action applies when
// nothing terminal matched.
func TestPolicyEngineEnforceNonTerminalFlag(t *testing.T) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "flag-bot", Action: "flag", Score: 40, Match: config.PolicyMatchYAML{JA4Prefix: policyStringList{"t13d"}}},
		{Name: "score-me", Action: "score", Score: 20, Match: config.PolicyMatchYAML{SNI: policyStringList{"bad.example"}}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.JA4 = "t13d1516h2_x_y"
	conn.SNI = "bad.example"
	conn.SNIValid = true
	dec := eng.Evaluate(conn)
	if !dec.Evaluated || dec.Shadow || !dec.IsDefault || dec.Action != "pipeline" {
		t.Fatalf("decision = %+v", dec)
	}
	if dec.RuleName != "" {
		t.Fatalf("RuleName = %q, want empty for default decision", dec.RuleName)
	}
	if conn.policyAction != "pipeline" || conn.policyRuleName != "" || !conn.policyEvaluated {
		t.Fatalf("conn verdict = %+v", conn)
	}
	signals := conn.PolicySignals()
	if len(signals) != 2 {
		t.Fatalf("signals = %d, want 2", len(signals))
	}
	if signals[0].Name != "policy:flag-bot" || signals[0].Score != 40 || signals[0].Reason == "" {
		t.Fatalf("signal[0] = %+v", signals[0])
	}
	if signals[1].Name != "policy:score-me" || signals[1].Score != 20 {
		t.Fatalf("signal[1] = %+v", signals[1])
	}
}

// TestPolicyEngineEnforceDefaultAction asserts default_action is applied when
// no terminal rule matches, and that it stamps the verdict fields.
func TestPolicyEngineEnforceDefaultAction(t *testing.T) {
	cp := policyConfig([]config.PolicyRuleConfig{
		{Name: "never", Action: "block", Match: config.PolicyMatchYAML{SNI: policyStringList{"nomatch"}}},
	})
	cp.DefaultAction = "allow"
	eng, err := CompilePolicy(cp)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.SNI = "other.example"
	dec := eng.Evaluate(conn)
	if !dec.Evaluated || !dec.IsDefault || dec.Action != "allow" || dec.RuleName != "" {
		t.Fatalf("decision = %+v", dec)
	}
	if conn.policyAction != "allow" || conn.policyEvaluated != true || conn.policyRuleName != "" {
		t.Fatalf("conn verdict = %+v", conn)
	}
	if dec.BypassTLS {
		t.Fatal("default decision must not bypass the TLS enforcer")
	}
}

// TestPolicyEngineShadow asserts top-level mode: shadow records telemetry for
// every match, short-circuits at the first terminal match, and never mutates
// the live verdict fields.
func TestPolicyEngineShadow(t *testing.T) {
	eng, err := CompilePolicy(&config.ConnectionPolicyConfig{
		Enabled:       boolPtr(true),
		Mode:          "shadow",
		DefaultAction: "pipeline",
		Rules: []config.PolicyRuleConfig{
			{Name: "s-flag", Action: "flag", Score: 30, Match: config.PolicyMatchYAML{JA4Prefix: policyStringList{"t"}}},
			{Name: "s-block", Action: "block", Match: config.PolicyMatchYAML{SNI: policyStringList{"x"}}},
			{Name: "s-second", Action: "score", Score: 10, Match: config.PolicyMatchYAML{JA4Prefix: policyStringList{"t"}}},
		},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.JA4 = "t13d"
	conn.SNI = "x"
	conn.SNIValid = true
	dec := eng.Evaluate(conn)
	// Counterfactual short-circuits at the first terminal match (s-block): the
	// returned decision reflects that verdict, but the live conn verdict fields
	// stay untouched.
	if !dec.Evaluated || !dec.Shadow || dec.IsDefault {
		t.Fatalf("decision = %+v", dec)
	}
	if dec.Action != "block" || dec.RuleName != "s-block" || !dec.Terminal {
		t.Fatalf("decision = %+v, want terminal counterfactual block on s-block", dec)
	}
	// live verdict untouched
	if conn.policyAction != "" || conn.policyRuleName != "" || conn.policyBypassTLSEnforcer {
		t.Fatalf("shadow mutated verdict: %+v", conn)
	}
	if !conn.policyEvaluated || conn.policyEpoch != eng.epoch {
		t.Fatalf("shadow must stamp evaluated/epoch: %+v", conn)
	}
	// short-circuit: s-flag and s-block recorded, s-second never reached
	shadows := conn.PolicyShadows()
	if len(shadows) != 2 || shadows[0].RuleName != "s-flag" || shadows[1].RuleName != "s-block" || !shadows[1].Terminal {
		t.Fatalf("shadows = %+v", shadows)
	}
	if len(conn.PolicySignals()) != 0 {
		t.Fatal("shadow mode must not emit scoring signals")
	}
}

// TestPolicyEnginePerRuleShadow asserts a per-rule mode: shadow under a
// top-level enforce emits shadow telemetry only and evaluation continues.
func TestPolicyEnginePerRuleShadow(t *testing.T) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "per-shadow", Action: "block", Score: 50, Mode: "shadow",
			Match: config.PolicyMatchYAML{SNI: policyStringList{"s"}}},
		{Name: "real", Action: "flag", Score: 25, Match: config.PolicyMatchYAML{SNI: policyStringList{"s"}}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.SNI = "s"
	conn.SNIValid = true
	dec := eng.Evaluate(conn)
	// "per-shadow" is non-terminal shadow telemetry only; "real" flags with
	// score 25 — a non-terminal action, so the final verdict falls to
	// default_action (pipeline) with no rule stamp.
	if dec.Shadow || !dec.Evaluated || !dec.IsDefault || dec.Action != "pipeline" || dec.RuleName != "" {
		t.Fatalf("decision = %+v", dec)
	}
	if conn.policyAction != "pipeline" || conn.policyRuleName != "" {
		t.Fatalf("conn verdict = %+v", conn)
	}
	if len(conn.PolicyShadows()) != 1 || conn.PolicyShadows()[0].RuleName != "per-shadow" {
		t.Fatalf("shadows = %+v", conn.PolicyShadows())
	}
}

// TestPolicyEngineDisabledRuleDropped asserts Enabled: false rules are
// dropped at compile time.
func TestPolicyEngineDisabledRuleDropped(t *testing.T) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "off", Action: "block", Enabled: boolPtr(false), Match: config.PolicyMatchYAML{}},
		{Name: "on", Action: "flag", Score: 10, Match: config.PolicyMatchYAML{}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	dec := eng.Evaluate(conn)
	if len(conn.PolicySignals()) != 1 || conn.PolicySignals()[0].Name != "policy:on" {
		t.Fatalf("signals = %+v", conn.PolicySignals())
	}
	if dec.Evaluated && dec.IsDefault && dec.Action != "pipeline" {
		t.Fatalf("decision = %+v", dec)
	}
}

// TestPolicyEngineDefaultActionMembership asserts unknown modes/actions fall
// back defensively (normalized away by the config layer).
func TestPolicyEngineDefensiveFallbacks(t *testing.T) {
	eng, err := CompilePolicy(&config.ConnectionPolicyConfig{
		Mode:          "bogus",
		DefaultAction: "ban",
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if eng.topShadow {
		t.Fatal("unknown mode must fall back to enforce")
	}
	if eng.defaultAction != "pipeline" {
		t.Fatalf("unknown default action must fall back to pipeline, got %q", eng.defaultAction)
	}
}

// TestPolicyEngineCountryUnknown asserts allow_unknown_country semantics:
// with true, an empty-country conn matches no country predicate including
// negated ones; with false, negated country matches unknown.
func TestPolicyEngineCountryUnknown(t *testing.T) {
	// allow_unknown_country: true — negated country does NOT match unknown.
	eng, err := CompilePolicy(&config.ConnectionPolicyConfig{
		AllowUnknownCountry: true,
		Mode:                "enforce",
		DefaultAction:       "pipeline",
		Rules: []config.PolicyRuleConfig{
			{Name: "not-ru", Action: "block", Match: config.PolicyMatchYAML{
				Not: &config.PolicyMatchYAML{Country: policyStringList{"RU"}},
			}},
		},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.Country = ""
	dec := eng.Evaluate(conn)
	if dec.Action != "pipeline" || dec.RuleName != "" {
		t.Fatalf("allow_unknown_country=true: negated country must not match unknown, got %+v", dec)
	}
	conn.Country = "DE"
	dec = eng.Evaluate(conn)
	if dec.Action != "block" {
		t.Fatalf("allow_unknown_country=true: known non-RU must match negation, got %+v", dec)
	}

	// allow_unknown_country: false — negated country DOES match unknown (naive).
	eng, err = CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "not-ru", Action: "block", Match: config.PolicyMatchYAML{
			Not: &config.PolicyMatchYAML{Country: policyStringList{"RU"}},
		}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn = policyTestConn()
	conn.Country = ""
	dec = eng.Evaluate(conn)
	if dec.Action != "block" {
		t.Fatalf("allow_unknown_country=false: negated country must match unknown, got %+v", dec)
	}
}

// TestPolicyEngineCountryKnownPredicate asserts the country_known field
// predicate.
func TestPolicyEngineCountryKnownPredicate(t *testing.T) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "known", Action: "flag", Score: 15, Match: config.PolicyMatchYAML{CountryKnown: boolPtr(true)}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.Country = "DE"
	eng.Evaluate(conn)
	if len(conn.PolicySignals()) != 1 {
		t.Fatal("known country must match country_known:true")
	}
	conn2 := policyTestConn()
	conn2.Country = ""
	eng2, _ := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "known", Action: "flag", Score: 15, Match: config.PolicyMatchYAML{CountryKnown: boolPtr(true)}},
	}))
	eng2.Evaluate(conn2)
	if len(conn2.PolicySignals()) != 0 {
		t.Fatal("unknown country must not match country_known:true")
	}
}

// TestPolicyEngine_SiblingPredicatesWithCombinators verifies JA4PROXY-2027-0146 ([TLS-03]):
// leaf predicates alongside any/all/not on the same match map, and multiple combinators
// on the same match map, must all be AND-ed rather than silently overwritten or dropped.
func TestPolicyEngine_SiblingPredicatesWithCombinators(t *testing.T) {
	parsed := true
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{
			Name:   "internal-any-sni",
			Action: "allow",
			Match: config.PolicyMatchYAML{
				CIDR: policyStringList{"10.0.0.0/8"},
				Any: []config.PolicyMatchYAML{
					{SNI: policyStringList{"a.example"}},
					{SNI: policyStringList{"b.example"}},
				},
			},
		},
		{
			Name:   "multi-combinator",
			Action: "flag",
			Score:  25,
			Match: config.PolicyMatchYAML{
				TLSParsed: &parsed,
				All:       []config.PolicyMatchYAML{{TLSVersion: policyStringList{">=1.3"}}},
				Not:       &config.PolicyMatchYAML{SNI: policyStringList{"blocked.example"}},
			},
		},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// External IP with matching any-SNI must NOT match internal-any-sni.
	ext := policyTestConn()
	ext.ClientAddr = parseIPAddr("203.0.113.9")
	ext.SNI = "a.example"
	ext.SNIValid = true
	ext.ClientHelloParsed = true
	ext.TLSVersion = 0x0303
	decExt := eng.Evaluate(ext)
	if decExt.Action == "allow" {
		t.Fatalf("external IP 203.0.113.9 bypassed sibling cidr predicate and matched internal-any-sni: %+v", decExt)
	}

	// Internal IP with matching any-SNI MUST match.
	internal := policyTestConn()
	internal.ClientAddr = parseIPAddr("10.1.2.3")
	internal.SNI = "a.example"
	internal.SNIValid = true
	if decInt := eng.Evaluate(internal); decInt.Action != "allow" || decInt.RuleName != "internal-any-sni" {
		t.Fatalf("internal IP 10.1.2.3 should match internal-any-sni, got %+v", decInt)
	}

	// Multiple combinators: tls_parsed + all(>=1.3) + not(sni=blocked.example).
	cBlocked := policyTestConn()
	cBlocked.ClientAddr = parseIPAddr("198.51.100.1")
	cBlocked.ClientHelloParsed = true
	cBlocked.TLSVersion = 0x0304
	cBlocked.CipherSuites = []uint16{0x1301}
	cBlocked.SNI = "blocked.example"
	cBlocked.SNIValid = true
	eng.Evaluate(cBlocked)
	if len(cBlocked.PolicySignals()) != 0 {
		t.Fatalf("multi-combinator rule dropped sibling 'not:' predicate: signals=%+v", cBlocked.PolicySignals())
	}

	cAllowed := policyTestConn()
	cAllowed.ClientAddr = parseIPAddr("198.51.100.1")
	cAllowed.ClientHelloParsed = true
	cAllowed.TLSVersion = 0x0304
	cAllowed.CipherSuites = []uint16{0x1301}
	cAllowed.SNI = "ok.example"
	cAllowed.SNIValid = true
	eng.Evaluate(cAllowed)
	if len(cAllowed.PolicySignals()) != 1 || cAllowed.PolicySignals()[0].Name != "policy:multi-combinator" {
		t.Fatalf("multi-combinator rule failed to match valid TLS 1.3 non-blocked connection: signals=%+v", cAllowed.PolicySignals())
	}
}

// TestPolicyEngineVersionPredicates asserts tls_version comparator
// semantics including the 0x13xx-cipher requirement for >=1.3 and the
// fail-open behaviour on unparsed connections.
func TestPolicyEngineVersionPredicates(t *testing.T) {
	cases := []struct {
		name  string
		match config.PolicyMatchYAML
		conn  *ConnectionContext
		want  bool
	}{
		{"tls1.3 min", config.PolicyMatchYAML{TLSVersion: policyStringList{">=1.3"}},
			&ConnectionContext{TLSVersion: 0x0304, CipherSuites: []uint16{0x1301}}, true},
		{"tls1.3 min no 0x13 cipher", config.PolicyMatchYAML{TLSVersion: policyStringList{">=1.3"}},
			&ConnectionContext{TLSVersion: 0x0304, CipherSuites: []uint16{0x009F}}, false},
		{"tls1.3 min 0x0304 draft version", config.PolicyMatchYAML{TLSVersion: policyStringList{">=1.3"}},
			&ConnectionContext{TLSVersion: 0x0304, CipherSuites: []uint16{0x1301}}, true},
		{"tls1.2 only", config.PolicyMatchYAML{TLSVersion: policyStringList{"=1.2"}},
			&ConnectionContext{TLSVersion: 0x0303}, true},
		{"tls1.2 only mismatch", config.PolicyMatchYAML{TLSVersion: policyStringList{"=1.2"}},
			&ConnectionContext{TLSVersion: 0x0304}, false},
		{"unparsed fails open", config.PolicyMatchYAML{TLSVersion: policyStringList{">=1.2"}},
			&ConnectionContext{TLSVersion: 0}, false},
		{"supported_versions anomaly", config.PolicyMatchYAML{TLSVersion: policyStringList{">=1.2"}},
			&ConnectionContext{TLSVersion: 0x0303, SupportedVersionsAnomaly: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
				{Name: "v", Action: "flag", Score: 10, Match: tc.match},
			}))
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			conn := policyTestConn()
			conn.TLSVersion = tc.conn.TLSVersion
			conn.CipherSuites = tc.conn.CipherSuites
			conn.SupportedVersionsAnomaly = tc.conn.SupportedVersionsAnomaly
			eng.Evaluate(conn)
			got := len(conn.PolicySignals()) == 1
			if got != tc.want {
				t.Fatalf("matched=%v want %v", got, tc.want)
			}
		})
	}
}

// TestPolicyEngineSupportedVersionsPredicates asserts supported_versions
// has/only predicates require ClientHelloParsed.
func TestPolicyEngineSupportedVersionsPredicates(t *testing.T) {
	parsed := true
	// TLS 1.3 client advertising only 1.3.
	conn := &ConnectionContext{
		ClientAddr:                parseIPAddr("10.0.0.1"),
		Country:                   "DE",
		ClientHelloParsed:         true,
		TLSVersion:                0x0304,
		SupportedVersions:         []uint16{0x0304},
		FilteredSupportedVersions: []uint16{0x0304},
		CipherSuites:              []uint16{0x1301},
	}
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "only13", Action: "flag", Score: 10, Match: config.PolicyMatchYAML{SupportedVersionsOnly: policyStringList{"1.3"}}},
		{Name: "has13", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{SupportedVersionsHas: policyStringList{"1.3"}}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.Evaluate(conn)
	if len(conn.PolicySignals()) != 2 {
		t.Fatalf("signals = %+v, want both predicates to match", conn.PolicySignals())
	}
	_ = parsed

	// Same connection fields but ClientHelloParsed=false: supported_versions
	// predicates must fail open. Telemetry is per-connection and
	// append-only, so the second evaluation needs a fresh conn.
	conn2 := &ConnectionContext{
		ClientAddr:        conn.ClientAddr,
		Country:           conn.Country,
		ClientHelloParsed: false,
		TLSVersion:        conn.TLSVersion,
		SupportedVersions: conn.SupportedVersions,
		CipherSuites:      conn.CipherSuites,
	}
	eng2, _ := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "only13", Action: "flag", Score: 10, Match: config.PolicyMatchYAML{SupportedVersionsOnly: policyStringList{"1.3"}}},
		{Name: "has13", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{SupportedVersionsHas: policyStringList{"1.3"}}},
	}))
	eng2.Evaluate(conn2)
	if len(conn2.PolicySignals()) != 0 {
		t.Fatalf("unparsed: signals = %+v, want none", conn2.PolicySignals())
	}
}

// TestPolicyEngineSNIAndALPN asserts SNIValid/ALPNValid gating and one
// trailing-dot stripping on SNI.
func TestPolicyEngineSNIAndALPN(t *testing.T) {
	conn := &ConnectionContext{
		ClientAddr:    parseIPAddr("10.0.0.1"),
		Country:       "DE",
		SNI:           "example.com.",
		SNIValid:      true,
		ALPNProtocols: []string{"h2"},
		ALPNValid:     true,
	}
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "sni-suffix", Action: "flag", Score: 10, Match: config.PolicyMatchYAML{SNISuffix: policyStringList{".com"}}},
		{Name: "sni-dot", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{SNI: policyStringList{"example.com"}}},
		{Name: "alpn", Action: "flag", Score: 3, Match: config.PolicyMatchYAML{ALPN: policyStringList{"h2"}}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.Evaluate(conn)
	if len(conn.PolicySignals()) != 3 {
		t.Fatalf("signals = %+v, want all three", conn.PolicySignals())
	}

	// SNIValid=false must fail open on SNI predicates but not on ALPN.
	// Telemetry is per-connection and append-only, so the second
	// evaluation needs a fresh conn.
	conn2 := &ConnectionContext{
		ClientAddr:    conn.ClientAddr,
		Country:       conn.Country,
		SNI:           conn.SNI,
		SNIValid:      false,
		ALPNProtocols: conn.ALPNProtocols,
		ALPNValid:     conn.ALPNValid,
	}
	eng2, _ := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "sni-suffix", Action: "flag", Score: 10, Match: config.PolicyMatchYAML{SNISuffix: policyStringList{".com"}}},
		{Name: "sni-exact", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{SNI: policyStringList{"example.com"}}},
		{Name: "alpn", Action: "flag", Score: 3, Match: config.PolicyMatchYAML{ALPN: policyStringList{"h2"}}},
	}))
	eng2.Evaluate(conn2)
	if len(conn2.PolicySignals()) != 1 || conn2.PolicySignals()[0].Name != "policy:alpn" {
		t.Fatalf("invalid SNI: signals = %+v, want only ALPN match", conn2.PolicySignals())
	}
}

// TestPolicyEngineCipherPredicates asserts GREASE-skipping in cipher
// predicates: GREASE-only cipher lists fail closed in only-mode.
func TestPolicyEngineCipherPredicates(t *testing.T) {
	conn := &ConnectionContext{
		ClientAddr:        parseIPAddr("10.0.0.1"),
		Country:           "DE",
		ClientHelloParsed: true,
		CipherSuites:      []uint16{0x0A0A, 0x1A1A}, // GREASE only
	}
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "has-0a0a", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{CipherSuitesHas: policyStringList{"0x0a0a"}}},
		{Name: "only-0a0a", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{CipherSuitesOnly: policyStringList{"0x0a0a"}}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.Evaluate(conn)
	if len(conn.PolicySignals()) != 0 {
		t.Fatalf("GREASE-only must match neither predicate, got %+v", conn.PolicySignals())
	}

	// GREASE is skipped per RFC 8701, so has-mode matches 0x1301 while
	// only-mode fails on the non-GREASE 0xC014 outside the target set.
	conn.CipherSuites = []uint16{0x0A0A, 0x1301, 0xC014}
	eng2, _ := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "has-1301", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{CipherSuitesHas: policyStringList{"0x1301"}}},
		{Name: "only-1301", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{CipherSuitesOnly: policyStringList{"0x1301"}}},
	}))
	// Phase 1 added zero signals (GREASE-only matched neither predicate),
	// so accumulating on the same conn is exact here.
	eng2.Evaluate(conn)
	if len(conn.PolicySignals()) != 1 || conn.PolicySignals()[0].Name != "policy:has-1301" {
		t.Fatalf("mixed GREASE+real: signals = %+v, want has-mode only", conn.PolicySignals())
	}
}

// TestPolicyEngineWeakCipher asserts the weak-cipher predicate against a
// known-weak and a known-strong suite.
func TestPolicyEngineWeakCipher(t *testing.T) {
	conn := &ConnectionContext{ClientAddr: parseIPAddr("10.0.0.1"), Country: "DE", CipherSuites: []uint16{0x000A, 0xC011}}
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "weak", Action: "flag", Score: 20, Match: config.PolicyMatchYAML{HasWeakCipher: boolPtr(true)}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.Evaluate(conn)
	if len(conn.PolicySignals()) != 1 {
		t.Fatalf("weak cipher present: signals = %+v", conn.PolicySignals())
	}

	conn2 := &ConnectionContext{ClientAddr: parseIPAddr("10.0.0.1"), Country: "DE", CipherSuites: []uint16{0x1301}}
	eng2, _ := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "weak", Action: "flag", Score: 20, Match: config.PolicyMatchYAML{HasWeakCipher: boolPtr(true)}},
	}))
	eng2.Evaluate(conn2)
	if len(conn2.PolicySignals()) != 0 {
		t.Fatalf("strong-only: signals = %+v, want none", conn2.PolicySignals())
	}
}

// TestPolicyEngineCIDR asserts IPv4 CIDR and IPv6 CIDR matching via
// netip, including unmapping of IPv4-mapped v6 addresses.
func TestPolicyEngineCIDR(t *testing.T) {
	conn := &ConnectionContext{ClientAddr: parseIPAddr("::ffff:10.1.2.3"), Country: "DE"}
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "v4", Action: "flag", Score: 10, Match: config.PolicyMatchYAML{CIDR: policyStringList{"10.0.0.0/8"}}},
		{Name: "v6", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{CIDR: policyStringList{"2001:db8::/32"}}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.Evaluate(conn)
	if len(conn.PolicySignals()) != 1 || conn.PolicySignals()[0].Name != "policy:v4" {
		t.Fatalf("mapped v4 must match the IPv4 CIDR only: %+v", conn.PolicySignals())
	}
}

// TestPolicyEngineBoolLeaves asserts the sni_present and tls_parsed leaves.
func TestPolicyEngineBoolLeaves(t *testing.T) {
	conn := &ConnectionContext{ClientAddr: parseIPAddr("10.0.0.1"), Country: "DE", SNI: "a", SNIValid: true, SNIPresent: true}
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "snip", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{SNIPresent: boolPtr(true)}},
		{Name: "tlsp", Action: "flag", Score: 5, Match: config.PolicyMatchYAML{TLSParsed: boolPtr(true)}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.Evaluate(conn)
	if len(conn.PolicySignals()) != 1 || conn.PolicySignals()[0].Name != "policy:snip" {
		t.Fatalf("signals = %+v", conn.PolicySignals())
	}
}

// TestPolicyEngineVacuousMatch asserts an empty PolicyMatchYAML compiles to
// a vacuous-true leaf that matches every connection.
func TestPolicyEngineVacuousMatch(t *testing.T) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "catchall", Action: "flag", Score: 1, Match: config.PolicyMatchYAML{}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.TLSVersion = 0
	eng.Evaluate(conn)
	if len(conn.PolicySignals()) != 1 {
		t.Fatalf("empty match must be vacuous-true: %+v", conn.PolicySignals())
	}
}

// TestPolicyEngineBypassTLS asserts BypassTLSEnforcer on a matched rule.
func TestPolicyEngineBypassTLS(t *testing.T) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "by", Action: "block", BypassTLSEnforcer: true, Match: config.PolicyMatchYAML{SNI: policyStringList{"bypass"}}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.SNI = "bypass"
	conn.SNIValid = true
	dec := eng.Evaluate(conn)
	if !dec.BypassTLS || !conn.policyBypassTLSEnforcer {
		t.Fatalf("bypass not propagated: dec=%+v conn=%+v", dec, conn)
	}
}

// TestPolicyEngineTelemetryOverflow asserts inline telemetry is exact up to
// policyMaxInlineTelemetry entries and overflow slices keep every entry
// beyond it, in order.
func TestPolicyEngineTelemetryOverflow(t *testing.T) {
	// 17 non-terminal rules: no short-circuit, every rule records.
	rules := make([]config.PolicyRuleConfig, policyMaxInlineTelemetry+1)
	for i := range rules {
		rules[i] = config.PolicyRuleConfig{
			Name:   string(rune('a' + i)),
			Action: "score",
			Score:  i + 1,
			Match:  config.PolicyMatchYAML{},
		}
	}
	eng, err := CompilePolicy(policyConfig(rules))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	eng.Evaluate(conn)
	signals := conn.PolicySignals()
	if len(signals) != policyMaxInlineTelemetry+1 {
		t.Fatalf("signals = %d, want %d", len(signals), policyMaxInlineTelemetry+1)
	}
	for i := range signals {
		if signals[i].Name != "policy:"+string(rune('a'+i)) {
			t.Fatalf("signal[%d] out of order: %+v", i, signals[i])
		}
	}

	// shadow overflow: 17 non-terminal rules under top-level shadow.
	rulesSh := make([]config.PolicyRuleConfig, policyMaxInlineTelemetry+1)
	for i := range rulesSh {
		rulesSh[i] = config.PolicyRuleConfig{
			Name:   string(rune('a' + i)),
			Action: "score",
			Score:  i + 1,
			Match:  config.PolicyMatchYAML{},
		}
	}
	engSh, err := CompilePolicy(&config.ConnectionPolicyConfig{
		Enabled:       boolPtr(true),
		Mode:          "shadow",
		DefaultAction: "pipeline",
		Rules:         rulesSh,
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	connSh := policyTestConn()
	engSh.Evaluate(connSh)
	shadows := connSh.PolicyShadows()
	if len(shadows) != policyMaxInlineTelemetry+1 {
		t.Fatalf("shadows = %d, want %d", len(shadows), policyMaxInlineTelemetry+1)
	}
	for i := range shadows {
		if shadows[i].RuleName != string(rune('a'+i)) {
			t.Fatalf("shadow[%d] out of order: %+v", i, shadows[i])
		}
	}
}

// TestPolicyEngineEpoch asserts each CompilePolicy stamps a fresh epoch and
// Evaluate propagates it to the connection.
func TestPolicyEngineEpoch(t *testing.T) {
	eng1, _ := CompilePolicy(policyConfig(nil))
	eng2, _ := CompilePolicy(policyConfig(nil))
	if eng2.epoch <= eng1.epoch {
		t.Fatalf("epochs not monotonic: %d then %d", eng1.epoch, eng2.epoch)
	}
	conn := policyTestConn()
	eng1.Evaluate(conn)
	if conn.policyEpoch != eng1.epoch {
		t.Fatalf("conn epoch = %d, want %d", conn.policyEpoch, eng1.epoch)
	}
}

// TestPolicyEngineMatchTag asserts the match tag distinguishes
// action/rule/bypass combinations and is stable.
func TestPolicyEngineMatchTag(t *testing.T) {
	a := policyMatchTag("block", "rule-a", false)
	b := policyMatchTag("block", "rule-b", false)
	c := policyMatchTag("block", "rule-a", true)
	d := policyMatchTag("tarpit", "rule-a", false)
	e := policyMatchTag("block", "rule-a", false)
	if a == b || a == c || a == d {
		t.Fatal("match tags must differ across action/rule/bypass")
	}
	if a != e {
		t.Fatal("match tags must be deterministic")
	}
}

// --- Benchmarks -------------------------------------------------------------

// BenchmarkPolicyEvaluateEnforceNonTerminal measures the hot-path cost of a
// non-terminal evaluation. <500 ns/op, 0 allocs/op.
func BenchmarkPolicyEvaluateEnforceNonTerminal(b *testing.B) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "flag-bot", Action: "flag", Score: 40, Match: config.PolicyMatchYAML{JA4Prefix: policyStringList{"t13d"}}},
	}))
	if err != nil {
		b.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.JA4 = "t13d1516h2_x_y"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn.policySignalCount = 0
		conn.policyShadowCount = 0
		eng.Evaluate(conn)
	}
}

// BenchmarkPolicyEvaluateEnforceTerminal measures the hot-path cost of a
// terminal evaluation. <500 ns/op, 0 allocs/op.
func BenchmarkPolicyEvaluateEnforceTerminal(b *testing.B) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "block-ru", Action: "block", Match: config.PolicyMatchYAML{Country: policyStringList{"RU"}}},
	}))
	if err != nil {
		b.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.Country = "RU"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		eng.Evaluate(conn)
	}
}

// TestPolicyEvaluateZeroAlloc asserts zero allocations per Evaluate call on
// the enforce non-terminal path (mirrors the alloc-budget tests).
func TestPolicyEvaluateZeroAlloc(t *testing.T) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "flag-bot", Action: "flag", Score: 40, Match: config.PolicyMatchYAML{JA4Prefix: policyStringList{"t13d"}}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	conn := policyTestConn()
	conn.JA4 = "t13d1516h2_x_y"
	n := testing.AllocsPerRun(1000, func() {
		conn.policySignalCount = 0
		conn.policyShadowCount = 0
		eng.Evaluate(conn)
	})
	if n != 0 {
		t.Fatalf("allocs per run = %v, want 0", n)
	}
}

// --- Fuzz -------------------------------------------------------------------

// FuzzPolicyEngineEvaluate feeds arbitrary YAML-shaped policy configs through
// the engine and asserts the core invariants never break and never panic.
func FuzzPolicyEngineEvaluate(f *testing.F) {
	f.Add(`
enabled: true
mode: enforce
default_action: pipeline
rules:
  - name: r1
    action: block
    match:
      country: [RU]
  - name: r2
    action: flag
    score: 50
    match:
      tls_version: [">=1.3"]
      sni_present: true
`)
	f.Add(`
mode: shadow
rules:
  - name: s
    action: tarpit
    match:
      ja4: [t13d1516h2_8daaf6152771_02713d6af862]
`)
	f.Add(`
default_action: allow
rules:
  - name: all
    action: block
    match:
      all:
        - cidr: [10.0.0.0/8]
        - not:
            sni: [example.com]
`)
	f.Add(`
rules: []
`)
	f.Fuzz(func(t *testing.T, yamlBody string) {
		cp, err := config.LoadPolicyOnlyForTest(t, yamlBody)
		if err != nil {
			return // invalid policy shapes are rejected by the config layer
		}
		eng, cerr := CompilePolicy(cp)
		if cerr != nil {
			t.Fatalf("CompilePolicy(%q): %v", yamlBody, cerr)
		}
		if eng == nil {
			return
		}
		conn := policyTestConn()
		conn.TLSVersion = 0x0303
		conn.SNI = "example.com"
		conn.SNIValid = true
		conn.ClientHelloParsed = true
		dec := eng.Evaluate(conn)

		// Invariants (see PHASE_875.md test plan).
		if dec.Shadow && conn.policyAction != "" {
			t.Fatalf("shadow must not mutate policyAction: %+v", conn)
		}
		if dec.Evaluated && !dec.Shadow && !conn.policyEvaluated {
			t.Fatalf("enforce decision must stamp policyEvaluated: %+v", conn)
		}
		if dec.IsDefault && dec.Action != eng.defaultAction {
			t.Fatalf("default action mismatch: dec=%+v engine=%q", dec, eng.defaultAction)
		}
		if !dec.Shadow && dec.Action != "pipeline" && dec.Action != "allow" {
			// block/tarpit verdicts must land on the connection.
			if conn.policyAction != dec.Action || conn.policyRuleName != dec.RuleName {
				t.Fatalf("verdict not propagated: dec=%+v conn=%+v", dec, conn)
			}
		}
	})
}

// --- Pipeline wiring --------------------------------------------------------

// newPolicyPipeline builds a Pipeline with the given ConnectionPolicy and a
// zero-dial mock Redis, synchronously (p.Sync = true).
func newPolicyPipeline(t *testing.T, cp *config.ConnectionPolicyConfig, dial int) *Pipeline {
	t.Helper()
	cfg := PipelineConfig{
		DecisionCacheMaxEntries:      1000,
		DecisionCacheAllowTTLSeconds: 1800,
		DecisionCacheBlockTTLSeconds: 30,
		ConnectionPolicy:             *cp,
	}
	p := NewPipeline(&cfg, &mockRedis{dial: dial}, nil)
	p.Sync = true
	return p
}

// TestPolicyWiringTerminalBlockUncached asserts an enforced terminal block
// short-circuits with score 100 and bypasses BOTH the queue and the cache
// (PHASE_875.md :249): the zero-alloc engine re-evaluates every connection,
// so removing the rule takes effect on the very next one.
func TestPolicyWiringTerminalBlockUncached(t *testing.T) {
	cp := policyConfig([]config.PolicyRuleConfig{
		{Name: "block-ru", Action: "block", Match: config.PolicyMatchYAML{Country: policyStringList{"RU"}}},
	})
	p := newPolicyPipeline(t, cp, 0)

	conn := policyTestConn()
	conn.Country = "RU"
	conn.JA4 = "policyblock123" // not in whitelist/blacklist maps
	res := p.Process(context.Background(), conn)
	if res.Action != "block" || res.BypassReason != "policy:block-ru" || res.Score != 100 || res.Bypassed {
		t.Fatalf("result = %+v", res)
	}
	key := decisionCacheKey(conn.ClientIP, conn.JA4)
	key.Tag = conn.policyMatchTag
	if _, ok := p.cache.Get(key); ok {
		t.Fatal("terminal block must bypass the cache (PHASE_875.md :249)")
	}
	p.cache.mu.RLock()
	n := len(p.cache.data)
	p.cache.mu.RUnlock()
	if n != 0 {
		t.Fatalf("terminal block must not write any cache entry, got %d", n)
	}
}

// TestPolicyWiringTerminalTarpitUncached asserts an enforced terminal tarpit
// behaves identically to block: immediate verdict, no cache write.
func TestPolicyWiringTerminalTarpitUncached(t *testing.T) {
	cp := policyConfig([]config.PolicyRuleConfig{
		{Name: "tarpit-bot", Action: "tarpit", Match: config.PolicyMatchYAML{JA4Prefix: policyStringList{"t13d"}}},
	})
	p := newPolicyPipeline(t, cp, 0)

	conn := policyTestConn()
	conn.JA4 = "t13dtarpit123" // matches JA4Prefix "t13d"
	res := p.Process(context.Background(), conn)
	if res.Action != "tarpit" || res.BypassReason != "policy:tarpit-bot" || res.Score != 100 || res.Bypassed {
		t.Fatalf("result = %+v", res)
	}
	key := decisionCacheKey(conn.ClientIP, conn.JA4)
	key.Tag = conn.policyMatchTag
	if _, ok := p.cache.Get(key); ok {
		t.Fatal("terminal tarpit must bypass the cache (PHASE_875.md :249)")
	}
	p.cache.mu.RLock()
	n := len(p.cache.data)
	p.cache.mu.RUnlock()
	if n != 0 {
		t.Fatalf("terminal tarpit must not write any cache entry, got %d", n)
	}
}

// TestPolicyWiringAllowFastPathUncached asserts an enforced allow verdict
// takes the fast path: Bypassed=true, uncached, Score unset (PHASE_875.md
// :265-267 — the fast path carries only Action, Bypassed, BypassReason).
func TestPolicyWiringAllowFastPathUncached(t *testing.T) {
	cp := policyConfig([]config.PolicyRuleConfig{
		{Name: "allow-trusted", Action: "allow", Match: config.PolicyMatchYAML{CIDR: policyStringList{"10.0.0.0/8"}}},
	})
	p := newPolicyPipeline(t, cp, 0)

	conn := policyTestConn()
	conn.JA4 = "allowme123"
	res := p.Process(context.Background(), conn)
	if res.Action != "allow" || res.BypassReason != "policy:allow-trusted" || !res.Bypassed || res.Score != 0 {
		t.Fatalf("result = %+v", res)
	}
	key := decisionCacheKey(conn.ClientAddr.String(), conn.JA4)
	if _, ok := p.cache.Get(key); ok {
		t.Fatal("allow fast path must not cache")
	}
}

// TestPolicyWiringDefaultAllowUncached asserts default_action: allow with no
// matching rule uses the fast path with policy:default_allow.
func TestPolicyWiringDefaultAllowUncached(t *testing.T) {
	cp := policyConfig(nil)
	cp.DefaultAction = "allow"
	p := newPolicyPipeline(t, cp, 0)

	conn := policyTestConn()
	conn.JA4 = "defallow123"
	res := p.Process(context.Background(), conn)
	if res.Action != "allow" || res.BypassReason != "policy:default_allow" || !res.Bypassed || res.Score != 0 {
		t.Fatalf("result = %+v", res)
	}
	key := decisionCacheKey(conn.ClientAddr.String(), conn.JA4)
	if _, ok := p.cache.Get(key); ok {
		t.Fatal("default-allow fast path must not cache")
	}
}

// TestPolicyWiringShadowNoAction asserts shadow mode never produces a
// pipeline action: at dial 0 the connection proceeds through the pipeline.
func TestPolicyWiringShadowNoAction(t *testing.T) {
	cp := &config.ConnectionPolicyConfig{
		Enabled:       boolPtr(true),
		Mode:          "shadow",
		DefaultAction: "block",
		Rules: []config.PolicyRuleConfig{
			{Name: "shadow-block", Action: "block", Match: config.PolicyMatchYAML{Country: policyStringList{"RU"}}},
		},
	}
	p := newPolicyPipeline(t, cp, 0)

	conn := policyTestConn()
	conn.Country = "RU"
	conn.JA4 = "shadoweval"
	res := p.Process(context.Background(), conn)
	if res.Action == "block" {
		t.Fatalf("shadow mode must not block: %+v", res)
	}
	if conn.policyAction != "" || conn.policyEvaluated != true {
		t.Fatalf("shadow verdict fields: %+v", conn)
	}
}

// TestPolicyWiringBypassTLSEnforcer asserts a policy rule with
// bypass_tls_enforcer lets a TLS 1.0 connection through without the enforcer's
// hard block. Phase 875c: SSLv3 is dropped unconditionally at Step 5a BEFORE
// policy evaluation (PHASE_875.md :243-246), so the bypass case uses a
// TLS 1.0 + BlockTLS10 enforcer violation — bypass_tls_enforcer gates only
// Step 5c (:254). The third case pins the SSLv3 ordering: even a bypass rule
// cannot save an SSLv3 connection.
func TestPolicyWiringBypassTLSEnforcer(t *testing.T) {
	cp := policyConfig([]config.PolicyRuleConfig{
		{Name: "by", Action: "allow", BypassTLSEnforcer: true, Match: config.PolicyMatchYAML{SNI: policyStringList{"bypass"}}},
	})
	p := newPolicyPipeline(t, cp, 0)
	p.cfg.TLSVersionBypassEnabled = true
	p.cfg.BlockTLS10 = true
	p.tlsEnforcer = NewTLSEnforcer(buildTLSEnforcerConfig(p.cfg), p.log)
	p.snapshot.Store(p.newSnapshotLocked(p.cfg))

	conn := policyTestConn()
	conn.SNI = "bypass"
	conn.SNIValid = true
	conn.JA4 = "bybypass"
	conn.TLSVersion = 0x0301 // TLS 1.0: enforcer hard block without bypass
	res := p.Process(context.Background(), conn)
	if res.Action == "block" {
		t.Fatalf("bypass_tls_enforcer must skip the enforcer: %+v", res)
	}

	// Control: same connection without the bypass rule blocks at Step 5c.
	cp2 := policyConfig(nil)
	p2 := newPolicyPipeline(t, cp2, 0)
	p2.cfg.TLSVersionBypassEnabled = true
	p2.cfg.BlockTLS10 = true
	p2.tlsEnforcer = NewTLSEnforcer(buildTLSEnforcerConfig(p2.cfg), p2.log)
	p2.snapshot.Store(p2.newSnapshotLocked(p2.cfg))
	conn2 := policyTestConn()
	conn2.SNI = "bypass"
	conn2.SNIValid = true
	conn2.JA4 = "nobypass"
	conn2.TLSVersion = 0x0301
	res2 := p2.Process(context.Background(), conn2)
	if res2.Action != "block" || res2.BypassReason != "tls_enforcement" {
		t.Fatalf("control: TLS 1.0 must hard-block, got %+v", res2)
	}

	// SSLv3 ordering: the bypass rule matches, but Step 5a drops SSLv3 first.
	conn3 := policyTestConn()
	conn3.SNI = "bypass"
	conn3.SNIValid = true
	conn3.JA4 = "sslv3bypass"
	conn3.TLSVersion = 0x0300
	res3 := p.Process(context.Background(), conn3)
	if res3.Action != "block" || res3.BypassReason != "sslv3" {
		t.Fatalf("SSLv3 must hard-block at Step 5a despite bypass_tls_enforcer, got %+v", res3)
	}
}

// TestPolicyWiringNonTerminalFoldIn asserts non-terminal flag/score rules
// fold their signal into the score without changing the action at dial 0.
func TestPolicyWiringNonTerminalFoldIn(t *testing.T) {
	cp := policyConfig([]config.PolicyRuleConfig{
		{Name: "flag-bot", Action: "flag", Score: 40, Match: config.PolicyMatchYAML{JA4Prefix: policyStringList{"t13d"}}},
	})
	p := newPolicyPipeline(t, cp, 0)

	conn := policyTestConn()
	conn.JA4 = "t13dfold123" // matches JA4Prefix "t13d"; TLSVersion=0 adds
	// mismatch noise but does not block at dial 0.
	res := p.Process(context.Background(), conn)
	if res.Action != "allow" {
		t.Fatalf("dial 0 must allow: %+v", res)
	}
	found := false
	for _, s := range res.Signals {
		if s.Name == "policy:flag-bot" {
			found = true
			if s.Score != 40 || s.Reason == "" {
				t.Fatalf("policy signal = %+v", s)
			}
		}
	}
	if !found {
		t.Fatalf("policy signal folded into score: %+v", res.Signals)
	}
}

// TestPolicyWiringCompileFailOpen asserts an engine that fails to compile
// (hand-built impossible config) disables the policy with the pipeline still
// functional.
func TestPolicyWiringCompileFailOpen(t *testing.T) {
	// Enabled: false compiles to a nil engine (CompilePolicy returns
	// (nil, nil)) — the same shape the fail-open WARN path produces on a
	// compile error. The pipeline must stay fully functional.
	p := newPolicyPipeline(t, &config.ConnectionPolicyConfig{Enabled: boolPtr(false)}, 0)
	if p.policyEngine != nil {
		t.Fatal("Enabled=false must not build an engine")
	}
	conn := policyTestConn()
	conn.JA4 = "failopen"
	res := p.Process(context.Background(), conn)
	if res == nil {
		t.Fatal("nil result")
	}
}

// TestPolicyWiringRace runs concurrent evaluations under -race to prove the
// engine is lock-free safe and the pipeline wiring does not race.
func TestPolicyWiringRace(t *testing.T) {
	eng, err := CompilePolicy(policyConfig([]config.PolicyRuleConfig{
		{Name: "flag-a", Action: "flag", Score: 10, Match: config.PolicyMatchYAML{SNI: policyStringList{"a"}}},
		{Name: "block-b", Action: "block", Match: config.PolicyMatchYAML{Country: policyStringList{"RU"}}},
	}))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			conn := policyTestConn()
			if id%2 == 0 {
				conn.SNI = "a"
			} else {
				conn.Country = "RU"
			}
			dec := eng.Evaluate(conn)
			if dec.Evaluated != true && dec.Action != "pipeline" {
				t.Errorf("inconsistent decision: %+v", dec)
			}
		}(i)
	}
	wg.Wait()
}
