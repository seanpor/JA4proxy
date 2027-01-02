package security

import (
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/seanpor/ja4proxy/internal/config"
	ja4tls "github.com/seanpor/ja4proxy/internal/tls"
)

// ---------------------------------------------------------------------------
// Phase 875b: declarative connection policy engine.
//
// The engine compiles a validated config.ConnectionPolicyConfig into a
// zero-allocation evaluator. CompilePolicy runs once per config load/reload;
// Evaluate runs per connection on the hot path and must not allocate once
// more than the inline telemetry capacity (16 matches / 16 shadow records;
// beyond that it spills into lazily allocated overflow slices).
//
// Semantics (PHASE_875.md :176-187, :195-213):
//
//   - Rules evaluate top to bottom; the first matching ENFORCED rule with a
//     terminal action (allow/pipeline/block/tarpit) stops evaluation.
//   - flag/score are non-terminal: they append a RiskSignal and continue.
//   - top-level mode: shadow short-circuits at the first matching terminal
//     rule as a counterfactual and never mutates live verdict state.
//   - per-rule mode: shadow under enforce records telemetry and continues,
//     mutating neither policy signals nor the live verdict.
//   - When no enforced terminal rule matched, default_action applies.
// ---------------------------------------------------------------------------

// PolicyDecision is the verdict produced by evaluating the connection policy
// for one connection. Action is the policy action that applies: the matched
// enforced terminal rule's action, or default_action when IsDefault is true.
// RuleName is the matched rule's name ("" for the default). Shadow reports a
// counterfactual-only evaluation (top-level mode: shadow) whose Action must
// not change the live verdict. BypassTLS mirrors bypass_tls_enforcer.
type PolicyDecision struct {
	// Evaluated is true when the engine actually ran.
	Evaluated bool
	// Action is the applicable policy action ("pipeline", "allow", "block",
	// "tarpit", "flag", "score"). For an enforced evaluation it is the matched
	// terminal rule's action or the default action; for a shadow evaluation it
	// is the counterfactual verdict.
	Action string
	// RuleName is the matched enforced terminal rule's name, or "" when the
	// default action applies.
	RuleName string
	// IsDefault is true when no enforced terminal rule matched and the
	// default action applies.
	IsDefault bool
	// Shadow is true when the whole evaluation is counterfactual (top-level
	// mode: shadow); the live verdict is unaffected.
	Shadow bool
	// Terminal is true when a terminal rule matched (enforced, or counterfactual
	// in shadow mode).
	Terminal bool
	// BypassTLS is true when the matched rule carries bypass_tls_enforcer.
	BypassTLS bool
}

// PolicyShadowRecord is one shadow-mode telemetry entry: a rule that matched
// without affecting the live verdict.
type PolicyShadowRecord struct {
	// RuleName is the matched rule's name.
	RuleName string
	// Action is the rule's configured action.
	Action string
	// Score is the rule's configured score (non-zero for action score).
	Score int
	// Terminal is true when the rule's action is terminal.
	Terminal bool
}

// policyMaxInlineTelemetry is the number of policy signals / shadow records
// stored inline in ConnectionContext before spilling to an overflow slice.
// Sixteen covers any realistic rule set's enforced matches on the common path.
const policyMaxInlineTelemetry = 16

var policyEpochCounter atomic.Uint64

// nextPolicyEpoch returns a monotonically increasing epoch id, one per
// CompilePolicy call. 875c uses it to fence stale cached decisions.
func nextPolicyEpoch() uint64 {
	return policyEpochCounter.Add(1)
}

// policyRule is one compiled rule.
type policyRule struct {
	name     string
	action   string // canonical: allow | pipeline | block | tarpit | flag | score
	score    int
	terminal bool
	bypass   bool
	shadow   bool   // per-rule mode: shadow (normalized from config)
	signal   string // precomputed "policy:"+name signal name
	reason   string // precomputed human-readable reason
	match    policyMatchNode
}

// policyVersionMatch is one compiled version comparator ("<=1.2", ">=1.3", ...).
type policyVersionMatch struct {
	op   byte // '<', '=' or '>' — the operator character
	le   bool // true for <= and >= (vs < and >)
	rank int  // target rank 1..5 (0 impossible; validated at config layer)
}

// policyPredKind discriminates compiled predicates.
type policyPredKind int

const (
	predTLSParsed policyPredKind = iota
	predTLSVersion
	predLegacyTLSVersion
	predSupportedVersionsHas
	predSupportedVersionsOnly
	predHasWeakCipher
	predCipherSuitesHas
	predCipherSuitesOnly
	predSNIPresent
	predSNI
	predSNISuffix
	predALPN
	predJA4
	predJA4Prefix
	predCIDR
	predCountryKnown
	predCountry
)

// policyCompiledPred is one compiled predicate. Fields are populated according
// to kind; every target string is pre-folded at compile time so evaluation
// never allocates.
type policyCompiledPred struct {
	kind    policyPredKind
	want    bool                 // bool predicates (tls_parsed, sni_present, has_weak_cipher, country_known)
	vers    []policyVersionMatch // any-of comparator list (tls_version, legacy_tls_version)
	vbits   uint16               // rank membership bitmask (supported_versions_*)
	only13  bool                 // supported_versions_only with target set == {1.3}
	strs    []string             // any-of target list, pre-folded (sni, sni_suffix, alpn, ja4, ja4_prefix, country)
	cids    []netip.Prefix       // cidr targets
	ciphers map[uint16]bool      // cipher_suites_has / cipher_suites_only targets
}

// nodeLeaf/all/any/not discriminate compiled match nodes. Sibling keys inside
// one match map are AND-ed into the node's preds; combinators hold child nodes.
type nodeKind int

const (
	nodeLeaf nodeKind = iota
	nodeAll
	nodeAny
	nodeNot
)

// policyMatchNode is one node of the compiled predicate AST.
type policyMatchNode struct {
	kind       nodeKind
	preds      []policyCompiledPred // leaf: AND-ed predicates
	children   []policyMatchNode    // all/any: child nodes
	child      *policyMatchNode     // not: the negated node
	hasCountry bool                 // not-node: child subtree contains a country predicate
}

// PolicyEngine is the compiled connection policy. It is immutable after
// CompilePolicy and safe for concurrent Evaluate calls (no locks, no shared
// mutable state).
type PolicyEngine struct {
	rules               []policyRule
	defaultAction       string
	topShadow           bool
	allowUnknownCountry bool
	epoch               uint64
}

// CompilePolicy compiles a validated connection policy configuration into a
// PolicyEngine. A nil or disabled config yields (nil, nil) — the pipeline
// treats a nil engine as "no policy". Errors are defensive only: the config
// layer (validateConnectionPolicy) already rejects every shape that can fail
// here.
func CompilePolicy(cp *config.ConnectionPolicyConfig) (*PolicyEngine, error) {
	if cp == nil || (cp.Enabled != nil && !*cp.Enabled) {
		return nil, nil
	}

	e := &PolicyEngine{
		allowUnknownCountry: cp.AllowUnknownCountry,
		epoch:               nextPolicyEpoch(),
	}

	// Mode and default action are normalized by config.Load/Validate
	// (normalizeConnectionPolicy), so invalid values never reach here; the
	// defensive fallbacks below keep a hand-built config safe (fail-open).
	switch cp.Mode {
	case "shadow":
		e.topShadow = true
	case "enforce", "":
		e.topShadow = false
	default:
		e.topShadow = false // unknown mode: treat as enforce (normalized away)
	}
	switch cp.DefaultAction {
	case "allow", "block", "tarpit":
		e.defaultAction = cp.DefaultAction
	case "pipeline", "":
		e.defaultAction = "pipeline"
	default:
		e.defaultAction = "pipeline"
	}

	for i := range cp.Rules {
		rc := &cp.Rules[i]
		if rc.Enabled != nil && !*rc.Enabled {
			continue // disabled rules are dropped at compile time
		}
		r := policyRule{
			name:     rc.Name,
			action:   rc.Action,
			score:    rc.Score,
			terminal: policyActionTerminal(rc.Action),
			bypass:   rc.BypassTLSEnforcer,
			shadow:   rc.Mode == "shadow",
			signal:   "policy:" + rc.Name,
			reason:   fmt.Sprintf("connection policy rule %q matched", rc.Name),
		}
		r.match = compilePolicyMatch(&rc.Match, e.allowUnknownCountry)
		e.rules = append(e.rules, r)
	}

	return e, nil
}

// policyActionTerminal reports whether the action stops rule evaluation on a
// match (PHASE_875.md :176-180).
func policyActionTerminal(action string) bool {
	switch action {
	case "allow", "pipeline", "block", "tarpit":
		return true
	default:
		return false // flag, score
	}
}

// compilePolicyMatch compiles one match map into a node. Sibling leaf
// predicates and any/all/not combinators on the same match map are ALL
// preserved and AND-ed together (JA4PROXY-2027-0146 / [TLS-03]).
func compilePolicyMatch(m *config.PolicyMatchYAML, allowUnknownCountry bool) policyMatchNode {
	var preds []policyCompiledPred
	compilePolicyLeafPreds(m, &preds)

	combCount := 0
	if m.All != nil {
		combCount++
	}
	if m.Any != nil {
		combCount++
	}
	if m.Not != nil {
		combCount++
	}

	if combCount == 0 {
		return policyMatchNode{kind: nodeLeaf, preds: preds}
	}

	if combCount == 1 && len(preds) == 0 {
		switch {
		case m.All != nil:
			children := make([]policyMatchNode, 0, len(m.All))
			for i := range m.All {
				children = append(children, compilePolicyMatch(&m.All[i], allowUnknownCountry))
			}
			return policyMatchNode{kind: nodeAll, children: children}
		case m.Any != nil:
			children := make([]policyMatchNode, 0, len(m.Any))
			for i := range m.Any {
				children = append(children, compilePolicyMatch(&m.Any[i], allowUnknownCountry))
			}
			return policyMatchNode{kind: nodeAny, children: children}
		default: // m.Not != nil
			c := compilePolicyMatch(m.Not, allowUnknownCountry)
			return policyMatchNode{kind: nodeNot, child: &c, hasCountry: nodeContainsCountry(&c)}
		}
	}

	// Multiple combinators and/or sibling leaf predicates: wrap all in an AND parent.
	parent := policyMatchNode{kind: nodeAll}
	if len(preds) > 0 {
		parent.children = append(parent.children, policyMatchNode{kind: nodeLeaf, preds: preds})
	}
	if m.All != nil {
		for i := range m.All {
			parent.children = append(parent.children, compilePolicyMatch(&m.All[i], allowUnknownCountry))
		}
	}
	if m.Any != nil {
		anyChildren := make([]policyMatchNode, 0, len(m.Any))
		for i := range m.Any {
			anyChildren = append(anyChildren, compilePolicyMatch(&m.Any[i], allowUnknownCountry))
		}
		parent.children = append(parent.children, policyMatchNode{kind: nodeAny, children: anyChildren})
	}
	if m.Not != nil {
		c := compilePolicyMatch(m.Not, allowUnknownCountry)
		parent.children = append(parent.children, policyMatchNode{kind: nodeNot, child: &c, hasCountry: nodeContainsCountry(&c)})
	}
	return parent
}

// nodeContainsCountry reports whether the node's subtree contains a country
// predicate (for the allow_unknown_country negation special case).
func nodeContainsCountry(n *policyMatchNode) bool {
	for i := range n.preds {
		// Only predCountry counts: country_known is a plain factual bool
		// predicate (the operator opted into it explicitly), so the
		// allow_unknown_country negation special case must not fire on it.
		if n.preds[i].kind == predCountry {
			return true
		}
	}
	switch n.kind {
	case nodeAll, nodeAny:
		for i := range n.children {
			if nodeContainsCountry(&n.children[i]) {
				return true
			}
		}
	case nodeNot:
		return nodeContainsCountry(n.child)
	case nodeLeaf:
	}
	return false
}

// compilePolicyLeafPreds appends the compiled predicates for the sibling keys
// present in one match map (AND-ed).
func compilePolicyLeafPreds(m *config.PolicyMatchYAML, out *[]policyCompiledPred) {
	if m.TLSParsed != nil {
		*out = append(*out, policyCompiledPred{kind: predTLSParsed, want: *m.TLSParsed})
	}
	if len(m.TLSVersion) > 0 {
		*out = append(*out, policyCompiledPred{
			kind: predTLSVersion,
			vers: compileVersionComparators(m.TLSVersion),
		})
	}
	if len(m.LegacyTLSVersion) > 0 {
		*out = append(*out, policyCompiledPred{
			kind: predLegacyTLSVersion,
			vers: compileVersionComparators(m.LegacyTLSVersion),
		})
	}
	if len(m.SupportedVersionsHas) > 0 {
		*out = append(*out, policyCompiledPred{
			kind:  predSupportedVersionsHas,
			vbits: versionRankBits(m.SupportedVersionsHas),
		})
	}
	if len(m.SupportedVersionsOnly) > 0 {
		vbits := versionRankBits(m.SupportedVersionsOnly)
		*out = append(*out, policyCompiledPred{
			kind:   predSupportedVersionsOnly,
			vbits:  vbits,
			only13: popcount64(uint64(vbits)) == 1 && vbits&(1<<5) != 0,
		})
	}
	if m.HasWeakCipher != nil {
		*out = append(*out, policyCompiledPred{kind: predHasWeakCipher, want: *m.HasWeakCipher})
	}
	if len(m.CipherSuitesHas) > 0 {
		*out = append(*out, policyCompiledPred{kind: predCipherSuitesHas, ciphers: compileCipherSet(m.CipherSuitesHas)})
	}
	if len(m.CipherSuitesOnly) > 0 {
		*out = append(*out, policyCompiledPred{kind: predCipherSuitesOnly, ciphers: compileCipherSet(m.CipherSuitesOnly)})
	}
	if m.SNIPresent != nil {
		*out = append(*out, policyCompiledPred{kind: predSNIPresent, want: *m.SNIPresent})
	}
	if len(m.SNI) > 0 {
		*out = append(*out, policyCompiledPred{kind: predSNI, strs: foldLowerAll(m.SNI)})
	}
	if len(m.SNISuffix) > 0 {
		*out = append(*out, policyCompiledPred{kind: predSNISuffix, strs: foldLowerAll(stripDotPrefixAll(m.SNISuffix))})
	}
	if len(m.ALPN) > 0 {
		*out = append(*out, policyCompiledPred{kind: predALPN, strs: foldLowerAll(m.ALPN)})
	}
	if len(m.JA4) > 0 {
		*out = append(*out, policyCompiledPred{kind: predJA4, strs: append([]string(nil), m.JA4...)})
	}
	if len(m.JA4Prefix) > 0 {
		*out = append(*out, policyCompiledPred{kind: predJA4Prefix, strs: append([]string(nil), m.JA4Prefix...)})
	}
	if len(m.CIDR) > 0 {
		*out = append(*out, policyCompiledPred{kind: predCIDR, cids: compileCIDRs(m.CIDR)})
	}
	if m.CountryKnown != nil {
		*out = append(*out, policyCompiledPred{kind: predCountryKnown, want: *m.CountryKnown})
	}
	if len(m.Country) > 0 {
		*out = append(*out, policyCompiledPred{kind: predCountry, strs: foldUpperAll(m.Country)})
	}
}

// ---------------------------------------------------------------------------
// Compile-time helpers. The config layer has validated every entry's shape,
// so no error paths are needed here; allocations are compile-time only.
// ---------------------------------------------------------------------------

// foldLower returns the ASCII-lowercased form of s. Explicit 'A'-'Z' folding:
// `c | 0x20` would corrupt '_' (0x5F → 0x7F) and other punctuation. Used at
// compile time only — the allocation is off the hot path.
func foldLower(s string) string {
	upper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			upper = true
			break
		}
	}
	if !upper {
		return s
	}
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// foldUpper is foldLower's mirror, for country targets.
func foldUpper(s string) string {
	lower := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'a' && s[i] <= 'z' {
			lower = true
			break
		}
	}
	if !lower {
		return s
	}
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}

func foldLowerAll(in []string) []string {
	out := make([]string, len(in))
	for i := range in {
		out[i] = foldLower(in[i])
	}
	return out
}

func foldUpperAll(in []string) []string {
	out := make([]string, len(in))
	for i := range in {
		out[i] = foldUpper(in[i])
	}
	return out
}

// stripDotPrefixAll strips a leading '.' from each sni_suffix target.
func stripDotPrefixAll(in []string) []string {
	out := make([]string, len(in))
	for i := range in {
		if len(in[i]) > 0 && in[i][0] == '.' {
			out[i] = in[i][1:]
			continue
		}
		out[i] = in[i]
	}
	return out
}

// policyVersionRank maps a canonical version name onto the same rank scale as
// tls.VersionRank (ssl3=1, 1.0=2, 1.1=3, 1.2=4, 1.3=5); 0 for anything else
// (validated away by policyVersionComparatorPattern / policyVersionNames).
func policyVersionRank(name string) int {
	switch name {
	case "ssl3":
		return 1
	case "1.0":
		return 2
	case "1.1":
		return 3
	case "1.2":
		return 4
	case "1.3":
		return 5
	default:
		return 0
	}
}

// compileVersionComparators pre-parses "<=1.2"-style entries into operator +
// rank pairs. Entries are validated against
// policyVersionComparatorPattern, so v[0] is one of '<', '=', '>' and the
// version name starts at v[1] (1-char ops "=,<,>") or v[2] (2-char ops
// "<=,>="). The empty-string guard is defensive only — the config layer
// rejects it — but the engine must not panic on a hand-built config or a
// fuzz target that bypasses validation.
func compileVersionComparators(in []string) []policyVersionMatch {
	out := make([]policyVersionMatch, 0, len(in))
	for _, v := range in {
		if len(v) == 0 {
			continue
		}
		m := policyVersionMatch{op: v[0]}
		if len(v) > 2 && v[1] == '=' {
			m.le = true // "<=" or ">="
			m.rank = policyVersionRank(v[2:])
		} else {
			m.rank = policyVersionRank(v[1:])
		}
		out = append(out, m)
	}
	return out
}

// versionRankBits builds the rank membership bitmask for
// supported_versions_has / supported_versions_only entries (bare version
// names, no comparator). Ranks are 1..5, so the mask fits in a uint16.
func versionRankBits(in []string) uint16 {
	var bits uint16
	for _, v := range in {
		if r := policyVersionRank(v); r > 0 {
			bits |= 1 << uint(r)
		}
	}
	return bits
}

// compileCipherSet parses validated ^0x[0-9a-fA-F]{4}$ entries into a
// membership set.
func compileCipherSet(in []string) map[uint16]bool {
	m := make(map[uint16]bool, len(in))
	for _, v := range in {
		m[parseCipherHex(v)] = true
	}
	return m
}

// parseCipherHex parses a validated ^0x[0-9a-fA-F]{4}$ entry.
func parseCipherHex(v string) uint16 {
	var out uint16
	for i := 2; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			out = out<<4 | uint16(c-'0')
		case c >= 'a' && c <= 'f':
			out = out<<4 | uint16(c-'a'+10)
		default: // 'A'..'F' — the pattern excludes everything else
			out = out<<4 | uint16(c-'A'+10)
		}
	}
	return out
}

// compileCIDRs parses validated CIDR / bare-address entries. Bare addresses
// become /32 (v4) or /128 (v6) host prefixes; v4-mapped v6 forms were
// rejected at config (loader.go policy validation).
func compileCIDRs(in []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, v := range in {
		if p, err := netip.ParsePrefix(v); err == nil {
			out = append(out, p)
			continue
		}
		if a, err := netip.ParseAddr(v); err == nil {
			bits := 128
			if a.Is4() {
				bits = 32
			}
			out = append(out, netip.PrefixFrom(a, bits))
		}
	}
	return out
}

// popcount64 counts the set bits of v (Kernighan; zero deps, zero allocs).
func popcount64(v uint64) int {
	n := 0
	for v != 0 {
		v &= v - 1
		n++
	}
	return n
}

// ---------------------------------------------------------------------------
// Evaluation — hot path, zero allocations up to the inline telemetry cap.
// ---------------------------------------------------------------------------

// Evaluate runs the compiled policy against conn, mutating conn's policy
// fields directly and returning the verdict. It allocates only when telemetry
// overflows the inline capacity (16 signals / 16 shadow records). Safe for
// concurrent use: the engine is immutable and conn is per-connection.
func (e *PolicyEngine) Evaluate(conn *ConnectionContext) PolicyDecision {
	if e == nil || conn == nil {
		return PolicyDecision{Action: "pipeline"}
	}
	if e.topShadow {
		return e.evaluateShadow(conn)
	}
	return e.evaluateEnforce(conn)
}

// evaluateShadow runs the counterfactual path (top-level mode: shadow): every
// matching rule is recorded as shadow telemetry, evaluation short-circuits at
// the first matching terminal rule, and no live verdict field is mutated —
// policyAction stays "" so the pipeline cannot accidentally act on the
// counterfactual verdict.
func (e *PolicyEngine) evaluateShadow(conn *ConnectionContext) PolicyDecision {
	dec := PolicyDecision{Evaluated: true, Shadow: true, Action: e.defaultAction, IsDefault: true}
	for i := range e.rules {
		r := &e.rules[i]
		if !matchPolicyNode(&r.match, conn, e.allowUnknownCountry) {
			continue
		}
		conn.addPolicyShadow(PolicyShadowRecord{RuleName: r.name, Action: r.action, Score: r.score, Terminal: r.terminal})
		if r.terminal {
			dec.RuleName = r.name
			dec.Action = r.action
			dec.IsDefault = false
			dec.Terminal = true
			dec.BypassTLS = r.bypass
			break // counterfactual short-circuit at the first terminal match
		}
	}
	conn.policyEvaluated = true
	conn.policyEpoch = e.epoch
	conn.policyMatchTag = policyMatchTag(dec.Action, dec.RuleName, dec.BypassTLS)
	return dec
}

// evaluateEnforce runs the enforce path: the first matching enforced terminal
// rule wins and stops evaluation; flag/score matches append a risk signal and
// continue; per-rule shadow matches record telemetry only and never mutate
// the live verdict.
func (e *PolicyEngine) evaluateEnforce(conn *ConnectionContext) PolicyDecision {
	dec := PolicyDecision{Evaluated: true, Action: e.defaultAction, IsDefault: true}

	for i := range e.rules {
		r := &e.rules[i]
		if !matchPolicyNode(&r.match, conn, e.allowUnknownCountry) {
			continue
		}
		if r.shadow {
			// Per-rule shadow under enforce: telemetry only (PHASE_875.md :187).
			conn.addPolicyShadow(PolicyShadowRecord{RuleName: r.name, Action: r.action, Score: r.score, Terminal: r.terminal})
			continue
		}
		if r.terminal {
			dec.Action = r.action
			dec.RuleName = r.name
			dec.IsDefault = false
			dec.Terminal = true
			dec.BypassTLS = r.bypass
			conn.policyEvaluated = true
			conn.policyAction = r.action
			conn.policyRuleName = r.name
			conn.policyBypassTLSEnforcer = r.bypass
			conn.policyEpoch = e.epoch
			conn.policyMatchTag = policyMatchTag(r.action, r.name, r.bypass)
			return dec
		}
		// flag / score: non-terminal — append the risk signal and continue.
		conn.addPolicySignal(RiskSignal{Name: r.signal, Score: r.score, Reason: r.reason, Weight: 1.0})
	}

	// No enforced terminal rule matched: default_action applies.
	conn.policyEvaluated = true
	conn.policyAction = e.defaultAction
	conn.policyRuleName = ""
	conn.policyBypassTLSEnforcer = false
	conn.policyEpoch = e.epoch
	conn.policyMatchTag = policyMatchTag(e.defaultAction, "", false)
	return dec
}

// ---------------------------------------------------------------------------
// Conn policy telemetry (mutated by Evaluate; same package).
// ---------------------------------------------------------------------------

// addPolicySignal appends one policy risk signal to the connection. Zero
// allocations while the count is within the inline capacity; beyond that it
// spills into a lazily allocated overflow slice (never drops an entry).
func (c *ConnectionContext) addPolicySignal(s RiskSignal) {
	if c.policySignalCount < policyMaxInlineTelemetry {
		c.policySignalsInline[c.policySignalCount] = s
		c.policySignalCount++
		return
	}
	if c.policySignalsOverflow == nil {
		c.policySignalsOverflow = make([]RiskSignal, 0, policyMaxInlineTelemetry)
	}
	c.policySignalsOverflow = append(c.policySignalsOverflow, s)
	c.policySignalCount++
}

// addPolicyShadow appends one shadow-mode telemetry record (same overflow
// discipline as addPolicySignal).
func (c *ConnectionContext) addPolicyShadow(s PolicyShadowRecord) {
	if c.policyShadowCount < policyMaxInlineTelemetry {
		c.policyShadowsInline[c.policyShadowCount] = s
		c.policyShadowCount++
		return
	}
	if c.policyShadowsOverflow == nil {
		c.policyShadowsOverflow = make([]PolicyShadowRecord, 0, policyMaxInlineTelemetry)
	}
	c.policyShadowsOverflow = append(c.policyShadowsOverflow, s)
	c.policyShadowCount++
}

// PolicySignals returns the policy-emitted risk signals for folding into the
// scorer. Zero-alloc on the common path (slices the inline array); beyond the
// inline capacity it concatenates the overflow slice.
func (c *ConnectionContext) PolicySignals() []RiskSignal {
	n := c.policySignalCount
	if n <= policyMaxInlineTelemetry {
		return c.policySignalsInline[:n]
	}
	out := make([]RiskSignal, 0, n)
	out = append(out, c.policySignalsInline[:]...)
	out = append(out, c.policySignalsOverflow...)
	return out
}

// PolicyShadows returns the shadow-mode telemetry records (same discipline as
// PolicySignals).
func (c *ConnectionContext) PolicyShadows() []PolicyShadowRecord {
	n := c.policyShadowCount
	if n <= policyMaxInlineTelemetry {
		return c.policyShadowsInline[:n]
	}
	out := make([]PolicyShadowRecord, 0, n)
	out = append(out, c.policyShadowsInline[:]...)
	out = append(out, c.policyShadowsOverflow...)
	return out
}

// ---------------------------------------------------------------------------
// Predicate evaluation — zero allocations.
// ---------------------------------------------------------------------------

// matchPolicyNode evaluates one compiled match node against conn. Sibling
// predicates within a leaf are AND-ed; all/any recurse; not negates.
func matchPolicyNode(n *policyMatchNode, conn *ConnectionContext, allowUnknownCountry bool) bool {
	switch n.kind {
	case nodeLeaf:
		for i := range n.preds {
			if !evalPolicyPred(&n.preds[i], conn) {
				return false
			}
		}
		return true // vacuous leaf: config validation rejects empty match maps
	case nodeAll:
		for i := range n.children {
			if !matchPolicyNode(&n.children[i], conn, allowUnknownCountry) {
				return false
			}
		}
		return true
	case nodeAny:
		for i := range n.children {
			if matchPolicyNode(&n.children[i], conn, allowUnknownCountry) {
				return true
			}
		}
		return false
	case nodeNot:
		// allow_unknown_country (PHASE_875.md :188-190): a negated subtree
		// containing a country predicate does not match unknown-country
		// connections. Without the special case, `not: {country: [DE]}` would
		// naively catch every unknown-country connection; the operator opted
		// out of that with allow_unknown_country: true.
		if allowUnknownCountry && conn.Country == "" && n.hasCountry {
			return false
		}
		return !matchPolicyNode(n.child, conn, allowUnknownCountry)
	}
	return true
}

// evalPolicyPred evaluates one compiled predicate against conn. Zero allocs.
func evalPolicyPred(p *policyCompiledPred, conn *ConnectionContext) bool {
	switch p.kind {
	case predTLSParsed:
		return conn.ClientHelloParsed == p.want
	case predTLSVersion:
		return evalTLSVersion(p.vers, conn)
	case predLegacyTLSVersion:
		return evalLegacyTLSVersion(p.vers, conn)
	case predSupportedVersionsHas:
		return evalSupportedVersionsHas(p.vbits, conn)
	case predSupportedVersionsOnly:
		return evalSupportedVersionsOnly(p, conn)
	case predHasWeakCipher:
		return evalHasWeakCipher(p.want, conn)
	case predCipherSuitesHas:
		return evalCipherSuites(p.ciphers, conn, false)
	case predCipherSuitesOnly:
		return evalCipherSuites(p.ciphers, conn, true)
	case predSNIPresent:
		return conn.SNIPresent == p.want
	case predSNI:
		return matchSNI(p.strs, conn)
	case predSNISuffix:
		return matchSNISuffix(p.strs, conn)
	case predALPN:
		return matchALPN(p.strs, conn)
	case predJA4:
		return matchAnyString(p.strs, conn.JA4)
	case predJA4Prefix:
		return matchAnyPrefix(p.strs, conn.JA4)
	case predCIDR:
		return matchCIDRs(p.cids, conn)
	case predCountryKnown:
		return (conn.Country != "") == p.want
	case predCountry:
		if conn.Country == "" {
			return false // unknown country matches no country predicate
		}
		return matchAnyCountry(p.strs, conn.Country)
	}
	return true
}

// evalTLSVersion evaluates an any-of comparator list against the effective
// TLS version (0x002b-aware, forged-0x0304 capped). Unparsed (TLSVersion 0)
// or anomalous connections fail open (false) — a forged or malformed ClientHello
// must not match a version rule.
func evalTLSVersion(vers []policyVersionMatch, conn *ConnectionContext) bool {
	if conn.TLSVersion == 0 || conn.SupportedVersionsAnomaly {
		return false
	}
	eff := uint16(conn.TLSVersion) // #nosec G115 — effective version is 0x0300..0x0304
	er := ja4tls.VersionRank(eff)
	if er == 0 {
		return false
	}
	for i := range vers {
		v := &vers[i]
		if v.rank == 5 && v.op == '>' {
			// ">=1.3" and ">1.3" both reduce to: effective 0x0304 bound by a
			// 0x13xx cipher (RFC 8446 §4.1.2 defence in depth; mirrors
			// versionMeetsMinimum's highest mode, tls_enforcer.go).
			if eff == 0x0304 && ja4tls.HasTLS13Cipher(conn.CipherSuites) {
				return true
			}
			continue
		}
		if versionOpSatisfied(v.op, v.le, er, v.rank) {
			return true
		}
	}
	return false
}

// evalLegacyTLSVersion evaluates an any-of comparator list against the raw
// legacy_version (uncapped). Unparsed or unrecognized values fail open.
func evalLegacyTLSVersion(vers []policyVersionMatch, conn *ConnectionContext) bool {
	if conn.LegacyTLSVersion == 0 {
		return false
	}
	lr := ja4tls.VersionRank(conn.LegacyTLSVersion)
	if lr == 0 {
		return false
	}
	for i := range vers {
		v := &vers[i]
		if versionOpSatisfied(v.op, v.le, lr, v.rank) {
			return true
		}
	}
	return false
}

// versionOpSatisfied reports whether rank <op> targetRank holds.
func versionOpSatisfied(op byte, le bool, rank int, targetRank int) bool {
	switch op {
	case '=':
		return rank == targetRank
	case '<':
		if le {
			return rank <= targetRank
		}
		return rank < targetRank
	default: // '>'
		if le {
			return rank >= targetRank
		}
		return rank > targetRank
	}
}

// evalSupportedVersionsHas implements the 0x002b-present / absent split
// (PHASE_875.md :200):
//
//   - 0x002b present: no anomaly, and at least one non-GREASE entry ranks in
//     the target set.
//   - 0x002b absent: the offered versions cannot exceed 0x0303 (TLS 1.3
//     requires 0x002b), so LegacyVersion is capped at 0x0303 before ranking.
func evalSupportedVersionsHas(vbits uint16, conn *ConnectionContext) bool {
	if !conn.ClientHelloParsed {
		return false
	}
	if len(conn.SupportedVersions) > 0 {
		if conn.SupportedVersionsAnomaly {
			return false
		}
		for i := range conn.FilteredSupportedVersions {
			r := ja4tls.VersionRank(conn.FilteredSupportedVersions[i])
			if r != 0 && vbits&(1<<uint(r)) != 0 {
				return true
			}
		}
		return false
	}
	lv := conn.LegacyTLSVersion
	if lv > 0x0303 {
		lv = 0x0303
	}
	r := ja4tls.VersionRank(lv)
	return r != 0 && vbits&(1<<uint(r)) != 0
}

// evalSupportedVersionsOnly requires every non-GREASE 0x002b entry to rank in
// the target set, and for a {1.3}-only set additionally binds the claim to a
// 0x13xx cipher (a cipherless "1.3 only" hello is a TLS 1.2 spoof).
func evalSupportedVersionsOnly(p *policyCompiledPred, conn *ConnectionContext) bool {
	if !conn.ClientHelloParsed {
		return false
	}
	if len(conn.SupportedVersions) == 0 || conn.SupportedVersionsAnomaly {
		return false
	}
	if len(conn.FilteredSupportedVersions) == 0 {
		return false
	}
	for i := range conn.FilteredSupportedVersions {
		r := ja4tls.VersionRank(conn.FilteredSupportedVersions[i])
		if r == 0 || p.vbits&(1<<uint(r)) == 0 {
			return false
		}
	}
	if p.only13 && !ja4tls.HasTLS13Cipher(conn.CipherSuites) {
		return false
	}
	return true
}

// evalHasWeakCipher checks the offered cipher list against the enforcer's
// weak-cipher set — the shared source of truth with TLSEnforcer (same
// package, tls_enforcer.go weakCipherSet).
func evalHasWeakCipher(want bool, conn *ConnectionContext) bool {
	weak := false
	for i := range conn.CipherSuites {
		if weakCipherSet[conn.CipherSuites[i]] {
			weak = true
			break
		}
	}
	return weak == want
}

// evalCipherSuites implements cipher_suites_has (any non-GREASE suite in the
// set) and cipher_suites_only (every non-GREASE suite in the set). GREASE is
// skipped per RFC 8701. "only" additionally requires at least one non-GREASE
// suite — an empty or GREASE-only list fails rather than vacuously matching.
func evalCipherSuites(ciphers map[uint16]bool, conn *ConnectionContext, only bool) bool {
	if !conn.ClientHelloParsed {
		return false
	}
	seen := 0
	for i := range conn.CipherSuites {
		cs := conn.CipherSuites[i]
		if isPolicyGREASE(cs) {
			continue
		}
		seen++
		in := ciphers[cs]
		if only && !in {
			return false
		}
		if !only && in {
			return true
		}
	}
	if only {
		return seen > 0
	}
	return false
}

// isPolicyGREASE reports whether cs is a GREASE value (RFC 8701: high and low
// bytes equal, low nibble 0xA). The arithmetic form is exactly equivalent to
// internal/tls's greaseValues table; the tls package keeps its copy
// unexported, and the hot path prefers the branchless-free arithmetic check.
func isPolicyGREASE(cs uint16) bool {
	hi := cs >> 8
	lo := cs & 0xFF
	return hi == lo && lo&0x0F == 0x0A
}

// ---------------------------------------------------------------------------
// String / CIDR matching — zero allocations on the hot path.
// ---------------------------------------------------------------------------

// equalsFolded reports whether target (pre-folded to lowercase) equals s
// (folded at comparison time). Inputs are pure ASCII (SNIValid / ALPNValid /
// validated targets), so byte-wise comparison with explicit 'A'-'Z' folding
// is exact; `c | 0x20` would corrupt '_' and other punctuation.
func equalsFolded(target string, s string) bool {
	if len(target) != len(s) {
		return false
	}
	for i := 0; i < len(target); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if target[i] != c {
			return false
		}
	}
	return true
}

// matchSNI matches conn's SNI against pre-folded targets. SNIValid guarantees
// pure-ASCII SNI. At most one trailing '.' is stripped, so "example.com."
// matches target "example.com".
func matchSNI(targets []string, conn *ConnectionContext) bool {
	if !conn.SNIValid {
		return false
	}
	s := conn.SNI
	if len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	if len(s) == 0 {
		return false
	}
	for i := range targets {
		if equalsFolded(targets[i], s) {
			return true
		}
	}
	return false
}

// matchSNISuffix matches conn's SNI against suffix targets (leading '.'
// stripped at compile time). A target matches only at a label boundary:
// candidate == target, or candidate ends with "."+target. "evilexample.com"
// never matches suffix "example.com".
func matchSNISuffix(targets []string, conn *ConnectionContext) bool {
	if !conn.SNIValid {
		return false
	}
	s := conn.SNI
	if len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	if len(s) == 0 {
		return false
	}
	for i := range targets {
		t := targets[i]
		if len(t) == 0 {
			continue
		}
		if len(s) == len(t) && equalsFolded(t, s) {
			return true
		}
		if len(s) > len(t) && s[len(s)-len(t)-1] == '.' && equalsFolded(t, s[len(s)-len(t):]) {
			return true
		}
	}
	return false
}

// matchALPN case-folds an exact match against every offered protocol when
// ALPN is trustworthy (no framing anomaly, no duplicate extension).
func matchALPN(targets []string, conn *ConnectionContext) bool {
	if !conn.ALPNValid {
		return false
	}
	for i := range conn.ALPNProtocols {
		for j := range targets {
			if equalsFolded(targets[j], conn.ALPNProtocols[i]) {
				return true
			}
		}
	}
	return false
}

// matchAnyString reports whether s equals any precompiled target exactly
// (JA4 fingerprints are already canonical — no folding needed).
func matchAnyString(targets []string, s string) bool {
	for i := range targets {
		if targets[i] == s {
			return true
		}
	}
	return false
}

// matchAnyPrefix reports whether s starts with any precompiled target.
func matchAnyPrefix(targets []string, s string) bool {
	for i := range targets {
		if strings.HasPrefix(s, targets[i]) {
			return true
		}
	}
	return false
}

// matchCIDRs tests the client address against every precompiled prefix.
// Unmap/WithZone normalise v4-mapped and zoned forms without allocating.
func matchCIDRs(cids []netip.Prefix, conn *ConnectionContext) bool {
	addr := conn.ClientAddr.Unmap().WithZone("")
	for i := range cids {
		if cids[i].Contains(addr) {
			return true
		}
	}
	return false
}

// matchAnyCountry case-folds conn.Country against pre-uppercased targets
// (MaxMind emits uppercase alpha-2; the fold makes mixed-case configs safe).
func matchAnyCountry(targets []string, country string) bool {
	for i := range targets {
		if len(targets[i]) != len(country) {
			continue
		}
		match := true
		for j := 0; j < len(country); j++ {
			c := country[j]
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			if targets[i][j] != c {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Verdict tag (FNV-1a, zero allocs)
// ---------------------------------------------------------------------------

// policyMatchTag computes the FNV-1a tag over a verdict's identifying bytes
// (action, matched rule name, bypass bit), walked byte-wise with zero allocs.
// 875c folds it into the policy cache key so verdicts produced by different
// rule sets never collide.
func policyMatchTag(action string, ruleName string, bypass bool) uint64 {
	const prime = 1099511628277
	h := uint64(14695981039346656037)
	for i := 0; i < len(action); i++ {
		h ^= uint64(action[i])
		h *= prime
	}
	h ^= 0x00
	h *= prime
	for i := 0; i < len(ruleName); i++ {
		h ^= uint64(ruleName[i])
		h *= prime
	}
	h ^= 0x00
	h *= prime
	var bit uint64
	if bypass {
		bit = 1
	}
	h ^= bit
	h *= prime
	return h
}
