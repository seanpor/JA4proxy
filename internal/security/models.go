// Package security provides the risk scoring pipeline for JA4proxy.
package security

import (
	"net"
	"net/netip"
)

// RiskSignal is a single scored observation from a security module.
// It is identical in semantics to the Python RiskSignal dataclass.
type RiskSignal struct {
	// Name is the snake_case signal identifier (e.g. "ja4_whitelist").
	Name string
	// Score is the raw risk contribution (-100 to 100).
	Score int
	// Reason is a human-readable explanation.
	Reason string
	// Weight is the multiplier applied to Score before summing. Default 1.0.
	Weight float64
}

// ConnectionContext is an immutable snapshot of observable connection metadata.
// Populated before the pipeline runs; passed to every module.
type ConnectionContext struct {
	ClientIP   string
	ParsedIP   net.IP
	ClientAddr netip.Addr
	// ClientPort is the source TCP port. Zero when behind PROXY protocol
	// or when the source address is not a *net.TCPAddr.
	ClientPort int
	// ConnectionID (phase-828) correlates the two events one connection can
	// produce. On the async scoring path the proxy emits a provisional event
	// immediately (the connection is already forwarded) and a final one once
	// the worker has scored it. Without a shared identity a consumer cannot
	// tell "two connections" from "one connection, twice" — which would
	// double every count in the analytics node.
	//
	// Set by the caller before Process; empty is tolerated (a connection with
	// no ID simply cannot be correlated, which is the pre-828 behaviour).
	ConnectionID       string
	JA4                string
	JA4X               string
	ALPN               string
	HasValidClientCert bool
	ClientCertificate  []byte
	SNI                string
	TLSVersion         int
	Country            string
	// Phase 875 — TLS ClientHello fingerprint detail. All populated by
	// PopulateTLSFingerprints from the parsed ClientHello; every string and
	// slice here is a deep copy (owned memory), never an alias of the pooled
	// read buffer or of hello.Raw, because connCtx escapes to the async
	// scorer after BufferPool.Put (JA4PROXY-2026-0092).
	//
	// ClientHelloParsed is true iff ParseClientHello succeeded; false means
	// TLSVersion is 0, JA4 is "" and the policy engine's tls_parsed predicate
	// can distinguish "unparsed TLS" from "parsed and old".
	ClientHelloParsed bool
	// LegacyTLSVersion is the raw ClientHello legacy_version (uncapped);
	// TLSVersion is the EffectiveTLSVersion (0x002b-aware, forged-0x0304
	// capped, 0 when unparsed).
	LegacyTLSVersion uint16
	// CipherSuites is the owned copy of the offered cipher suites (GREASE
	// included, as sent).
	CipherSuites []uint16
	// SupportedVersions is the owned copy of the 0x002b list; empty when the
	// extension is absent. FilteredSupportedVersions is the same list with
	// GREASE values removed.
	SupportedVersions         []uint16
	FilteredSupportedVersions []uint16
	// SupportedVersionsAnomaly is true when extension 0x002b was present but
	// untrustworthy: malformed (len < 1, listLen < 2, odd listLen, or
	// 1+listLen != len(data)) or duplicated. EffectiveTLSVersion returns 0 in
	// this case, so TLSVersion is 0 and the enforcer treats the connection as
	// unparsed TLS; strict_all version matching checks this flag explicitly
	// (phase-875a, PHASE_875.md :104-105).
	SupportedVersionsAnomaly bool
	// SNIPresent is true iff extension 0 (SNI) appeared in the ClientHello.
	SNIPresent bool
	// SNIValid is true iff the SNI is safe for policy matching: no TLS
	// framing anomaly (SNIMalformed), no duplicate extension, no control
	// byte, no non-ASCII byte, and no empty label (".."). IP literals and
	// underscores stay valid — only TLS-level violations fail it.
	SNIValid bool
	// ALPNProtocols is the owned copy of every offered protocol name; ALPN
	// is the sanitized first entry for display/back-compat.
	ALPNProtocols []string
	// ALPNValid is true iff no ALPN framing anomaly and no duplicate
	// extension (RFC 7301 forbids more than one ALPN extension).
	ALPNValid bool
	// ASN / ASNOrg (phase-827): provenance of the client network. The ASN
	// classifier already resolved both on every connection and discarded them,
	// so the analytics node could not distinguish a consumer ISP /24 from a
	// hosting provider /24 — the discriminator that separates a busy CGNAT
	// subnet from a real scan. Zero / "" when the ASN DB is absent, the
	// classifier is disabled, or the lookup failed: absence must stay
	// distinguishable from a genuine result, never defaulted to a guess.
	ASN                  uint32
	ASNOrg               string
	CipherList           []int
	TCPJA4T              string
	TCPWindowSize        int
	TCPTTL               int
	TCPOptions           string
	ConnectionLifespanMS int
	SessionResumed       bool
	TLSAlerts            []string

	// blocklistSignals / blocklistChecked (phase-520, JA4PROXY-2026-0094): the
	// one exception to "immutable snapshot" above. Pipeline.Process() calls
	// BlocklistManager.Check() exactly once and stashes the result here before
	// handing conn to the async worker (or straight to processInternal in Sync
	// mode) so processInternal never calls Check() a second time — a second
	// call would reintroduce the JA4PROXY-2026-0037 TOCTOU. Safe to mutate:
	// the write in Process() happens-before the read in processInternal via
	// either a direct call or the workChan send/receive.
	blocklistSignals []RiskSignal

	// tlsSignals (phase-875) is the single-eval stash for TLSEnforcer
	// CheckWithInfo: the synchronous path evaluates the TLS enforcer once
	// and stashes its non-hard-block signals here before the connection is
	// queued. processInternalWithSnapshot consumes them instead of calling
	// the enforcer a second time (mirrors blocklistSignals, JA4PROXY-2026-0037
	// TOCTOU guard). Safe to mutate: the write happens-before the read via
	// the workChan send/receive (or a direct call in Sync mode).
	tlsSignals []RiskSignal

	// tlsEvaluated (phase-875) records that TLSEnforcer.CheckWithInfo has
	// already run on this connection and its non-hard-block results are in
	// tlsSignals. processInternalWithSnapshot consumes the stash when true and
	// re-evaluates only when false (direct callers of processInternal and any
	// path that never ran the synchronous check). Mirrors the phase-520
	// blocklistChecked pattern. Safe to mutate: same happens-before ordering
	// as tlsSignals.
	tlsEvaluated bool

	// ------------------------------------------------------------------
	// Phase 875b: declarative connection policy evaluation state.
	// Written only by the policy engine (PolicyEngine.Evaluate) in Step 5b
	// before the TLS enforcer check; read by process()/wiring to apply the
	// decision and fold policy signals into the scorer.
	// ------------------------------------------------------------------
	// policyEvaluated guards against double evaluation on retry paths.
	policyEvaluated bool
	// policyAction is the verdict the engine reached: the matched rule's
	// action, or the configured default_action on a default fallthrough.
	policyAction string
	// policyRuleName is the matched rule's name ("" on default fallthrough).
	policyRuleName string
	// policyMatchTag hashes (action, rule, bypass) so 875c's policy cache
	// key never collides across different rule sets.
	policyMatchTag uint64
	// policyEpoch is the engine epoch the decision belongs to; 875c fences
	// stale cached verdicts with SetIfEpoch.
	policyEpoch uint64
	// policyBypassTLSEnforcer skips the enforcer block when the matched rule
	// set bypass_tls_enforcer: true.
	policyBypassTLSEnforcer bool
	// Inline telemetry storage for policy signals/shadow records. Beyond
	// policyMaxInlineTelemetry entries the excess spills to the overflow
	// slices; accessors merge inline+overflow with zero allocs on the common
	// path. Written only by the engine's addPolicySignal/addPolicyShadow.
	policySignalsInline   [policyMaxInlineTelemetry]RiskSignal
	policySignalCount     int
	policySignalsOverflow []RiskSignal
	policyShadowsInline   [policyMaxInlineTelemetry]PolicyShadowRecord
	policyShadowCount     int
	policyShadowsOverflow []PolicyShadowRecord
}

// PipelineResult is the outcome of processing one connection.
type PipelineResult struct {
	Action          string
	Bypassed        bool
	BypassReason    string
	Score           int
	Signals         []RiskSignal
	Dial            int
	Counterfactuals map[int]string
	// Deferred (phase-828) marks the stub Process() returns when scoring has
	// been queued rather than performed. Such a result carries Action "allow"
	// and Score 0 because nothing has been evaluated yet — NOT because the
	// connection was assessed as harmless. Telemetry must publish it as
	// provisional; anything that treats it as a verdict is reading a
	// placeholder as a finding.
	Deferred bool

	// Enrichment outcomes, phase-875c. The async scoring worker writes these
	// HERE — never on the shared ConnectionContext — so HandleConn's event
	// emission cannot race the worker (the former conn.JA4X/ASN/ASNOrg race).
	// The synchronous path fills them the same way; the final event reads
	// them from this result.
	JA4X   string
	ASN    uint32
	ASNOrg string
}
