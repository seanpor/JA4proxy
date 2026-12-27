package security

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/seanpor/ja4proxy/internal/metrics"
)

// Phase 875a regression tests for TLSEnforcer.CheckWithInfo: the single-pass
// evaluation of SSLv3, block_unparsed_tls, min_tls_version (highest /
// strict_all) and weak ciphers. Every assertion pins behaviour from
// PHASE_875.md :95-143; each fix whose worst case could block legitimate
// traffic also pins a fail-open acceptance criterion.

// metricDelta reads the TLS version policy counter for one label set and
// returns its value; callers diff before/after to assert increments without
// depending on cross-test accumulation.
func metricDelta(version, mode, action string) float64 {
	return testutil.ToFloat64(metrics.TLSVersPolicyEventsTotal.WithLabelValues(version, mode, action))
}

// ── min_tls_version: highest mode ──────────────────────────────────────────

func TestCheckWithInfo_MinTLS13_Enforce_BlocksOlderVersions(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.3",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "highest",
	})
	cases := []struct {
		name string
		ver  uint16
	}{
		{"tls1.2", 0x0303},
		{"tls1.1", 0x0302},
		{"tls1.0", 0x0301},
		{"sslv3", 0x0300},
	}
	for _, tc := range cases {
		conn := &ConnectionContext{
			TLSVersion:        int(tc.ver),
			ClientHelloParsed: true,
			CipherSuites:      []uint16{0x1301}, // TLS 1.3 cipher present
		}
		if _, hard := e.CheckWithInfo(conn); !hard {
			t.Errorf("%s: want hard block under min_tls_version 1.3 enforce", tc.name)
		}
	}
}

func TestCheckWithInfo_MinTLS13_Enforce_AllowsTLS13(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.3",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "highest",
	})
	conn := &ConnectionContext{
		TLSVersion:                0x0304,
		ClientHelloParsed:         true,
		CipherSuites:              []uint16{0x1301, 0x1302, 0x1303},
		SupportedVersions:         []uint16{0x0304},
		FilteredSupportedVersions: []uint16{0x0304},
	}
	sigs, hard := e.CheckWithInfo(conn)
	if hard {
		t.Error("TLS 1.3 client must pass min_tls_version 1.3 enforce")
	}
	if len(sigs) != 0 {
		t.Errorf("want no signals, got %d", len(sigs))
	}
}

// A client that claims 0x0304 in the legacy_version but offers no 0x13xx
// cipher suite is forged (or a middlebox rewrite): EffectiveTLSVersion caps
// it, and the enforcer's cipher-binding check is defence in depth.
func TestCheckWithInfo_ForgedTLS13_NoTLS13Cipher(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.3",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "highest",
	})
	conn := &ConnectionContext{
		TLSVersion:        0x0304, // forged / uncapped by caller
		ClientHelloParsed: true,
		CipherSuites:      []uint16{0xc02f, 0xc030}, // no 0x13xx
	}
	if _, hard := e.CheckWithInfo(conn); !hard {
		t.Error("forged 0x0304 without 0x13xx ciphers must fail min_tls_version 1.3")
	}
}

func TestCheckWithInfo_MinVersionPassMetric(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.2",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "highest",
	})
	conn := &ConnectionContext{
		TLSVersion:        0x0303,
		ClientHelloParsed: true,
		CipherSuites:      []uint16{0xc02f},
	}
	before := metricDelta("1.2", "enforce", "pass")
	if _, hard := e.CheckWithInfo(conn); hard {
		t.Error("TLS 1.2 client must pass min_tls_version 1.2 enforce")
	}
	if after := metricDelta("1.2", "enforce", "pass"); after-before != 1 {
		t.Errorf("pass metric delta = %v; want 1", after-before)
	}
}

// ── min_tls_version: shadow mode ───────────────────────────────────────────

// Shadow mode records the metric but never blocks and never emits a
// RiskSignal (no score drift). PHASE_875.md :142 pins the
// {mode="shadow",action="block"} event.
func TestCheckWithInfo_MinTLS12_Shadow_RecordsWithoutBlocking(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:           "1.2",
		MinTLSVersionMode:       "shadow",
		VersionMatchMode:        "highest",
		TLSVersionBypassEnabled: true, // isolate the min-version path
	})
	conn := &ConnectionContext{
		TLSVersion:        0x0301, // TLS 1.0 — below the 1.2 floor
		ClientHelloParsed: true,
		CipherSuites:      []uint16{0x1301},
	}
	before := metricDelta("1.0", "shadow", "block")
	sigs, hard := e.CheckWithInfo(conn)
	if hard {
		t.Error("shadow mode must not hard block")
	}
	if len(sigs) != 0 {
		t.Errorf("shadow mode must not emit RiskSignals, got %d", len(sigs))
	}
	if after := metricDelta("1.0", "shadow", "block"); after-before != 1 {
		t.Errorf("shadow block metric delta = %v; want 1", after-before)
	}
}

func TestCheckWithInfo_UnparseableMinVersionFailOpen(t *testing.T) {
	// The loader normalises known keys; this covers hand-built configs and
	// any future value the parser does not know. Fail open: skip the check.
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.4",
		MinTLSVersionMode: "enforce",
	})
	conn := &ConnectionContext{TLSVersion: 0x0301, ClientHelloParsed: true}
	if _, hard := e.CheckWithInfo(conn); hard {
		t.Error("unparseable min_tls_version must fail open, not block")
	}
}

// ── version_match_mode: strict_all ─────────────────────────────────────────

// Target 1.3 with strict_all: an RFC 5246 client without 0x002b has no
// fallback (the fallback only exists for target <= 1.2) → fail.
func TestCheckWithInfo_StrictAll_RejectsWithoutSuppVer_Target13(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.3",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "strict_all",
	})
	conn := &ConnectionContext{
		TLSVersion:        0x0303,
		ClientHelloParsed: true,
		CipherSuites:      []uint16{0xc02f},
		// no SupportedVersions
	}
	if _, hard := e.CheckWithInfo(conn); !hard {
		t.Error("strict_all target 1.3 without 0x002b must fail")
	}
}

// Target <= 1.2 with strict_all: RFC 5246 clients without 0x002b fall back
// to the already-computed effective version (capped at 0x0303) and are
// evaluated against the target directly. PHASE_875.md :105.
func TestCheckWithInfo_StrictAll_RFC5246Fallback_Target12(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.2",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "strict_all",
	})
	conn := &ConnectionContext{
		TLSVersion:        0x0303, // RFC 5246 client, no 0x002b
		ClientHelloParsed: true,
		CipherSuites:      []uint16{0xc02f},
	}
	if _, hard := e.CheckWithInfo(conn); hard {
		t.Error("RFC 5246 client without 0x002b, target 1.2: fallback must pass")
	}

	// Same client on TLS 1.0: rank 2 < 4 → fail.
	conn.TLSVersion = 0x0301
	if _, hard := e.CheckWithInfo(conn); !hard {
		t.Error("RFC 5246 client on TLS 1.0, target 1.2 strict_all: must fail")
	}
}

func TestCheckWithInfo_StrictAll_PassesFullSupport(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.3",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "strict_all",
	})
	conn := &ConnectionContext{
		TLSVersion:                0x0304,
		ClientHelloParsed:         true,
		CipherSuites:              []uint16{0x1301},
		SupportedVersions:         []uint16{0x0304},
		FilteredSupportedVersions: []uint16{0x0304},
	}
	sigs, hard := e.CheckWithInfo(conn)
	if hard {
		t.Error("strict_all client advertising only 0x0304 must pass target 1.3")
	}
	if len(sigs) != 0 {
		t.Errorf("want no signals, got %d", len(sigs))
	}
}

// strict_all rejects a client whose 0x002b list mixes below-target versions,
// even when it also advertises the target.
func TestCheckWithInfo_StrictAll_RejectsMixedList_Target13(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.3",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "strict_all",
	})
	conn := &ConnectionContext{
		TLSVersion:                0x0304,
		ClientHelloParsed:         true,
		CipherSuites:              []uint16{0x1301},
		SupportedVersions:         []uint16{0x0304, 0x0303},
		FilteredSupportedVersions: []uint16{0x0304, 0x0303},
	}
	if _, hard := e.CheckWithInfo(conn); !hard {
		t.Error("strict_all target 1.3 must reject a list containing 0x0303")
	}
}

// GREASE values in 0x002b are stripped before the entry check, so they
// neither satisfy nor fail strict_all.
func TestCheckWithInfo_StrictAll_GREASEStripped(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.2",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "strict_all",
	})
	conn := &ConnectionContext{
		TLSVersion:                0x0303,
		ClientHelloParsed:         true,
		CipherSuites:              []uint16{0x1301, 0xc02f},         // 0x13xx present for strict_all
		SupportedVersions:         []uint16{0x0304, 0x0303, 0x1a1a}, // 0x1a1a = GREASE
		FilteredSupportedVersions: []uint16{0x0304, 0x0303},
	}
	if _, hard := e.CheckWithInfo(conn); hard {
		t.Error("GREASE entry must be ignored by strict_all; 0x0304/0x0303 both >= 1.2")
	}
}

// ── anomaly flags ──────────────────────────────────────────────────────────

// Malformed or duplicate 0x002b fails every mode, even when the effective
// version would otherwise satisfy the target.
func TestCheckWithInfo_AnomalyFailsAllModes(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.0",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "highest",
	})
	conn := &ConnectionContext{
		TLSVersion:               0x0301, // rank 2 >= 2 would pass without anomaly
		ClientHelloParsed:        true,
		CipherSuites:             []uint16{0xc02f},
		SupportedVersionsAnomaly: true,
	}
	if _, hard := e.CheckWithInfo(conn); !hard {
		t.Error("anomaly flag must fail the min-version check even when rank passes")
	}

	e2 := newTLSEnforcer(&TLSEnforcerConfig{
		MinTLSVersion:     "1.0",
		MinTLSVersionMode: "enforce",
		VersionMatchMode:  "strict_all",
	})
	if _, hard := e2.CheckWithInfo(conn); !hard {
		t.Error("anomaly flag must fail strict_all")
	}
}

// ── block_unparsed_tls ─────────────────────────────────────────────────────

func TestCheckWithInfo_BlockUnparsedTLS(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{BlockUnparsedTLS: true})
	if _, hard := e.CheckWithInfo(&ConnectionContext{TLSVersion: 0}); !hard {
		t.Error("unparsed TLS must hard block when block_unparsed_tls=true")
	}

	e2 := newTLSEnforcer(&TLSEnforcerConfig{BlockUnparsedTLS: false})
	if _, hard := e2.CheckWithInfo(&ConnectionContext{TLSVersion: 0}); hard {
		t.Error("unparsed TLS must fail open when block_unparsed_tls=false")
	}
}

// ── enabled: false ─────────────────────────────────────────────────────────

func TestCheckWithInfo_DisabledSkipsEverything(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		Disabled:          true,
		BlockUnparsedTLS:  true,
		MinTLSVersion:     "1.3",
		MinTLSVersionMode: "enforce",
	})
	if _, hard := e.CheckWithInfo(&ConnectionContext{TLSVersion: 0x0300}); hard {
		t.Error("disabled enforcer must not block even SSLv3")
	}
	if _, hard := e.CheckWithInfo(&ConnectionContext{TLSVersion: 0}); hard {
		t.Error("disabled enforcer must not block unparsed TLS")
	}
}

// ── JA4PROXY-2026-0138: single pass, no early return ──────────────────────

// The old Check returned at the TLS 1.0/1.1 branch, so a connection that
// emitted a legacy version signal never reached the weak-cipher check.
// CheckWithInfo evaluates both in one pass: the weak cipher still hard
// blocks.
func TestCheckWithInfo_WeakCipherEvaluatedAfterTLS10Signal(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		TLSVersionBypassEnabled: false, // TLS 1.0 → score-40 signal, no block
		BlockWeakCiphers:        true,
	})
	conn := &ConnectionContext{
		TLSVersion:   0x0301,
		CipherSuites: []uint16{0x0005}, // RC4_128_SHA
	}
	if _, hard := e.CheckWithInfo(conn); !hard {
		t.Error("weak cipher must hard block even when the TLS 1.0 signal path ran first")
	}
}

// Same for TLS 1.1.
func TestCheckWithInfo_WeakCipherEvaluatedAfterTLS11Signal(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{
		TLSVersionBypassEnabled: false,
		BlockWeakCiphers:        true,
	})
	conn := &ConnectionContext{
		TLSVersion:   0x0302,
		CipherSuites: []uint16{0x0005},
	}
	if _, hard := e.CheckWithInfo(conn); !hard {
		t.Error("weak cipher must hard block even when the TLS 1.1 signal path ran first")
	}
}

// ── legacy signal parity (Check vs CheckWithInfo) ─────────────────────────

func TestCheckWithInfo_LegacySignalsPreserved(t *testing.T) {
	e := newTLSEnforcer(&TLSEnforcerConfig{})

	// TLS 1.0, bypass disabled → tls_version score 40, no hard block.
	sigs, hard := e.CheckWithInfo(&ConnectionContext{TLSVersion: 0x0301})
	if hard {
		t.Error("TLS 1.0 with bypass disabled must not hard block")
	}
	if len(sigs) != 1 || sigs[0].Name != "tls_version" || sigs[0].Score != 40 {
		t.Errorf("TLS 1.0: want one tls_version/40 signal, got %+v", sigs)
	}

	// TLS 1.1, bypass disabled → same shape.
	sigs, hard = e.CheckWithInfo(&ConnectionContext{TLSVersion: 0x0302})
	if hard {
		t.Error("TLS 1.1 with bypass disabled must not hard block")
	}
	if len(sigs) != 1 || sigs[0].Name != "tls_version" || sigs[0].Score != 40 {
		t.Errorf("TLS 1.1: want one tls_version/40 signal, got %+v", sigs)
	}

	// TLS 1.2 with FlagTLS12 → tls_12 score 10.
	e2 := newTLSEnforcer(&TLSEnforcerConfig{FlagTLS12: true})
	sigs, hard = e2.CheckWithInfo(&ConnectionContext{TLSVersion: 0x0303})
	if hard {
		t.Error("TLS 1.2 flag-only must not hard block")
	}
	if len(sigs) != 1 || sigs[0].Name != "tls_12" || sigs[0].Score != 10 {
		t.Errorf("TLS 1.2: want one tls_12/10 signal, got %+v", sigs)
	}

	// SSLv3 → unconditional hard block, no signals.
	sigs, hard = e.CheckWithInfo(&ConnectionContext{TLSVersion: 0x0300})
	if !hard {
		t.Error("SSLv3 must always hard block")
	}
	if len(sigs) != 0 {
		t.Errorf("SSLv3 hard block must return no signals, got %d", len(sigs))
	}
}
