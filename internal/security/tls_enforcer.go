package security

import (
	"fmt"

	"github.com/seanpor/ja4proxy/internal/metrics"
	ja4tls "github.com/seanpor/ja4proxy/internal/tls"
	"github.com/sirupsen/logrus"
)

// ja4PrefixToTLSVersion maps JA4 fingerprint prefix (first 3 chars) to the
// TLS version the prefix claims. Keep in sync with src/security/tls_enforcer.py.
var ja4PrefixToTLSVersion = map[string]uint16{
	"t13": 0x0304, // TLS 1.3
	"t12": 0x0303, // TLS 1.2
	"t11": 0x0302, // TLS 1.1
	"t10": 0x0301, // TLS 1.0
	"s30": 0x0300, // SSL 3.0
}

// CheckJA4TLSMismatch returns a ja4_tls_mismatch RiskSignal when the JA4
// prefix disagrees with the negotiated TLS version. Fail open: returns nil
// on malformed or unknown JA4 prefixes, and also when actualTLSVersion ==
// 0x0000. Absence of a recorded negotiated version is NOT evidence of
// mismatch — it means the caller never observed a completed handshake, so
// we cannot say anything about parity. Phase 203b.
func (e *TLSEnforcer) CheckJA4TLSMismatch(ja4 string, actualTLSVersion uint16) *RiskSignal {
	if len(ja4) < 3 {
		return nil
	}
	// Fail open when TLS version is absent/uninitialised (0x0000) — the
	// negotiated version was never captured.
	if actualTLSVersion == 0 {
		return nil
	}
	prefix := ja4[:3]
	claimed, ok := ja4PrefixToTLSVersion[prefix]
	if !ok {
		return nil
	}
	if claimed == actualTLSVersion {
		return nil
	}
	metrics.JA4TLSMismatchTotal.WithLabelValues("flag").Inc()
	return &RiskSignal{
		Name:   "ja4_tls_mismatch",
		Score:  35,
		Weight: 1.0,
		Reason: fmt.Sprintf("JA4 prefix %q claims TLS 0x%04x; negotiated 0x%04x", prefix, claimed, actualTLSVersion),
	}
}

// weakCipherSet contains cipher suites considered weak or broken.
// These are identical to WEAK_CIPHERS in src/security/tls_enforcer.py lines 50-92.
// Sources: NIST SP 800-52r2, RFC 9325, Mozilla "Old" security profile.
// RC4, NULL, EXPORT, ANON, DES, 3DES — all considered broken or insecure.
// Keep in sync with Python; phase-203c parity test enforces exact match.
var weakCipherSet = map[uint16]bool{
	0x0000: true, // TLS_NULL_WITH_NULL_NULL
	0x0001: true, // TLS_RSA_WITH_NULL_MD5
	0x0002: true, // TLS_RSA_WITH_NULL_SHA
	0x0003: true, // TLS_RSA_EXPORT_WITH_RC4_40_MD5
	0x0004: true, // TLS_RSA_WITH_RC4_128_MD5
	0x0005: true, // TLS_RSA_WITH_RC4_128_SHA
	0x0006: true, // TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5
	0x0007: true, // TLS_RSA_WITH_IDEA_CBC_SHA
	0x0008: true, // TLS_RSA_EXPORT_WITH_DES40_CBC_SHA
	0x0009: true, // TLS_RSA_WITH_DES_CBC_SHA
	0x000A: true, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
	0x000B: true, // TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA
	0x000C: true, // TLS_DH_DSS_WITH_DES_CBC_SHA
	0x000D: true, // TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA
	0x000E: true, // TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA
	0x000F: true, // TLS_DH_RSA_WITH_DES_CBC_SHA
	0x0010: true, // TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA
	0x0011: true, // TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA
	0x0012: true, // TLS_DHE_DSS_WITH_DES_CBC_SHA
	0x0013: true, // TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA
	0x0014: true, // TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA
	0x0015: true, // TLS_DHE_RSA_WITH_DES_CBC_SHA
	0x0016: true, // TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
	0x0017: true, // TLS_DH_anon_EXPORT_WITH_RC4_40_MD5
	0x0018: true, // TLS_DH_anon_WITH_RC4_128_MD5
	0x0019: true, // TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA
	0x001A: true, // TLS_DH_anon_WITH_DES_CBC_SHA
	0x001B: true, // TLS_DH_anon_WITH_3DES_EDE_CBC_SHA
	0x002F: true, // TLS_RSA_WITH_AES_128_CBC_SHA (no PFS)
	0x0035: true, // TLS_RSA_WITH_AES_256_CBC_SHA (no PFS)
	0x003B: true, // TLS_RSA_WITH_NULL_SHA256
	0x0041: true, // TLS_RSA_WITH_CAMELLIA_128_CBC_SHA (no PFS)
	0x0084: true, // TLS_RSA_WITH_CAMELLIA_256_CBC_SHA (no PFS)
	0xC007: true, // TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
	0xC011: true, // TLS_ECDHE_RSA_WITH_RC4_128_SHA
	0xC015: true, // TLS_ECDH_anon_WITH_NULL_SHA
	0xC016: true, // TLS_ECDH_anon_WITH_RC4_128_SHA
	0xC017: true, // TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA
	0xC018: true, // TLS_ECDH_anon_WITH_AES_128_CBC_SHA
	0xC019: true, // TLS_ECDH_anon_WITH_AES_256_CBC_SHA
}

// TLSEnforcerConfig configures TLS version and cipher enforcement.
//
// Phase 875a: adds the TLS version policy keys. `Disabled` mirrors
// `tls_enforcer.enabled: false` and defaults to false (enabled) so direct
// struct construction (e.g. the saturation regression test) keeps enforcing.
type TLSEnforcerConfig struct {
	TLSVersionBypassEnabled bool
	BlockTLS10              bool
	BlockTLS11              bool
	FlagTLS12               bool
	BlockWeakCiphers        bool

	// Disabled skips the enforcer entirely (tls_enforcer.enabled: false).
	// Default false = enabled.
	Disabled bool

	// MinTLSVersion is the configured minimum TLS version: "", "1.0", "1.1",
	// "1.2", "1.3". Empty disables the min-version check.
	MinTLSVersion string
	// MinTLSVersionMode is "enforce" or "shadow" (default resolved at load).
	MinTLSVersionMode string
	// MinTLSVersionAck records that the operator acknowledged the dial=0
	// lockout risk; the loader resolves the enforce/shadow demotion before
	// this is consumed.
	MinTLSVersionAck bool
	// VersionMatchMode is "highest" or "strict_all".
	VersionMatchMode string
	// BlockUnparsedTLS hard-blocks connections whose ClientHello could not be
	// parsed (or had a malformed/duplicate 0x002b extension).
	BlockUnparsedTLS bool
}

// TLSEnforcer checks TLS version and cipher list against policy.
type TLSEnforcer struct {
	cfg *TLSEnforcerConfig
	log *logrus.Logger
}

// NewTLSEnforcer creates a TLSEnforcer with the given configuration.
func NewTLSEnforcer(cfg *TLSEnforcerConfig, log *logrus.Logger) *TLSEnforcer {
	if log == nil {
		log = logrus.New()
	}
	if cfg == nil {
		cfg = &TLSEnforcerConfig{}
	}
	return &TLSEnforcer{cfg: cfg, log: log}
}

// Check returns signals and whether to hard-block.
// hardBlock=true means block immediately without scoring.
// On hardBlock=true, signals will be nil.
// Fail open: any unexpected state returns (nil, false).
func (e *TLSEnforcer) Check(tlsVersion uint16, ciphers []uint16) (signals []RiskSignal, hardBlock bool) {
	// SSLv3 (0x0300): always hard block, no config toggle
	if tlsVersion == 0x0300 {
		e.log.Debug("tls_enforcer: SSLv3 detected — hard block")
		return nil, true
	}

	// TLS 1.0 (0x0301)
	if tlsVersion == 0x0301 {
		if e.cfg.TLSVersionBypassEnabled && e.cfg.BlockTLS10 {
			e.log.Debug("tls_enforcer: TLS 1.0 detected — hard block")
			return nil, true
		}
		if !e.cfg.TLSVersionBypassEnabled {
			signals = append(signals, RiskSignal{
				Name:   "tls_version",
				Score:  40,
				Reason: "TLS 1.0 detected",
				Weight: 1.0,
			})
		}
		return signals, false
	}

	// TLS 1.1 (0x0302)
	if tlsVersion == 0x0302 {
		if e.cfg.TLSVersionBypassEnabled && e.cfg.BlockTLS11 {
			e.log.Debug("tls_enforcer: TLS 1.1 detected — hard block")
			return nil, true
		}
		if !e.cfg.TLSVersionBypassEnabled {
			signals = append(signals, RiskSignal{
				Name:   "tls_version",
				Score:  40,
				Reason: "TLS 1.1 detected",
				Weight: 1.0,
			})
		}
		return signals, false
	}

	// TLS 1.2 (0x0303)
	if tlsVersion == 0x0303 && e.cfg.FlagTLS12 {
		signals = append(signals, RiskSignal{
			Name:   "tls_12",
			Score:  10,
			Reason: "TLS 1.2 detected (flagged by policy)",
			Weight: 1.0,
		})
	}

	// Check for weak ciphers
	hasWeak := false
	for _, c := range ciphers {
		if weakCipherSet[c] {
			hasWeak = true
			break
		}
	}

	if hasWeak {
		if e.cfg.BlockWeakCiphers {
			e.log.Debug("tls_enforcer: weak cipher detected — hard block")
			return nil, true
		}
		signals = append(signals, RiskSignal{
			Name:   "weak_cipher",
			Score:  20,
			Reason: "weak cipher suite offered",
			Weight: 1.0,
		})
	}

	return signals, false
}

// metricVersionString maps an effective TLS version to the label used by
// ja4proxy_tls_version_policy_events_total (metrics.go: version ∈ {"1.0".."1.3",
// "ssl3", "unknown"}). Unrecognised values — drafts, GREASE survivors, zero —
// report "unknown" (phase-875a).
func metricVersionString(v uint16) string {
	switch v {
	case 0x0300:
		return "ssl3"
	case 0x0301:
		return "1.0"
	case 0x0302:
		return "1.1"
	case 0x0303:
		return "1.2"
	case 0x0304:
		return "1.3"
	default:
		return "unknown"
	}
}

// parseTLSVersionName converts a configured min_tls_version string
// ("1.0", "1.1", "1.2", "1.3") to its wire value. Empty string returns
// (0, false) — the check is disabled. Unrecognised values (e.g. "1.4",
// "tls1.3") also return (0, false); callers fail open and skip the check
// (the loader normalises known keys, this covers hand-built configs).
func parseTLSVersionName(s string) (uint16, bool) {
	switch s {
	case "1.0":
		return 0x0301, true
	case "1.1":
		return 0x0302, true
	case "1.2":
		return 0x0303, true
	case "1.3":
		return 0x0304, true
	default:
		return 0, false
	}
}

// versionMeetsMinimum reports whether the connection's effective TLS version
// satisfies the configured minimum under the configured version_match_mode
// (phase-875a, PHASE_875.md :104-105).
//
// highest (default): effective version rank >= target rank, no 0x002b
// anomaly, and — for target 1.3 — at least one 0x13xx cipher suite offered.
// The cipher check is defence in depth: EffectiveTLSVersion already caps a
// forged 0x0304 to the highest version <= 0x0303 when no 0x13xx cipher is
// present (RFC 8446 §4.1.2), so a connection reaching this point with an
// effective 0x0304 normally already satisfies it.
//
// strict_all: additionally requires ClientHelloParsed, a present 0x002b with
// at least one non-GREASE entry, every non-GREASE entry recognized and >=
// target, and HasTLS13Cipher. Exception (PHASE_875.md :105): with target
// <= 1.2, a standard RFC 5246 client without 0x002b falls back to
// [min(LegacyVersion, 0x0303)] — exactly what EffectiveTLSVersion already
// computed — evaluated against the target directly.
//
// Unrecognised versions never satisfy >= (VersionRank == 0), so a forged or
// exotic value cannot masquerade as a newer protocol. Zero allocs.
func (e *TLSEnforcer) versionMeetsMinimum(tlsVer uint16, target uint16, conn *ConnectionContext) bool {
	if conn.SupportedVersionsAnomaly {
		// Malformed or duplicate 0x002b: untrustworthy, fails every mode.
		return false
	}
	targetRank := ja4tls.VersionRank(target)

	if e.cfg.VersionMatchMode == "strict_all" {
		hasSuppVer := len(conn.SupportedVersions) > 0
		if targetRank <= 4 && !hasSuppVer {
			// RFC 5246 fallback: no 0x002b, target <= 1.2. EffectiveTLSVersion
			// capped LegacyVersion at 0x0303; evaluate that directly.
			return ja4tls.VersionRank(tlsVer) >= targetRank
		}
		if !conn.ClientHelloParsed || !hasSuppVer {
			return false
		}
		// FilteredSupportedVersions is the owned, GREASE-stripped copy.
		entries := conn.FilteredSupportedVersions
		if len(entries) == 0 {
			return false
		}
		for _, v := range entries {
			r := ja4tls.VersionRank(v)
			if r == 0 || r < targetRank {
				return false
			}
		}
		if !ja4tls.HasTLS13Cipher(conn.CipherSuites) {
			return false
		}
		return ja4tls.VersionRank(tlsVer) >= targetRank
	}

	// highest: rank comparison plus the 1.3 cipher-binding check.
	if ja4tls.VersionRank(tlsVer) < targetRank {
		return false
	}
	if target == 0x0304 && !ja4tls.HasTLS13Cipher(conn.CipherSuites) {
		return false
	}
	return true
}

// CheckWithInfo evaluates the full TLS version and cipher policy against the
// connection context in a single pass (phase-875a, PHASE_875.md :143):
//
//  1. tls_enforcer.enabled: false skips the enforcer entirely.
//  2. Unparsed TLS — effective version 0, meaning parse failure, a
//     malformed/duplicate 0x002b, or non-TLS: hard block iff
//     block_unparsed_tls, else fail open (skip the rest; there is nothing
//     parsed to evaluate).
//  3. SSLv3 (0x0300): unconditional hard block, no config toggle.
//  4. min_tls_version (highest / strict_all): enforce-mode failure hard
//     blocks; shadow-mode failure records the metric only (observable per
//     PHASE_875.md :142). Every evaluation emits
//     ja4proxy_tls_version_policy_events_total{version,mode,action}.
//  5. Legacy TLS 1.0/1.1/1.2 signals and weak-cipher enforcement, evaluated
//     even when an earlier check already hard-blocked — the old Check's
//     early returns skipped them for TLS 1.0/1.1 (JA4PROXY-2026-0138).
//
// hardBlock=true means block immediately without scoring; signals are nil.
// Non-hard-block signals are returned for the caller to stash on
// conn.tlsSignals so processInternalWithSnapshot never double-evaluates or
// double-counts shadow metrics (JA4PROXY-2026-0037 TOCTOU guard).
// Fail open: any unexpected state returns (nil, false).
func (e *TLSEnforcer) CheckWithInfo(conn *ConnectionContext) (signals []RiskSignal, hardBlock bool) {
	if e.cfg == nil || e.cfg.Disabled {
		return nil, false
	}
	tlsVer := uint16(conn.TLSVersion) // #nosec G115 -- TLS version is always in uint16 range

	// (2) Unparsed TLS. Effective version 0 covers parse failure, malformed
	// or duplicate 0x002b (EffectiveTLSVersion returns 0), and non-TLS.
	if tlsVer == 0 {
		if e.cfg.BlockUnparsedTLS {
			e.log.Debug("tls_enforcer: unparsed TLS — hard block (block_unparsed_tls)")
			return nil, true
		}
		// Fail open: nothing was parsed, so no version policy can be applied.
		return nil, false
	}

	var hard bool
	var sigs []RiskSignal

	// (3) SSLv3 — unconditional, no bypass toggle.
	if tlsVer == 0x0300 {
		e.log.Debug("tls_enforcer: SSLv3 detected — hard block")
		hard = true
	}

	// (4) min_tls_version policy. No early return: shadow-mode failures and
	// unparseable values fall through to the legacy checks below.
	if e.cfg.MinTLSVersion != "" {
		if target, ok := parseTLSVersionName(e.cfg.MinTLSVersion); ok {
			if e.versionMeetsMinimum(tlsVer, target, conn) {
				metrics.TLSVersPolicyEventsTotal.WithLabelValues(
					metricVersionString(tlsVer), e.cfg.MinTLSVersionMode, "pass").Inc()
			} else {
				metrics.TLSVersPolicyEventsTotal.WithLabelValues(
					metricVersionString(tlsVer), e.cfg.MinTLSVersionMode, "block").Inc()
				if e.cfg.MinTLSVersionMode == "enforce" {
					hard = true
				}
				// shadow: metric only — no block, no RiskSignal (avoids score drift).
			}
		}
		// Unparseable min_tls_version: fail open, skip the check entirely.
	}

	// (5a) Legacy version signals — exact historical semantics, but no early
	// return: the weak-cipher check below still runs.
	switch tlsVer {
	case 0x0301:
		if e.cfg.TLSVersionBypassEnabled && e.cfg.BlockTLS10 {
			e.log.Debug("tls_enforcer: TLS 1.0 detected — hard block")
			hard = true
		} else if !e.cfg.TLSVersionBypassEnabled {
			sigs = append(sigs, RiskSignal{
				Name:   "tls_version",
				Score:  40,
				Reason: "TLS 1.0 detected",
				Weight: 1.0,
			})
		}
	case 0x0302:
		if e.cfg.TLSVersionBypassEnabled && e.cfg.BlockTLS11 {
			e.log.Debug("tls_enforcer: TLS 1.1 detected — hard block")
			hard = true
		} else if !e.cfg.TLSVersionBypassEnabled {
			sigs = append(sigs, RiskSignal{
				Name:   "tls_version",
				Score:  40,
				Reason: "TLS 1.1 detected",
				Weight: 1.0,
			})
		}
	case 0x0303:
		if e.cfg.FlagTLS12 {
			sigs = append(sigs, RiskSignal{
				Name:   "tls_12",
				Score:  10,
				Reason: "TLS 1.2 detected (flagged by policy)",
				Weight: 1.0,
			})
		}
	}

	// (5b) Weak ciphers — evaluated even when TLS 1.0/1.1 or the min-version
	// check already hard-blocked (the old Check skipped this; JA4PROXY-2026-0138).
	hasWeak := false
	for _, c := range conn.CipherSuites {
		if weakCipherSet[c] {
			hasWeak = true
			break
		}
	}
	if hasWeak {
		if e.cfg.BlockWeakCiphers {
			e.log.Debug("tls_enforcer: weak cipher detected — hard block")
			hard = true
		} else {
			sigs = append(sigs, RiskSignal{
				Name:   "weak_cipher",
				Score:  20,
				Reason: "weak cipher suite offered",
				Weight: 1.0,
			})
		}
	}

	if hard {
		return nil, true
	}
	return sigs, false
}
