package tls

// VersionRank returns the canonical ordering rank of a TLS protocol version.
//
// Recognized versions (RFC 8446 §11.1 and its predecessors):
//
//	0x0300 (SSL 3.0)  → 1
//	0x0301 (TLS 1.0)  → 2
//	0x0302 (TLS 1.1)  → 3
//	0x0303 (TLS 1.2)  → 4
//	0x0304 (TLS 1.3)  → 5
//
// Everything else — GREASE values, drafts (0x7f00–0x7fff), 0x0000, and any
// other uint16 — returns 0 ("unrecognized"). Unrecognized versions never
// satisfy `>=` comparisons and never pass strict version matching, so a
// forged or exotic value cannot masquerade as a newer protocol.
//
// GREASE values (0x?a?a, RFC 8701) are not in the table and therefore rank 0;
// callers that pre-filter GREASE are unaffected. Zero allocs.
func VersionRank(v uint16) int {
	switch v {
	case 0x0300:
		return 1
	case 0x0301:
		return 2
	case 0x0302:
		return 3
	case 0x0303:
		return 4
	case 0x0304:
		return 5
	default:
		return 0
	}
}

// HasTLS13Cipher reports whether at least one non-GREASE cipher suite in the
// list is a TLS 1.3 cipher (top byte 0x13, RFC 8446 Appendix A).
//
// This is the cipher-binding check for RFC 8446 §4.1.2: a ClientHello that
// claims TLS 1.3 in supported_versions but offers no 0x13xx cipher is
// effectively a TLS 1.2 client (a backend will negotiate 1.2), and the
// claim is spoofed. Zero allocs.
func HasTLS13Cipher(ciphers []uint16) bool {
	for _, cs := range ciphers {
		if isGREASE(cs) {
			continue
		}
		if cs&0xFF00 == 0x1300 {
			return true
		}
	}
	return false
}

// EffectiveTLSVersion resolves the TLS version a ClientHello actually
// negotiates, applying the RFC 8446 rules that defeat version-spoofing
// tricks. Returns 0 when the version is unparsable or contradictory.
//
// Semantics (phase-875a):
//
//  1. hasSuppVer = SupportedVersionsPresent || len(SupportedVersions) > 0
//     (the length check keeps direct struct callers and ComputeJA4FromFields
//     working without needing to set the presence flag).
//  2. Malformed or duplicate 0x002b → 0: the ClientHello cannot fall back to
//     LegacyVersion because the supported_versions extension is present but
//     untrustworthy; the enforcer treats it as unparsed TLS.
//  3. With a trustworthy 0x002b: pick the highest canonical-rank recognized
//     version among non-GREASE entries. If that is 0x0304 (TLS 1.3) but no
//     0x13xx cipher is offered, cap to the highest non-GREASE recognized
//     version ≤ 0x0303 (RFC 8446 §4.1.2 cipher binding), or 0 if none is
//     present. If 0x002b contains only GREASE/draft/unrecognized versions,
//     return 0.
//  4. Without 0x002b: fall back to LegacyVersion capped at 0x0303, because
//     RFC 8446 §4.2.1 forbids negotiating TLS 1.3 via a bare legacy_version
//     of 0x0304. An unrecognized legacy value (e.g. a draft) is returned
//     as-is so consumers can rank it (and fail open).
//
// Zero allocs.
func EffectiveTLSVersion(info *ClientHelloInfo) uint16 {
	if info == nil {
		return 0
	}

	hasSuppVer := info.SupportedVersionsPresent || len(info.SupportedVersions) > 0

	if info.SupportedVersionsMalformed || info.DuplicateSupportedVersions {
		return 0
	}

	if hasSuppVer {
		best := uint16(0)
		bestRank := 0
		for _, v := range info.SupportedVersions {
			if isGREASE(v) {
				continue
			}
			if r := VersionRank(v); r > bestRank {
				bestRank = r
				best = v
			}
		}
		if bestRank == 0 {
			// Only GREASE / draft / unrecognized versions: unparsed.
			return 0
		}
		if best == 0x0304 && !HasTLS13Cipher(info.CipherSuites) {
			// RFC 8446 §4.1.2 cipher binding: claim 1.3, offer only ≤1.2
			// ciphers → the real negotiation is the highest supported
			// version ≤ 0x0303.
			capped := uint16(0)
			cappedRank := 0
			for _, v := range info.SupportedVersions {
				if isGREASE(v) {
					continue
				}
				r := VersionRank(v)
				if r > 0 && r < 5 && r > cappedRank {
					cappedRank = r
					capped = v
				}
			}
			return capped
		}
		return best
	}

	// No supported_versions extension: legacy_version, capped at 0x0303.
	if VersionRank(info.LegacyVersion) == 5 {
		return 0x0303
	}
	return info.LegacyVersion
}

// FilteredSupportedVersions returns the supported_versions list with GREASE
// values removed, in insertion order. The returned slice is freshly allocated
// (owned memory), so callers may store it past the lifetime of the pooled
// read buffer the parser aliased (phase-875a deep-copy rule). Returns nil
// when the extension is absent, malformed, or contains only GREASE values.
//
// Unrecognized / draft versions (e.g. 0x7f1c) are NOT filtered here —
// consumers (the policy engine's supported_versions predicates) check
// recognition separately so that "every non-GREASE version is recognized and
// in list" semantics hold. Zero allocs when the result is nil.
func FilteredSupportedVersions(info *ClientHelloInfo) []uint16 {
	if info == nil || len(info.SupportedVersions) == 0 {
		return nil
	}
	out := make([]uint16, 0, len(info.SupportedVersions))
	for _, v := range info.SupportedVersions {
		if isGREASE(v) {
			continue
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
