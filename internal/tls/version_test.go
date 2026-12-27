package tls

import (
	"strings"
	"testing"
)

// ── Phase 875a: effective TLS version semantics ──────────────────────────────
//
// These tests pin the RFC 8446 version-resolution rules that defeat the
// version-spoofing tricks catalogued in PHASE_875.md §1 (defect cluster 1/2):
//
//   - supported_versions claiming 0x0304 without a 0x13xx cipher (RFC 8446
//     §4.1.2 cipher binding) caps to the highest supported version ≤ 0x0303.
//   - A bare legacy_version of 0x0304 without 0x002b cannot negotiate TLS
//     1.3 (RFC 8446 §4.2.1) and is capped at 0x0303.
//   - Malformed or duplicate 0x002b yields 0 (unparsed TLS), never a
//     LegacyVersion fallback.
//   - GREASE/draft-only 0x002b yields 0.
//   - Unrecognized versions never satisfy >= checks (VersionRank == 0).

func TestVersionRank_CanonicalOrdering(t *testing.T) {
	cases := []struct {
		v    uint16
		want int
	}{
		{0x0300, 1}, // SSL 3.0
		{0x0301, 2}, // TLS 1.0
		{0x0302, 3}, // TLS 1.1
		{0x0303, 4}, // TLS 1.2
		{0x0304, 5}, // TLS 1.3
		{0x0000, 0}, // uninitialized
		{0x7f1c, 0}, // draft TLS 1.3
		{0x7f00, 0}, // draft range floor
		{0x7fff, 0}, // draft range ceiling
		{0x0a0a, 0}, // GREASE
		{0x0305, 0}, // future unknown
	}
	for _, c := range cases {
		if got := VersionRank(c.v); got != c.want {
			t.Errorf("VersionRank(0x%04x) = %d, want %d", c.v, got, c.want)
		}
	}
}

func TestHasTLS13Cipher(t *testing.T) {
	if !HasTLS13Cipher([]uint16{0x1301, 0x1302, 0x1303}) {
		t.Error("pure 1.3 ciphers must report true")
	}
	if HasTLS13Cipher([]uint16{0xc02b, 0xc02f, 0x009c}) {
		t.Error("TLS 1.2-only ciphers must report false")
	}
	if !HasTLS13Cipher([]uint16{0x0a0a, 0x1301}) {
		t.Error("mixed GREASE + 1.3 cipher must report true")
	}
	if HasTLS13Cipher([]uint16{0x0a0a, 0x1a1a}) {
		t.Error("all-GREASE must report false")
	}
	if HasTLS13Cipher(nil) {
		t.Error("nil cipher list must report false")
	}
}

// EffectiveTLSVersion must resolve a genuine TLS 1.3 ClientHello (0x002b with
// 0x0304 plus 0x13xx ciphers) to 0x0304.
func TestEffectiveTLSVersion_GenuineTLS13(t *testing.T) {
	info := &ClientHelloInfo{
		LegacyVersion:            0x0303,
		CipherSuites:             []uint16{0x1301, 0x1302, 0x1303, 0xc02b},
		SupportedVersions:        []uint16{0x0304, 0x0303},
		SupportedVersionsPresent: true,
	}
	if got := EffectiveTLSVersion(info); got != 0x0304 {
		t.Errorf("genuine TLS 1.3: got 0x%04x, want 0x0304", got)
	}
}

// RFC 8446 §4.1.2 cipher binding: 0x002b claims 0x0304 but only TLS 1.2
// ciphers are offered → the backend will negotiate 1.2, so the effective
// version caps to the highest supported version ≤ 0x0303.
func TestEffectiveTLSVersion_SpoofedTLS13NoCipher(t *testing.T) {
	info := &ClientHelloInfo{
		LegacyVersion:            0x0303,
		CipherSuites:             []uint16{0xc02b, 0xc02f, 0x009c, 0x0035},
		SupportedVersions:        []uint16{0x0304, 0x0303},
		SupportedVersionsPresent: true,
	}
	if got := EffectiveTLSVersion(info); got != 0x0303 {
		t.Errorf("spoofed 1.3 claim, 1.2 ciphers: got 0x%04x, want 0x0303 (cap)", got)
	}
}

// Spoofed 0x0304 claim with no version ≤ 0x0303 present and no 1.3 cipher:
// cap finds nothing → 0 (unparsed).
func TestEffectiveTLSVersion_SpoofedTLS13NoLowerVersion(t *testing.T) {
	info := &ClientHelloInfo{
		LegacyVersion:            0x0303,
		CipherSuites:             []uint16{0x009c, 0x0035},
		SupportedVersions:        []uint16{0x0304},
		SupportedVersionsPresent: true,
	}
	if got := EffectiveTLSVersion(info); got != 0 {
		t.Errorf("spoofed 1.3 with no lower supported version: got 0x%04x, want 0", got)
	}
}

// RFC 8446 §4.2.1: legacy_version 0x0304 without 0x002b cannot negotiate
// TLS 1.3 — cap at 0x0303.
func TestEffectiveTLSVersion_Legacy0304NoSuppVerCapped(t *testing.T) {
	info := &ClientHelloInfo{
		LegacyVersion: 0x0304,
		CipherSuites:  []uint16{0xc02b, 0xc02f},
	}
	if got := EffectiveTLSVersion(info); got != 0x0303 {
		t.Errorf("legacy 0x0304 without 0x002b: got 0x%04x, want 0x0303 (cap)", got)
	}
}

// Malformed 0x002b → 0, never a LegacyVersion fallback.
func TestEffectiveTLSVersion_MalformedSuppVer(t *testing.T) {
	info := &ClientHelloInfo{
		LegacyVersion:              0x0303,
		CipherSuites:               []uint16{0xc02b},
		SupportedVersions:          nil,
		SupportedVersionsPresent:   true,
		SupportedVersionsMalformed: true,
	}
	if got := EffectiveTLSVersion(info); got != 0 {
		t.Errorf("malformed 0x002b: got 0x%04x, want 0", got)
	}
}

// Duplicate 0x002b (RFC 8446 §4.2.1 forbids it) → 0.
func TestEffectiveTLSVersion_DuplicateSuppVer(t *testing.T) {
	info := &ClientHelloInfo{
		LegacyVersion:              0x0303,
		CipherSuites:               []uint16{0x1301, 0xc02b},
		SupportedVersions:          []uint16{0x0304, 0x0303},
		SupportedVersionsPresent:   true,
		DuplicateSupportedVersions: true,
	}
	if got := EffectiveTLSVersion(info); got != 0 {
		t.Errorf("duplicate 0x002b: got 0x%04x, want 0", got)
	}
}

// 0x002b with only GREASE/draft values → 0 (nothing recognized).
func TestEffectiveTLSVersion_GreaseOrDraftOnlySuppVer(t *testing.T) {
	info := &ClientHelloInfo{
		LegacyVersion:            0x0303,
		CipherSuites:             []uint16{0xc02b},
		SupportedVersions:        []uint16{0x7f1c},
		SupportedVersionsPresent: true,
	}
	if got := EffectiveTLSVersion(info); got != 0 {
		t.Errorf("draft-only 0x002b: got 0x%04x, want 0", got)
	}
}

// hasSuppVer via the length check alone (no presence flag) must work — this
// keeps direct struct callers and ComputeJA4FromFields functional.
func TestEffectiveTLSVersion_LenCheckPath(t *testing.T) {
	info := &ClientHelloInfo{
		LegacyVersion:     0x0303,
		CipherSuites:      []uint16{0x1301},
		SupportedVersions: []uint16{0x0304},
		// SupportedVersionsPresent deliberately false — len check must suffice.
	}
	if got := EffectiveTLSVersion(info); got != 0x0304 {
		t.Errorf("len-check path: got 0x%04x, want 0x0304", got)
	}
}

// Unrecognized legacy version (draft) is returned as-is so consumers can
// rank it; it never satisfies >= checks (rank 0).
func TestEffectiveTLSVersion_UnrecognizedLegacy(t *testing.T) {
	info := &ClientHelloInfo{
		LegacyVersion: 0x7f1c,
		CipherSuites:  []uint16{0xc02b},
	}
	if got := EffectiveTLSVersion(info); got != 0x7f1c {
		t.Errorf("draft legacy: got 0x%04x, want 0x7f1c (returned as-is)", got)
	}
	if VersionRank(EffectiveTLSVersion(info)) != 0 {
		t.Error("draft legacy must rank 0 (never satisfies >= checks)")
	}
}

// nil info fails open with 0.
func TestEffectiveTLSVersion_NilInfo(t *testing.T) {
	if got := EffectiveTLSVersion(nil); got != 0 {
		t.Errorf("nil info: got 0x%04x, want 0", got)
	}
}

// ── Parser anomaly flags (non-breaking: err stays nil, values populated) ────

func TestParser_DuplicateExtensionFlags(t *testing.T) {
	ch := buildClientHelloBytes(0x0303, []uint16{0x1301, 0xc02b}, []extensionSpec{
		{extType: 0x0000, data: buildSNIExt("example.com")},
		{extType: 0x0000, data: buildSNIExt("other.com")},
		{extType: 0x0010, data: buildALPNExt([]string{"h2"})},
		{extType: 0x0010, data: buildALPNExt([]string{"http/1.1"})},
		{extType: 0x002b, data: buildSupportedVersionsExt([]uint16{0x0304, 0x0303})},
		{extType: 0x002b, data: buildSupportedVersionsExt([]uint16{0x0303})},
	})
	info, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	if !info.DuplicateSNI {
		t.Error("expected DuplicateSNI")
	}
	if !info.DuplicateALPN {
		t.Error("expected DuplicateALPN")
	}
	if !info.DuplicateSupportedVersions {
		t.Error("expected DuplicateSupportedVersions")
	}
	// Fail-open: values still populated. Duplicate SNI extensions keep the
	// historical last-one-wins behaviour (parseSNI overwrites unconditionally).
	if info.SNI != "other.com" {
		t.Errorf("SNI must still be populated, got %q", info.SNI)
	}
	// Effective version must be 0 on duplicate 0x002b.
	if got := EffectiveTLSVersion(info); got != 0 {
		t.Errorf("duplicate 0x002b effective version: got 0x%04x, want 0", got)
	}
	// JA4 must stay non-empty (adversarial corpus contract).
	if ComputeJA4(info) == "" {
		t.Error("expected non-empty JA4 for duplicate extensions")
	}
}

func TestParser_MalformedSupportedVersionsFlag(t *testing.T) {
	// Trailing bytes inside the 0x002b body: declared list shorter than body.
	ch := buildClientHelloBytes(0x0303, []uint16{0x1301}, []extensionSpec{
		{extType: 0x002b, data: []byte{0x02, 0x03, 0x04, 0xff}},
	})
	info, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	if !info.SupportedVersionsMalformed {
		t.Error("expected SupportedVersionsMalformed for trailing bytes")
	}
	if len(info.SupportedVersions) != 0 {
		t.Errorf("malformed body must yield no versions, got %v", info.SupportedVersions)
	}
	if got := EffectiveTLSVersion(info); got != 0 {
		t.Errorf("malformed 0x002b effective version: got 0x%04x, want 0", got)
	}
}

func TestParser_SNIControlByteFlag(t *testing.T) {
	ch := buildClientHelloBytes(0x0303, []uint16{0x1301}, []extensionSpec{
		{extType: 0x0000, data: buildSNIExt("evil\x00corp.com")},
	})
	info, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	if !info.SNIMalformed {
		t.Error("expected SNIMalformed for NUL in SNI")
	}
	if info.SNI != "evil\x00corp.com" {
		t.Errorf("SNI must stay populated (fail-open), got %q", info.SNI)
	}
}

func TestParser_ALPNControlByteFlag(t *testing.T) {
	ch := buildClientHelloBytes(0x0303, []uint16{0x1301}, []extensionSpec{
		{extType: 0x0010, data: buildALPNExt([]string{"h\x002"})},
	})
	info, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	if !info.ALPNMalformed {
		t.Error("expected ALPNMalformed for NUL in ALPN")
	}
	if len(info.ALPNProtocols) != 1 || info.ALPNProtocols[0] != "h\x002" {
		t.Errorf("ALPN must stay populated (fail-open), got %v", info.ALPNProtocols)
	}
}

// ── ComputeJA4 synchronization with EffectiveTLSVersion ─────────────────────

// A forged 0x0304 claim (no 0x13xx ciphers) must fingerprint t13 while the
// effective version caps to 0x0303 — this is exactly the divergence that
// CheckJA4TLSMismatch flags (+35). The realistic spoof lists [0x0304,
// 0x0303] for fallback; with only [0x0304] and no lower version the cap
// finds nothing and EffectiveTLSVersion returns 0 (spec: "or 0 if none"),
// which the mismatch check fails open on.
func TestComputeJA4_ForgedTLS13PrefixForMismatch(t *testing.T) {
	ch := buildClientHelloBytes(0x0303, []uint16{0xc02b, 0xc02f}, []extensionSpec{
		{extType: 0x002b, data: buildSupportedVersionsExt([]uint16{0x0304, 0x0303})},
	})
	info, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	ja4 := ComputeJA4(info)
	if !strings.HasPrefix(ja4, "t13") {
		t.Errorf("forged 0x0304 must fingerprint t13, got %s", ja4)
	}
	if got := EffectiveTLSVersion(info); got != 0x0303 {
		t.Errorf("forged 0x0304 effective version: got 0x%04x, want 0x0303", got)
	}
}

// Legacy 0x0304 without 0x002b: JA4 caps to t12 and the effective version
// caps to 0x0303 (both synchronized).
func TestComputeJA4_Legacy0304Spoof(t *testing.T) {
	ch := buildClientHelloBytes(0x0304, []uint16{0xc02b, 0xc02f}, nil)
	info, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	ja4 := ComputeJA4(info)
	if !strings.HasPrefix(ja4, "t12") {
		t.Errorf("legacy 0x0304 without 0x002b must fingerprint t12, got %s", ja4)
	}
	if got := EffectiveTLSVersion(info); got != 0x0303 {
		t.Errorf("legacy 0x0304 effective version: got 0x%04x, want 0x0303", got)
	}
}

// Draft 0x7f1c in 0x002b: zero recognized versions → ComputeJA4 falls back
// to raw highest (t00) while EffectiveTLSVersion returns 0.
func TestComputeJA4_DraftVersionFallback(t *testing.T) {
	ch := buildClientHelloBytes(0x0303, []uint16{0xc02b}, []extensionSpec{
		{extType: 0x002b, data: buildSupportedVersionsExt([]uint16{0x7f1c})},
	})
	info, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	ja4 := ComputeJA4(info)
	if !strings.HasPrefix(ja4, "t00") {
		t.Errorf("draft-only 0x002b must fall back to t00, got %s", ja4)
	}
	if got := EffectiveTLSVersion(info); got != 0 {
		t.Errorf("draft-only 0x002b effective version: got 0x%04x, want 0", got)
	}
}

// Rank ordering must pick the highest recognized version even when a draft
// value is numerically larger: [0x0303, 0x7f1c] → t12, not t00.
func TestComputeJA4_RankOrderingBeatsRawHighest(t *testing.T) {
	ch := buildClientHelloBytes(0x0303, []uint16{0xc02b}, []extensionSpec{
		{extType: 0x002b, data: buildSupportedVersionsExt([]uint16{0x0303, 0x7f1c})},
	})
	info, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	ja4 := ComputeJA4(info)
	if !strings.HasPrefix(ja4, "t12") {
		t.Errorf("rank ordering must pick 0x0303 over draft 0x7f1c, got %s", ja4)
	}
	if got := EffectiveTLSVersion(info); got != 0x0303 {
		t.Errorf("effective version: got 0x%04x, want 0x0303", got)
	}
}
