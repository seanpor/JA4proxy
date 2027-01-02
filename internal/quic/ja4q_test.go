//go:build !no_ja4plus

package quic

import (
	"strings"
	"testing"
)

func assertCanonicalJA4Q(t *testing.T, fp string, wantPrefix string) {
	t.Helper()
	if len(fp) != 36 {
		t.Fatalf("expected 36-char canonical JA4Q, got %q (len %d)", fp, len(fp))
	}
	if !strings.HasPrefix(fp, wantPrefix) {
		t.Fatalf("expected prefix %q, got %q", wantPrefix, fp)
	}
	if fp[10] != '_' || fp[23] != '_' {
		t.Fatalf("unexpected JA4Q delimiters in %q", fp)
	}
	for _, seg := range []string{fp[11:23], fp[24:36]} {
		for _, c := range seg {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				t.Fatalf("non-hex char %q in hash segment %q of %q", c, seg, fp)
			}
		}
	}
}

func TestComputeJA4Q_Version1(t *testing.T) {
	features := &ClientHelloFeatures{
		SNI:               "example.com",
		CipherSuites:      []uint16{0x1301, 0x1302},
		SupportedVersions: []uint16{0x0304},
		ALPN:              []string{"h3"},
	}
	result := ComputeJA4Q(Version1, features)
	assertCanonicalJA4Q(t, result, "q13d0200h3_")
	if strings.Contains(result, "example.com") {
		t.Fatalf("ComputeJA4Q leaked raw SNI: %q", result)
	}
}

func TestComputeJA4Q_Version2(t *testing.T) {
	features := &ClientHelloFeatures{
		SNI:               "test.org",
		CipherSuites:      []uint16{0x1301},
		SupportedVersions: []uint16{0x0304},
	}
	result := ComputeJA4Q(Version2, features)
	assertCanonicalJA4Q(t, result, "q13d010000_")
}

func TestComputeJA4Q_DraftVersion(t *testing.T) {
	features := &ClientHelloFeatures{
		SNI: "draft.example.com",
	}
	result := ComputeJA4Q(0xff00001d, features)
	assertCanonicalJA4Q(t, result, "q12d000000_")
}

func TestComputeJA4Q_UnknownVersion(t *testing.T) {
	features := &ClientHelloFeatures{
		SNI: "unknown.example.com",
	}
	result := ComputeJA4Q(0x12345678, features)
	assertCanonicalJA4Q(t, result, "q12d000000_")
}

func TestComputeJA4Q_NoSNI(t *testing.T) {
	features := &ClientHelloFeatures{
		SupportedVersions: []uint16{0x0304},
	}
	result := ComputeJA4Q(Version1, features)
	assertCanonicalJA4Q(t, result, "q13i000000_")
}

func TestComputeJA4Q_NilFeatures(t *testing.T) {
	result := ComputeJA4Q(Version1, nil)
	if result != "" {
		t.Fatalf("expected empty result for nil features, got: %s", result)
	}
}

func TestComputeJA4Q_Consistency(t *testing.T) {
	features := &ClientHelloFeatures{
		SNI:                 "consistent.example.com",
		CipherSuites:        []uint16{0x1301, 0x1302},
		SupportedVersions:   []uint16{0x0304},
		ALPN:                []string{"h3", "h3-29"},
		SignatureAlgorithms: []uint16{0x0403, 0x0503, 0x0603},
		ExtensionOrder:      []uint16{0x0000, 0x000d, 0x0010, 0x002b},
	}
	result1 := ComputeJA4Q(Version1, features)
	result2 := ComputeJA4Q(Version1, features)
	if result1 != result2 {
		t.Fatalf("inconsistent results: %s != %s", result1, result2)
	}
}
