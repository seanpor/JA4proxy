// Package tls provides TLS ClientHello parsing and JA4 fingerprint computation.
package tls

// ClientHelloInfo contains all parsed fields from a TLS ClientHello message
// needed to compute JA4 and other fingerprints.
type ClientHelloInfo struct {
	// Raw ClientHello record bytes (TLS record layer + handshake header)
	Raw []byte

	// Version from ClientHello legacy_version field (e.g. 0x0303 for TLS 1.2)
	LegacyVersion uint16

	// CipherSuites lists all cipher suite values including GREASE
	CipherSuites []uint16

	// CompressionMethods lists the offered compression methods
	CompressionMethods []byte

	// Extensions lists all extension type codes in order of appearance
	Extensions []uint16

	// SNIPresent is true if extension type 0 (SNI) appears in the ClientHello
	SNIPresent bool

	// SNI is the server name from the SNI extension, if present
	SNI string

	// SupportedVersions lists TLS versions from the supported_versions extension (0x002b)
	SupportedVersions []uint16

	// SupportedVersionsPresent is true when extension 0x002b appeared in the
	// ClientHello, even if its body is malformed or empty. Used by
	// EffectiveTLSVersion to distinguish "no supported_versions extension"
	// (legacy version applies) from "extension present but unparsable".
	SupportedVersionsPresent bool

	// SupportedVersionsMalformed is true when extension 0x002b is present but
	// its body cannot be parsed: len < 1, listLen < 2, listLen%2 != 0, or
	// 1+listLen != len(data). Such a ClientHello is treated as unparsed TLS
	// (EffectiveTLSVersion returns 0) rather than falling back to LegacyVersion.
	SupportedVersionsMalformed bool

	// ALPNPresent is true when extension 0x0010 (ALPN) appeared in the
	// ClientHello, even if its protocol list is empty. Used to detect a
	// duplicated ALPN extension (RFC 7301 forbids more than one).
	ALPNPresent bool

	// ALPNProtocols lists the protocol names from the ALPN extension (0x0010)
	ALPNProtocols []string

	// SignatureAlgorithms from extension 0x000d
	SignatureAlgorithms []uint16

	// SupportedGroups from extension 0x000a
	SupportedGroups []uint16

	// DuplicateSNI is true when extension type 0 (SNI) appears more than once.
	DuplicateSNI bool

	// DuplicateALPN is true when extension type 0x0010 (ALPN) appears more than once.
	DuplicateALPN bool

	// DuplicateSupportedVersions is true when extension type 0x002b
	// (supported_versions) appears more than once. RFC 8446 §4.2.1 forbids
	// this; a duplicate is an anomaly that EffectiveTLSVersion treats as 0.
	DuplicateSupportedVersions bool

	// SNIMalformed is true when the SNI extension body is structurally odd:
	// nameType != 0, more than one SNI entry, out-of-list bounds, or the
	// server name contains a NUL / control byte (< 0x20 or == 0x7f). The SNI
	// string is still populated (fail-open) so SNIAnalyzer scoring is intact.
	SNIMalformed bool

	// ALPNMalformed is true when an ALPN entry has nameLen == 0, is
	// out-of-list bounds, or contains a NUL / control byte (< 0x20 or == 0x7f).
	// Protocols are still populated (fail-open).
	ALPNMalformed bool

	// SessionResumed is true when the ClientHello advertises a legacy
	// session_id or a non-empty session_ticket (0x0023) / pre_shared_key (0x0029)
	// extension (Phase 878a, TCPAnalyzer session-resumption tracking).
	SessionResumed bool

	// Inline backing arrays (JA4PROXY-2027-0145 / [TLS-02]): keep
	// ParseClientHello well within its allocation budget even after removing
	// unsafe.String and detaching CompressionMethods from caller buffers.
	cipherInline  [32]uint16
	extInline     [32]uint16
	suppVerInline [8]uint16
	groupsInline  [16]uint16
	sigAlgInline  [24]uint16
	alpnInline    [4]string
	compInline    [4]byte
}
