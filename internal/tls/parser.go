package tls

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// Minimum valid ClientHello size:
// TLS record header (5) + handshake header (4) + legacy_version (2) +
// random (32) + session_id_len (1) = 44 bytes minimum before cipher suites.
const minClientHelloSize = 44

// ErrNotTLS is returned when the input does not look like a TLS record.
var ErrNotTLS = errors.New("not a TLS record")

// ErrNotClientHello is returned when the handshake type is not ClientHello.
var ErrNotClientHello = errors.New("not a ClientHello message")

// ErrTruncated is returned when the record is too short to parse.
var ErrTruncated = errors.New("truncated ClientHello")

// ParseClientHello parses raw bytes containing a TLS ClientHello record
// and returns the structured ClientHelloInfo.
//
// It never panics on malformed input; all errors are returned as values.
// The caller should treat any error as "not a recognisable ClientHello" and
// fail open.
//
// JA4PROXY-2026-0063: when the input contains multiple TLS records (e.g.
// from reassembled fragmented ClientHello), their handshake payloads are
// concatenated before parsing so the full handshake message is available.
func ParseClientHello(data []byte) (*ClientHelloInfo, error) {
	if len(data) < 5 {
		return nil, ErrTruncated
	}

	// JA4PROXY-2026-0063: if the input contains multiple TLS records
	// (e.g. from reassembled fragmented ClientHello), concatenate their
	// handshake payloads and parse from the concatenated buffer. This avoids
	// creating a single oversized record that the 16384-byte limit rejects.
	if data[0] == 0x16 {
		var payloads []byte
		pos := 0
		recordCount := 0
		for pos+5 <= len(data) {
			if data[pos] != 0x16 {
				break
			}
			recLen := int(data[pos+3])<<8 | int(data[pos+4])
			// JA4PROXY-2027-0145 ([TLS-02]): enforce RFC 8446 §5.1 plaintext
			// record bounds on every record during multi-record coalescing.
			// Match existing single-record error values for corpus parity.
			if recLen == 0 {
				return nil, ErrTruncated
			}
			if recLen > 16384 {
				return nil, errors.New("TLS record too large")
			}
			if pos+5+recLen > len(data) {
				break
			}
			payloads = append(payloads, data[pos+5:pos+5+recLen]...)
			pos += 5 + recLen
			recordCount++
		}
		// If we accumulated payloads from multiple records, parse from the
		// concatenated handshake payloads directly instead of through the
		// record layer. This handles fragmented ClientHello messages that
		// exceed the 16384-byte TLS record limit.
		if recordCount > 1 && len(payloads) >= 4 {
			return parseClientHelloBody(payloads, data)
		}
	}
	//   byte 0:    content type (0x16 = Handshake)
	//   bytes 1-2: legacy record version
	//   bytes 3-4: record length (uint16 big-endian)
	if data[0] != 0x16 {
		return nil, ErrNotTLS
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recordLen > 16384 {
		return nil, errors.New("TLS record too large")
	}
	if len(data) < 5+recordLen {
		return nil, ErrTruncated
	}

	// Handshake Header (within record body):
	//   byte 0:    handshake type (0x01 = ClientHello)
	//   bytes 1-3: body length (uint24 big-endian)
	body := data[5 : 5+recordLen]
	return parseClientHelloBody(body, data)
}

// parseClientHelloBody parses a handshake body (handshake type + length +
// ClientHello payload) and returns the structured ClientHelloInfo.
// rawRecord is the original TLS record bytes, stored in info.Raw.
func parseClientHelloBody(body []byte, rawRecord []byte) (*ClientHelloInfo, error) {
	if len(body) < 4 {
		return nil, ErrTruncated
	}
	if body[0] != 0x01 {
		return nil, ErrNotClientHello
	}

	helloLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if len(body) < 4+helloLen {
		return nil, ErrTruncated
	}
	if 4+helloLen < minClientHelloSize {
		return nil, ErrTruncated
	}

	hello := body[4 : 4+helloLen]

	info := &ClientHelloInfo{}
	info.Raw = rawRecord

	// ClientHello body:
	//   bytes 0-1:  legacy_version
	//   bytes 2-33: random (32 bytes)
	//   byte 34:    session_id length
	//   bytes 35..34+sid_len: session_id
	if len(hello) < 34 {
		return nil, ErrTruncated
	}
	info.LegacyVersion = binary.BigEndian.Uint16(hello[0:2])

	pos := 2 + 32 // skip version + random
	if pos >= len(hello) {
		return nil, ErrTruncated
	}
	sidLen := int(hello[pos])
	pos++
	if sidLen > 0 {
		info.SessionResumed = true
	}
	pos += sidLen // skip session ID

	// Cipher suites: uint16 length + pairs of uint16
	if pos+2 > len(hello) {
		return nil, ErrTruncated
	}
	csLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	if pos+csLen > len(hello) {
		return nil, ErrTruncated
	}
	if csLen%2 != 0 {
		return nil, fmt.Errorf("invalid cipher suites length %d", csLen)
	}
	if csLen > 0 {
		n := csLen / 2
		if n <= len(info.cipherInline) {
			info.CipherSuites = info.cipherInline[:n]
		} else {
			info.CipherSuites = make([]uint16, n)
		}
		for i := 0; i < csLen; i += 2 {
			info.CipherSuites[i/2] = binary.BigEndian.Uint16(hello[pos+i : pos+i+2])
		}
	}
	pos += csLen

	// Compression methods: uint8 length + bytes
	if pos+1 > len(hello) {
		return nil, ErrTruncated
	}
	compLen := int(hello[pos])
	pos++
	if pos+compLen > len(hello) {
		return nil, ErrTruncated
	}
	// Detach CompressionMethods from caller-owned input buffer.
	if compLen <= len(info.compInline) {
		copy(info.compInline[:compLen], hello[pos:pos+compLen])
		info.CompressionMethods = info.compInline[:compLen]
	} else {
		info.CompressionMethods = bytes.Clone(hello[pos : pos+compLen])
	}
	pos += compLen

	// Extensions (optional — may be absent for very old clients)
	if pos >= len(hello) {
		return info, nil
	}
	if pos+2 > len(hello) {
		return nil, ErrTruncated
	}
	extTotalLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	if pos+extTotalLen > len(hello) {
		return nil, ErrTruncated
	}

	extData := hello[pos : pos+extTotalLen]
	if err := parseExtensions(info, extData); err != nil {
		return nil, err
	}

	return info, nil
}

// parseExtensions iterates the extensions block and populates info.
func parseExtensions(info *ClientHelloInfo, data []byte) error {
	pos := 0
	for pos < len(data) {
		if pos+4 > len(data) {
			return ErrTruncated
		}
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > len(data) {
			return ErrTruncated
		}
		extBody := data[pos : pos+extLen]
		pos += extLen

		if info.Extensions == nil {
			info.Extensions = info.extInline[:0]
		}
		info.Extensions = append(info.Extensions, extType)

		switch extType {
		case 0x0000: // SNI
			if info.SNIPresent {
				info.DuplicateSNI = true
			}
			info.SNIPresent = true
			parseSNI(info, extBody)
		case 0x0010: // ALPN
			if info.ALPNPresent {
				info.DuplicateALPN = true
			}
			info.ALPNPresent = true
			parseALPN(info, extBody)
		case 0x002b: // SupportedVersions
			if info.SupportedVersionsPresent {
				info.DuplicateSupportedVersions = true
			}
			info.SupportedVersionsPresent = true
			parseSupportedVersions(info, extBody)
		case 0x000a: // SupportedGroups
			parseSupportedGroups(info, extBody)
		case 0x000d: // SignatureAlgorithms
			parseSignatureAlgorithms(info, extBody)
		case 0x0023, 0x0029: // session_ticket, pre_shared_key
			if len(extBody) > 0 {
				info.SessionResumed = true
			}
		}
	}
	return nil
}

// parseSNI extracts the server name from the SNI extension body.
// SNI body format:
//
//	server_name_list_length (uint16) + entries:
//	  name_type (uint8, 0=host_name) + name_length (uint16) + name_bytes
//
// The first entry's name is used (TLS SNI carries one name in practice);
// every entry is walked so structural anomalies can be flagged on info:
// SNIMalformed is set when nameType != 0, more than one entry is present,
// an entry is out of list bounds, or the name contains a NUL / control byte
// (< 0x20 or == 0x7f). The SNI string is still populated in all fail-open
// cases so downstream SNIAnalyzer scoring is unaffected.
func parseSNI(info *ClientHelloInfo, data []byte) {
	if len(data) < 5 {
		return // too short for a full entry; leave SNI empty (fail-open)
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen < 3 || 2+listLen > len(data) {
		info.SNIMalformed = true
		return
	}

	p := 2
	end := 2 + listLen
	entries := 0
	for p < end {
		if p+3 > end {
			info.SNIMalformed = true
			break
		}
		nameType := data[p]
		nameLen := int(binary.BigEndian.Uint16(data[p+1 : p+3]))
		p += 3
		if p+nameLen > end {
			info.SNIMalformed = true
			break
		}
		entries++
		if nameType != 0 {
			info.SNIMalformed = true
		}
		if entries == 1 {
			name := data[p : p+nameLen]
			info.SNI = string(name) // detached copy (JA4PROXY-2027-0145)
			for i := 0; i < len(name); i++ {
				c := name[i]
				if c < 0x20 || c == 0x7f {
					info.SNIMalformed = true
					break
				}
			}
		}
		p += nameLen
	}
	if entries > 1 {
		info.SNIMalformed = true
	}
}

// parseALPN extracts protocol names from the ALPN extension body.
// ALPN body format:
//
//	protocol_name_list_length (uint16) + entries:
//	  name_length (uint8) + name_bytes
//
// Structural anomalies are flagged on info: ALPNMalformed is set when an
// entry has nameLen == 0, is out of list bounds, or contains a NUL / control
// byte (< 0x20 or == 0x7f). Protocols are still populated in all fail-open
// cases.
func parseALPN(info *ClientHelloInfo, data []byte) {
	if len(data) < 2 {
		return
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		info.ALPNMalformed = true
		return
	}
	p := 2
	end := 2 + listLen
	for p < end {
		if p+1 > end {
			info.ALPNMalformed = true
			return
		}
		nameLen := int(data[p]) //nolint:gosec // bounds checked: p < end <= len(data)
		p++
		if nameLen == 0 {
			info.ALPNMalformed = true
		}
		if p+nameLen > end {
			info.ALPNMalformed = true
			return
		}
		name := data[p : p+nameLen]
		for i := 0; i < len(name); i++ {
			c := name[i]
			if c < 0x20 || c == 0x7f {
				info.ALPNMalformed = true
				break
			}
		}
		if info.ALPNProtocols == nil {
			info.ALPNProtocols = info.alpnInline[:0]
		}
		info.ALPNProtocols = append(info.ALPNProtocols, string(name)) // detached copy (JA4PROXY-2027-0145)
		p += nameLen
	}
}

// parseSupportedVersions extracts TLS versions from the supported_versions
// extension (RFC 8446 §4.2.1). Body format (ClientHello): list_length
// (uint8) + uint16 versions, and the body must be exactly 1+list_length
// bytes.
//
// SupportedVersionsMalformed is set when the body cannot be parsed:
// len < 1, listLen < 2, listLen%2 != 0, or 1+listLen != len(data) (trailing
// bytes are an anomaly — the extension body must exactly match the declared
// list length). A malformed extension makes EffectiveTLSVersion return 0
// instead of falling back to LegacyVersion.
func parseSupportedVersions(info *ClientHelloInfo, data []byte) {
	if len(data) < 1 {
		info.SupportedVersionsMalformed = true
		return
	}
	listLen := int(data[0])
	if listLen < 2 || listLen%2 != 0 || 1+listLen != len(data) {
		info.SupportedVersionsMalformed = true
		return
	}
	count := listLen / 2
	if info.SupportedVersions == nil {
		if count <= len(info.suppVerInline) {
			info.SupportedVersions = info.suppVerInline[:0]
		} else {
			info.SupportedVersions = make([]uint16, 0, count)
		}
	}
	for i := 0; i < listLen; i += 2 {
		v := binary.BigEndian.Uint16(data[1+i : 3+i])
		info.SupportedVersions = append(info.SupportedVersions, v)
	}
}

// parseSupportedGroups extracts named groups from extension 0x000a.
func parseSupportedGroups(info *ClientHelloInfo, data []byte) {
	if len(data) < 2 {
		return
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) || listLen%2 != 0 {
		return
	}
	count := listLen / 2
	if info.SupportedGroups == nil {
		if count <= len(info.groupsInline) {
			info.SupportedGroups = info.groupsInline[:0]
		} else {
			info.SupportedGroups = make([]uint16, 0, count)
		}
	}
	for i := 0; i < listLen; i += 2 {
		g := binary.BigEndian.Uint16(data[2+i : 4+i])
		info.SupportedGroups = append(info.SupportedGroups, g)
	}
}

// parseSignatureAlgorithms extracts signature algorithms from extension 0x000d.
func parseSignatureAlgorithms(info *ClientHelloInfo, data []byte) {
	if len(data) < 2 {
		return
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) || listLen%2 != 0 {
		return
	}
	count := listLen / 2
	if info.SignatureAlgorithms == nil {
		if count <= len(info.sigAlgInline) {
			info.SignatureAlgorithms = info.sigAlgInline[:0]
		} else {
			info.SignatureAlgorithms = make([]uint16, 0, count)
		}
	}
	for i := 0; i < listLen; i += 2 {
		s := binary.BigEndian.Uint16(data[2+i : 4+i])
		info.SignatureAlgorithms = append(info.SignatureAlgorithms, s)
	}
}
