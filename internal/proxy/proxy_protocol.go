package proxy

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/seanpor/ja4proxy/internal/config"
)

// proxyV2Signature is the 12-byte PROXY protocol v2 magic preamble.
var proxyV2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

func validPort(p int) bool { return p >= 0 && p <= 65535 }

// ip6Only returns the 16-byte form of a genuine IPv6 address, or nil for an
// IPv4 (or invalid) address — so IPv4-mapped values don't masquerade as v6.
func ip6Only(ip net.IP) []byte {
	if ip == nil || ip.To4() != nil {
		return nil
	}
	return ip.To16()
}

// BuildBackendProxyHeader builds a PROXY protocol header to prepend to the
// backend connection (phase-231a), so a TLS-passthrough deployment preserves
// the real client IP without decrypting. version 2 emits the binary v2 header;
// any other value emits the human-readable v1 header.
//
// FP-safety (the project's core asymmetry — never drop a valid client): when
// the src/dst families are indeterminate or mismatched, or a port is out of
// range, it emits the spec's "no address" form — v1 "PROXY UNKNOWN\r\n", v2
// LOCAL command (AF_UNSPEC) — so the connection still proceeds and the backend
// falls back to the real socket address. It never returns an error.
func BuildBackendProxyHeader(version int, srcIP net.IP, srcPort int, dstIP net.IP, dstPort int) []byte {
	if version == 2 {
		return buildProxyV2(srcIP, srcPort, dstIP, dstPort)
	}
	return buildProxyV1(srcIP, srcPort, dstIP, dstPort)
}

func buildProxyV1(srcIP net.IP, srcPort int, dstIP net.IP, dstPort int) []byte {
	if !validPort(srcPort) || !validPort(dstPort) {
		return []byte("PROXY UNKNOWN\r\n")
	}
	if s4, d4 := srcIP.To4(), dstIP.To4(); s4 != nil && d4 != nil {
		return []byte(fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", s4.String(), d4.String(), srcPort, dstPort))
	}
	if s6, d6 := ip6Only(srcIP), ip6Only(dstIP); s6 != nil && d6 != nil {
		return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", srcIP.String(), dstIP.String(), srcPort, dstPort))
	}
	return []byte("PROXY UNKNOWN\r\n")
}

func buildProxyV2(srcIP net.IP, srcPort int, dstIP net.IP, dstPort int) []byte {
	buf := new(bytes.Buffer)
	buf.Write(proxyV2Signature)
	if s4, d4 := srcIP.To4(), dstIP.To4(); s4 != nil && d4 != nil && validPort(srcPort) && validPort(dstPort) {
		buf.WriteByte(0x21) // version 2 (0x20) | PROXY command (0x01)
		buf.WriteByte(0x11) // AF_INET (0x10) | STREAM (0x01)
		_ = binary.Write(buf, binary.BigEndian, uint16(12))
		buf.Write(s4)
		buf.Write(d4)
		_ = binary.Write(buf, binary.BigEndian, uint16(srcPort)) // #nosec G115 -- srcPort bounded to 0..65535 by validPort
		_ = binary.Write(buf, binary.BigEndian, uint16(dstPort)) // #nosec G115 -- dstPort bounded to 0..65535 by validPort
		return buf.Bytes()
	}
	if s6, d6 := ip6Only(srcIP), ip6Only(dstIP); s6 != nil && d6 != nil && validPort(srcPort) && validPort(dstPort) {
		buf.WriteByte(0x21) // version 2 | PROXY command
		buf.WriteByte(0x21) // AF_INET6 (0x20) | STREAM (0x01)
		_ = binary.Write(buf, binary.BigEndian, uint16(36))
		buf.Write(s6)
		buf.Write(d6)
		_ = binary.Write(buf, binary.BigEndian, uint16(srcPort)) // #nosec G115 -- srcPort bounded to 0..65535 by validPort
		_ = binary.Write(buf, binary.BigEndian, uint16(dstPort)) // #nosec G115 -- dstPort bounded to 0..65535 by validPort
		return buf.Bytes()
	}
	// LOCAL command + AF_UNSPEC: the backend uses the real socket addresses.
	buf.WriteByte(0x20) // version 2 | LOCAL command (0x00)
	buf.WriteByte(0x00) // AF_UNSPEC
	_ = binary.Write(buf, binary.BigEndian, uint16(0))
	return buf.Bytes()
}

// IsTrustedProxySource returns true if the peer IP is allowed to provide
// PROXY protocol headers. Controlled by top-level upstream_trust (or legacy
// proxy.upstream_trust):
//   - enabled: must be true to trust any header
//   - trusted_cidrs / trusted_upstream_sources.static_cidrs: explicit CIDRs
//
// Fail-open: nil config, disabled, empty CIDRs, or invalid IP all return false.
// Parity with Python proxy.py _is_trusted_proxy_source() (Phase 200a / 878c).
func IsTrustedProxySource(ip string, cfg *config.Config) bool {
	if cfg == nil || !cfg.UpstreamTrustEnabled() {
		return false
	}

	cidrs := config.BuildTrustedCIDRs(cfg)
	if len(cidrs) == 0 {
		return false
	}

	return isTrustedIP(ip, cidrs)
}

// IsTrustedProxySourceCIDRs returns true if the peer IP is within any of the
// provided CIDRs.  Used when the trusted CIDR list is populated dynamically
// (e.g. from NetBox) rather than from static config.
//
// Fail-open: empty CIDRs or invalid IP returns false.
func IsTrustedProxySourceCIDRs(ip string, cidrs []string) bool {
	if len(cidrs) == 0 {
		return false
	}
	return isTrustedIP(ip, cidrs)
}

// isTrustedIP checks whether addr is contained in any of the CIDRs.
// Handles IPv4, IPv6, IPv4-mapped IPv6 (::ffff:192.0.2.1), and interface zone IDs (fe80::1%eth0).
// Invalid IPs and malformed CIDRs are silently skipped (fail-open).
func isTrustedIP(ip string, cidrs []string) bool {
	// Strip interface zone index if present (e.g. fe80::1%eth0 -> fe80::1)
	if idx := strings.IndexByte(ip, '%'); idx != -1 {
		ip = ip[:idx]
	}

	addr := net.ParseIP(ip)
	if addr == nil {
		return false
	}

	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			// Skip malformed CIDRs — fail-open on this entry.
			continue
		}
		if ipNet.Contains(addr) {
			return true
		}
		// If addr is an IPv4 address, check if ipNet is an IPv4-mapped IPv6 CIDR
		if a4 := addr.To4(); a4 != nil && len(ipNet.IP) == 16 {
			if ipNet.Contains(addr.To16()) {
				return true
			}
		}
	}

	return false
}

// ReadProxyProtocol parses a PROXY protocol v1 header from buf.
// Spec: HAProxy proxy-protocol.txt section 2.1
// - Maximum line length is 107 characters (including CRLF).
// - Transport protocol must be TCP4, TCP6, or UNKNOWN.
// - Returns (realClientIP, true) if the header is valid.
// - Returns ("", false) if not a PROXY protocol header.
// Never panics. Fails open.
func ReadProxyProtocol(buf []byte) (clientIP string, ok bool) {
	s := string(buf)
	crlfIdx := strings.Index(s, "\r\n")
	if crlfIdx < 0 || crlfIdx > 107 {
		return "", false
	}
	if !strings.HasPrefix(s, "PROXY ") {
		return "", false
	}
	line := s[:crlfIdx]
	parts := strings.Fields(line)
	// PROXY TCP4 <src_ip> <dst_ip> <src_port> <dst_port>
	if len(parts) < 2 {
		return "", false
	}
	if parts[1] == "UNKNOWN" {
		return "", false
	}
	if parts[1] != "TCP4" && parts[1] != "TCP6" {
		return "", false
	}
	if len(parts) != 6 {
		return "", false
	}

	srcIP := net.ParseIP(parts[2])
	dstIP := net.ParseIP(parts[3])
	if srcIP == nil || dstIP == nil {
		return "", false
	}

	switch parts[1] {
	case "TCP4":
		if srcIP.To4() == nil || dstIP.To4() == nil {
			return "", false
		}
	case "TCP6":
		if srcIP.To4() != nil || dstIP.To4() != nil {
			return "", false
		}
	default:
		return "", false
	}

	srcPort, err1 := strconv.Atoi(parts[4])
	dstPort, err2 := strconv.Atoi(parts[5])
	if err1 != nil || err2 != nil || !validPort(srcPort) || !validPort(dstPort) {
		return "", false
	}

	return srcIP.String(), true
}

// PROXY protocol v2 binary signature (12 bytes).
// Spec: https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt (section 2.2)
var v2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

const (
	v2MinHeaderSize = 16 // 12 (sig) + 1 (cmd/ver) + 1 (family) + 2 (addr_len)
	v2CmdPROXY      = 0x01
	v2CmdLOCAL      = 0x00
	v2FamTCPv4      = 0x11
	v2FamTCPv6      = 0x21
)

// ReadProxyProtocolV2 parses a PROXY protocol v2 binary header from buf.
// Returns the source (client) IP if valid, ("", false) otherwise.
// Never panics. Fails open. Does not advance any buffer — use
// ReadProxyProtocolV2WithLength for that.
func ReadProxyProtocolV2(buf []byte) (clientIP string, ok bool) {
	ip, ok, _ := ReadProxyProtocolV2WithLength(buf)
	if !ok || ip == "" {
		return "", false
	}
	return ip, true
}

// ReadProxyProtocolV2WithLength is like ReadProxyProtocolV2 but also returns
// the total header length in bytes. The caller uses this to advance past the
// v2 header before parsing the TLS ClientHello.
//
// Returns:
//   - clientIP: source IP string (empty if not valid)
//   - ok: true if a valid v2 PROXY header was parsed
//   - headerLen: total bytes of the v2 header (0 if !ok)
func ReadProxyProtocolV2WithLength(buf []byte) (clientIP string, ok bool, headerLen int) {
	// Minimum: 12-byte signature + 4 bytes (cmd, family, 2-byte addr_len)
	if len(buf) < v2MinHeaderSize {
		return "", false, 0
	}

	// Check 12-byte signature
	if !bytes.Equal(buf[:12], v2Signature) {
		return "", false, 0
	}

	cmdVer := buf[12]
	// Version must be 2 (high nibble)
	if (cmdVer >> 4) != 0x02 {
		return "", false, 0
	}
	command := cmdVer & 0x0F

	// Address length (big-endian)
	addrLen := int(binary.BigEndian.Uint16(buf[14:16]))

	// Buffer must contain at least that many bytes after the 16-byte prefix.
	if len(buf) < v2MinHeaderSize+addrLen {
		return "", false, 0
	}

	headerLen = v2MinHeaderSize + addrLen

	// LOCAL command per HAProxy spec 2.2:
	// "The LOCAL command is used for health checks and internally generated connections.
	// The receiver MUST discard the header and use the real connection's addresses."
	// Returning ok=true with clientIP="" signals the caller to strip headerLen bytes
	// while retaining the underlying socket address.
	if command == v2CmdLOCAL {
		return "", true, headerLen
	}

	// Must be PROXY command
	if command != v2CmdPROXY {
		return "", false, 0
	}

	family := buf[13]

	// Parse addresses based on family
	var srcIP net.IP

	switch family {
	case v2FamTCPv4:
		// IPv4: 4 bytes src + 4 bytes dst + 2 bytes src port + 2 bytes dst port
		if addrLen < 12 {
			return "", false, 0
		}
		srcIP = net.IPv4(buf[16], buf[17], buf[18], buf[19])

	case v2FamTCPv6:
		// IPv6: 16 bytes src + 16 bytes dst + 2 bytes src port + 2 bytes dst port
		if addrLen < 36 {
			return "", false, 0
		}
		srcIP = make(net.IP, 16)
		copy(srcIP, buf[16:32])

	default:
		// UNSPEC or unknown — cannot extract IP
		return "", false, 0
	}

	if srcIP == nil {
		return "", false, 0
	}

	return srcIP.String(), true, headerLen
}
