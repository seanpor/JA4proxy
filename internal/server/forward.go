package server

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/seanpor/ja4proxy/internal/metrics"
	proxypkg "github.com/seanpor/ja4proxy/internal/proxy"
)

var BufferPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 32768)
		return &b
	},
}

func (s *Server) Forward(clientConn net.Conn, initialData []byte, srcIP string, srcPort int) {
	s.Mu.RLock()
	cfg := s.Cfg
	s.Mu.RUnlock()

	backendAddr := net.JoinHostPort(cfg.Proxy.BackendHost, fmt.Sprintf("%d", cfg.Proxy.BackendPort.Int()))

	t3 := time.Now()
	backendConn, err := net.DialTimeout("tcp", backendAddr,
		time.Duration(cfg.Proxy.ConnectionTimeout)*time.Second)
	t6 := time.Now()
	if os.Getenv("JA4PROXY_FORENSIC") == "true" {
		_, lport, _ := net.SplitHostPort(clientConn.RemoteAddr().String())
		if err == nil {
			_, bp, _ := net.SplitHostPort(backendConn.LocalAddr().String())
			s.Log.Warnf("TRACE [P] port=%s outbound=%s T3=%d T6=%d", lport, bp, t3.UnixNano(), t6.UnixNano())
		} else {
			s.Log.Warnf("TRACE [P] port=%s T3=%d T6=%d", lport, t3.UnixNano(), t6.UnixNano())
		}
	}
	if err != nil {
		metrics.ConnectionErrorsTotal.WithLabelValues(ClassifyConnError("backend_dial", err)).Inc()
		s.Log.WithError(err).WithField("backend", backendAddr).Warn("proxy: backend connect failed")
		return
	}
	defer backendConn.Close()

	if cfg.Proxy.WriteProxyProtocol {
		var dstIP net.IP
		dstPort := 0
		if la, ok := clientConn.LocalAddr().(*net.TCPAddr); ok {
			dstIP = la.IP
			dstPort = la.Port
		}
		hdr := proxypkg.BuildBackendProxyHeader(cfg.Proxy.WriteProxyProtocolVersion, net.ParseIP(srcIP), srcPort, dstIP, dstPort)
		if _, err := backendConn.Write(hdr); err != nil {
			metrics.ConnectionErrorsTotal.WithLabelValues(ClassifyConnError("backend_proxy_header", err)).Inc()
			s.Log.WithError(err).Warn("proxy: write PROXY header to backend failed")
			return
		}
	}

	if _, err := backendConn.Write(initialData); err != nil {
		s.Log.WithError(err).Warn("proxy: write initial data to backend failed")
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		bp := BufferPool.Get().(*[]byte)
		defer BufferPool.Put(bp)
		buf := *bp
		for {
			_ = src.SetReadDeadline(time.Now().Add(time.Duration(cfg.Proxy.ReadTimeout) * time.Second))
			n, rerr := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(time.Duration(cfg.Proxy.WriteTimeout) * time.Second))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		_ = dst.Close()
		_ = src.Close()
	}

	go cp(backendConn, clientConn)
	go cp(clientConn, backendConn)
	wg.Wait()
}

func (s *Server) ReassembleClientHello(clientConn net.Conn, data, buf []byte) []byte {
	// JA4PROXY-2026-0135: ensure data is backed by buf before any append so
	// the pooled buffer survives reassembly. Pointer equality is free on the
	// hot path — the no-PROXY path already passes buf[:n], and the PROXY
	// strip now compacts back to buf[0] at the call site.
	if len(buf) > 0 && len(data) > 0 && len(buf) >= len(data) && &data[0] != &buf[0] {
		n := copy(buf, data)
		data = buf[:n]
	}

	// JA4PROXY-2027-0144 ([MEM-06]): snapshot Cfg under Mu.RLock to prevent
	// data races with Server.Reload().
	s.Mu.RLock()
	cfg := s.Cfg
	s.Mu.RUnlock()
	lockdown := cfg != nil && cfg.Security.ProtocolLockdownEnabled()

	// Preserve nil-conn / non-TLS return-unchanged contract.
	if len(data) == 0 || data[0] != 0x16 {
		return data
	}

	const maxReassemblyBytes = 65536
	const maxTLSRecordLen = 16384

	var deadline time.Time
	deadlineSet := false
	defer func() {
		if deadlineSet && clientConn != nil {
			_ = clientConn.SetReadDeadline(time.Time{})
		}
	}()

	// ensureBytes reads directly into the single backing buffer so no bytes
	// pulled from clientConn are ever lost in detached temporary slices
	// (JA4PROXY-2027-0143 / [TLS-01]).
	ensureBytes := func(want int) bool {
		if want > maxReassemblyBytes {
			want = maxReassemblyBytes
		}
		if len(data) >= want {
			return true
		}
		if clientConn == nil {
			return false
		}
		if !deadlineSet {
			deadline = time.Now().Add(200 * time.Millisecond)
			deadlineSet = true
		}
		if want > cap(data) {
			grown := make([]byte, len(data), maxReassemblyBytes)
			copy(grown, data)
			data = grown
		}
		for len(data) < want {
			if time.Now().After(deadline) {
				break
			}
			_ = clientConn.SetReadDeadline(deadline)
			readCap := cap(data)
			if readCap > maxReassemblyBytes {
				readCap = maxReassemblyBytes
			}
			m, err := clientConn.Read(data[len(data):readCap])
			if m > 0 {
				data = data[:len(data)+m]
			}
			if err != nil {
				break
			}
		}
		return len(data) >= want
	}

	// Single-buffer iterative TLS record walker: handles TCP-coalesced partial
	// second records, 1-3 byte first handshake headers, and multi-record
	// post-quantum ClientHellos up to maxReassemblyBytes with zero byte loss.
	pos := 0
	var hsHdr [4]byte
	hsHdrFill := 0
	totalHandshakeWanted := -1
	handshakeAccum := 0

	for pos < maxReassemblyBytes {
		if !ensureBytes(pos + 5) {
			break
		}
		recType := data[pos]
		if recType != 0x16 {
			if pos > 0 {
				if s.Log != nil {
					s.Log.WithField("content_type", recType).
						Debug("reassembly: non-handshake record during fragment assembly")
				}
				if lockdown {
					// Fail closed under protocol lockdown — a non-TLS record
					// spliced into the handshake invalidates it entirely.
					return data[:0]
				}
			}
			break
		}
		recLen := int(data[pos+3])<<8 | int(data[pos+4])
		if recLen == 0 || recLen > maxTLSRecordLen {
			break
		}
		if pos+5+recLen > maxReassemblyBytes {
			_ = ensureBytes(maxReassemblyBytes)
			break
		}
		if !ensureBytes(pos + 5 + recLen) {
			break
		}
		payload := data[pos+5 : pos+5+recLen]
		if hsHdrFill < 4 {
			n := copy(hsHdr[hsHdrFill:], payload)
			hsHdrFill += n
			if hsHdrFill == 4 {
				if hsHdr[0] != 0x01 {
					break // first handshake message is not ClientHello
				}
				hsLen := int(hsHdr[1])<<16 | int(hsHdr[2])<<8 | int(hsHdr[3])
				totalHandshakeWanted = 4 + hsLen
			}
		}
		handshakeAccum += recLen
		pos += 5 + recLen
		if totalHandshakeWanted >= 0 && handshakeAccum >= totalHandshakeWanted {
			break
		}
	}

	return data
}

var proxyV2Preamble = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// ReassembleProxyHeader accumulates partial PROXY protocol v1 or v2 preambles across
// TCP packet boundaries, preventing premature connection drops under TLS protocol lockdown
// when legitimate upstreams split the header across TCP segments (JA4PROXY-2026-0111).
func (s *Server) ReassembleProxyHeader(clientConn net.Conn, data, buf []byte) []byte {
	if len(data) == 0 {
		return data
	}

	deadline := time.Now().Add(200 * time.Millisecond)

	// PROXY v1 partial detection
	isV1 := false
	if len(data) < 6 && strings.HasPrefix("PROXY ", string(data)) {
		isV1 = true
	} else if strings.HasPrefix(string(data), "PROXY ") {
		isV1 = true
	}

	if isV1 && !strings.Contains(string(data), "\r\n") {
		const maxV1Header = 107
		for !strings.Contains(string(data), "\r\n") && len(data) < maxV1Header {
			if time.Now().After(deadline) {
				break
			}
			_ = clientConn.SetReadDeadline(deadline)
			offset := len(data)
			if offset >= cap(buf) {
				break
			}
			m, err := clientConn.Read(buf[offset:])
			if m > 0 {
				data = buf[:offset+m]
			}
			if err != nil {
				break
			}
		}
		_ = clientConn.SetReadDeadline(time.Time{})
		return data
	}

	// PROXY v2 partial detection
	isV2 := false
	if len(data) < 12 && bytes.Equal(data, proxyV2Preamble[:len(data)]) {
		isV2 = true
	} else if len(data) >= 12 && bytes.Equal(data[:12], proxyV2Preamble) {
		isV2 = true
	}

	if isV2 {
		for len(data) < 16 {
			if time.Now().After(deadline) {
				break
			}
			_ = clientConn.SetReadDeadline(deadline)
			offset := len(data)
			if offset >= cap(buf) {
				break
			}
			m, err := clientConn.Read(buf[offset:])
			if m > 0 {
				data = buf[:offset+m]
			}
			if err != nil {
				break
			}
		}

		if len(data) >= 16 && bytes.Equal(data[:12], proxyV2Preamble) {
			addrLen := int(binary.BigEndian.Uint16(data[14:16]))
			want := 16 + addrLen
			if want > cap(buf) {
				want = cap(buf)
			}
			for len(data) < want {
				if time.Now().After(deadline) {
					break
				}
				_ = clientConn.SetReadDeadline(deadline)
				offset := len(data)
				if offset >= cap(buf) {
					break
				}
				m, err := clientConn.Read(buf[offset:])
				if m > 0 {
					data = buf[:offset+m]
				}
				if err != nil {
					break
				}
			}
		}
		_ = clientConn.SetReadDeadline(time.Time{})
		return data
	}

	return data
}
