package server

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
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

	lockdown := s.Cfg != nil && s.Cfg.Security.ProtocolLockdownEnabled()

	// JA4PROXY-2026-0135: a TLS record split across a packet boundary must
	// be completed from the socket within the reassembly deadline instead of
	// being returned truncated. Only attempted for a 0x16 first byte with a
	// live connection (nil-conn and non-TLS callers keep the old
	// return-unchanged contract).
	if len(data) >= 1 && data[0] == 0x16 && len(data) < 5 && clientConn != nil {
		shortDeadline := time.Now().Add(200 * time.Millisecond)
		for len(data) < 5 {
			if time.Now().After(shortDeadline) {
				break
			}
			_ = clientConn.SetReadDeadline(shortDeadline)
			offset := len(data)
			if offset >= cap(buf) {
				break
			}
			end := 5
			if end > cap(buf) {
				end = cap(buf)
			}
			m, err := clientConn.Read(buf[offset:end])
			if m > 0 {
				data = buf[:offset+m]
			}
			if err != nil {
				break
			}
		}
	}

	if len(data) < 5 {
		return data
	}

	recordLen := int(data[3])<<8 | int(data[4])
	want := 5 + recordLen
	const firstRecordCap = 65536
	if want > firstRecordCap {
		want = firstRecordCap
	}

	deadline := time.Now().Add(200 * time.Millisecond)
	for len(data) < want {
		if time.Now().After(deadline) {
			break
		}
		_ = clientConn.SetReadDeadline(deadline)
		offset := len(data)
		if offset >= cap(buf) {
			break
		}
		end := want
		if end > cap(buf) {
			end = cap(buf)
		}
		m, err := clientConn.Read(buf[offset:end])
		if m > 0 {
			data = buf[:offset+m]
		}
		if err != nil {
			break
		}
	}

	if len(data) >= 9 && data[0] == 0x16 && data[5] == 0x01 {
		handshakeLen := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
		totalHandshakeWanted := 4 + handshakeLen
		currentHandshake := len(data) - 5

		const maxReassemblyBytes = 65536

		// JA4PROXY-2026-0135: hoist fragment allocations out of the loop —
		// one 5-byte header and one 16384-byte body buffer (nextLen is
		// bounded by the 16384 break below).
		header := make([]byte, 5)
		body := make([]byte, 16384)

		for currentHandshake < totalHandshakeWanted {
			if len(data) >= maxReassemblyBytes || time.Now().After(deadline) {
				break
			}

			_ = clientConn.SetReadDeadline(deadline)
			if _, err := io.ReadFull(clientConn, header); err != nil {
				break
			}

			if header[0] != 0x16 {
				if s.Log != nil {
					s.Log.WithField("content_type", header[0]).
						Debug("reassembly: non-handshake record during fragment assembly")
				}
				if lockdown {
					// JA4PROXY-2026-0135: fail closed under protocol
					// lockdown — a non-TLS record spliced into the
					// handshake invalidates it entirely. The caller's
					// post-reassembly lockdown re-check drops the
					// connection on the empty return.
					_ = clientConn.SetReadDeadline(time.Time{})
					return data[:0]
				}
				break
			}

			nextLen := int(header[3])<<8 | int(header[4])
			if nextLen == 0 || nextLen > 16384 {
				break
			}

			if _, err := io.ReadFull(clientConn, body[:nextLen]); err != nil {
				break
			}

			data = append(data, header...)
			data = append(data, body[:nextLen]...)
			currentHandshake += nextLen
		}
	}

	_ = clientConn.SetReadDeadline(time.Time{})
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

