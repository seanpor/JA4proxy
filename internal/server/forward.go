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
	"sync/atomic"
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

// forwardBufPool pools 16 KiB + 5 byte buffers (one maximum TLS record) for
// steady-state forwarding, halving userspace memory vs two 32 KiB buffers
// per connection while preserving per-read idle deadlines without allocating
// pipe2 FDs per direction (Phase 880c, [MEM-03]).
var forwardBufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 16389)
		return &b
	},
}

func (s *Server) Forward(clientConn net.Conn, initialData []byte, srcIP string, srcPort int) {
	s.Mu.RLock()
	cfg := s.Cfg
	s.Mu.RUnlock()

	backendAddr := net.JoinHostPort(cfg.Proxy.BackendHost, fmt.Sprintf("%d", cfg.Proxy.BackendPort.Int()))
	connTimeout := time.Duration(cfg.Proxy.ConnectionTimeout) * time.Second
	if connTimeout <= 0 {
		connTimeout = 5 * time.Second
	}
	readTimeout := time.Duration(cfg.Proxy.ReadTimeout) * time.Second
	if readTimeout <= 0 {
		readTimeout = 30 * time.Second
	}
	writeTimeout := time.Duration(cfg.Proxy.WriteTimeout) * time.Second
	if writeTimeout <= 0 {
		writeTimeout = 5 * time.Second
	}
	writeProxyProtocol := cfg.Proxy.WriteProxyProtocol
	writeProxyProtocolVersion := cfg.Proxy.WriteProxyProtocolVersion
	sourceIPs := cfg.Backend.SourceIPs
	dialer := net.Dialer{Timeout: connTimeout}
	if n := len(sourceIPs); n > 0 {
		idx := s.egressIdx.Add(1) - 1
		if localIP := net.ParseIP(strings.TrimSpace(sourceIPs[idx%uint64(n)])); localIP != nil {
			dialer.LocalAddr = &net.TCPAddr{IP: localIP, Port: 0}
			setBindAddressNoPort(&dialer)
		}
	}

	t3 := time.Now()
	backendConn, err := dialer.Dial("tcp", backendAddr)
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

	// Phase 880c ([MEM-03]): bound initial PROXY header and ClientHello writes
	// so a stalled upstream can never hang goroutines indefinitely.
	if writeProxyProtocol {
		var dstIP net.IP
		dstPort := 0
		if la, ok := clientConn.LocalAddr().(*net.TCPAddr); ok {
			dstIP = la.IP
			dstPort = la.Port
		}
		hdr := proxypkg.BuildBackendProxyHeader(writeProxyProtocolVersion, net.ParseIP(srcIP), srcPort, dstIP, dstPort)
		_ = backendConn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := backendConn.Write(hdr); err != nil {
			metrics.ConnectionErrorsTotal.WithLabelValues(ClassifyConnError("backend_proxy_header", err)).Inc()
			s.Log.WithError(err).Warn("proxy: write PROXY header to backend failed")
			return
		}
	}

	_ = backendConn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := backendConn.Write(initialData); err != nil {
		metrics.ConnectionErrorsTotal.WithLabelValues(ClassifyConnError("backend_write", err)).Inc()
		s.Log.WithError(err).Warn("proxy: write initial data to backend failed")
		return
	}
	_ = backendConn.SetWriteDeadline(time.Time{})
	initialData = nil

	// Phase 880c ([MEM-03]) + Phase 306 + JA4PROXY-2026-0068:
	// Use locally captured readTimeout/writeTimeout refreshed on every Read/Write
	// so idle connections are reaped promptly without cutting off active >30s
	// TLS transfers, while propagating TCP half-close via CloseWrite() with a
	// bounded drain deadline (and avoiding Go splice pipe2 FD/memory overhead).
	const halfCloseDrain = 15 * time.Second
	var halfCloseExpiry atomic.Int64
	nextReadDeadline := func() (time.Time, bool) {
		now := time.Now()
		d := now.Add(readTimeout)
		if exp := halfCloseExpiry.Load(); exp != 0 {
			expTime := time.Unix(0, exp)
			if !now.Before(expTime) {
				return time.Time{}, false
			}
			if d.After(expTime) {
				return expTime, true
			}
		}
		return d, true
	}

	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		bp := forwardBufPool.Get().(*[]byte)
		defer forwardBufPool.Put(bp)
		buf := *bp
		for {
			rd, ok := nextReadDeadline()
			if !ok {
				_ = dst.Close()
				_ = src.Close()
				return
			}
			_ = src.SetReadDeadline(rd)
			n, rerr := src.Read(buf)
			if n > 0 {
				written := 0
				for written < n {
					_ = dst.SetWriteDeadline(time.Now().Add(writeTimeout))
					nw, werr := dst.Write(buf[written:n])
					written += nw
					if werr != nil || nw == 0 {
						_ = dst.Close()
						_ = src.Close()
						return
					}
				}
			}
			if rerr == io.EOF {
				halfCloseExpiry.CompareAndSwap(0, time.Now().Add(halfCloseDrain).UnixNano())
				if cw, ok := dst.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				// Ensure the peer reading the reverse direction wakes within halfCloseDrain.
				if exp := halfCloseExpiry.Load(); exp != 0 {
					_ = dst.SetReadDeadline(time.Unix(0, exp))
				}
				return
			}
			if rerr != nil {
				_ = dst.Close()
				_ = src.Close()
				return
			}
		}
	}

	go cp(backendConn, clientConn)
	go cp(clientConn, backendConn)
	wg.Wait()
	_ = clientConn.Close()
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
