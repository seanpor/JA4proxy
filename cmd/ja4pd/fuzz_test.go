// Phase 137 — Advanced Adversarial Fuzzing.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/seanpor/ja4proxy/internal/config"
	proxypkg "github.com/seanpor/ja4proxy/internal/proxy"
	"github.com/seanpor/ja4proxy/internal/security"
	tlsparse "github.com/seanpor/ja4proxy/internal/tls"
	"github.com/sirupsen/logrus"
)

func seedAdversarialCorpus(f *testing.F) {
	f.Helper()
	roots := []string{
		"../../tests/adversarial/corpus",
		"tests/adversarial/corpus",
	}
	for _, root := range roots {
		matches, err := filepath.Glob(filepath.Join(root, "*.bin"))
		if err != nil || len(matches) == 0 {
			continue
		}
		for _, p := range matches {
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			f.Add(data)
		}
		return
	}
}

func FuzzClientHello(f *testing.F) {
	seedAdversarialCorpus(f)
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ParseClientHello panicked: %v", r)
			}
		}()
		_, _ = tlsparse.ParseClientHello(data)
	})
}

func FuzzReadProxyProtocol(f *testing.F) {
	f.Add([]byte("PROXY TCP4 1.2.3.4 5.6.7.8 1234 443\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ReadProxyProtocol panicked: %v", r)
			}
		}()
		_, _ = proxypkg.ReadProxyProtocol(data)
	})
}

func FuzzReadProxyProtocolV2(f *testing.F) {
	f.Add([]byte{
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
		0x21, 0x11, 0x00, 0x0C, 1, 2, 3, 4, 5, 6, 7, 8, 0x04, 0xD2, 0x01, 0xBB,
	})
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ReadProxyProtocolV2 panicked: %v", r)
			}
		}()
		_, _ = proxypkg.ReadProxyProtocolV2(data)
		_, _, _ = proxypkg.ReadProxyProtocolV2WithLength(data)
	})
}

// buildMultiRecordClientHelloSeed builds a 2-record TLS ClientHello exceeding
// the 16 KiB single-record limit (e.g., PQ key_share / large padding extension).
func buildMultiRecordClientHelloSeed(sni string, paddingLen int) []byte {
	var exts []byte
	// SNI extension (0x0000)
	sniExtLen := 2 + 1 + 2 + len(sni)
	exts = append(exts, 0x00, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(sniExtLen))
	exts = binary.BigEndian.AppendUint16(exts, uint16(1+2+len(sni)))
	exts = append(exts, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sni)))
	exts = append(exts, sni...)
	// supported_versions (0x002b) advertising TLS 1.3
	exts = append(exts, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04)
	// padding extension (0x0015) pushing ClientHello across 2 TLS records
	exts = append(exts, 0x00, 0x15)
	exts = binary.BigEndian.AppendUint16(exts, uint16(paddingLen))
	exts = append(exts, make([]byte, paddingLen)...)

	var body []byte
	body = append(body, 0x03, 0x03)          // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00) // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	const maxRec = 16384
	var wire []byte
	for off := 0; off < len(hs); off += maxRec {
		end := off + maxRec
		if end > len(hs) {
			end = len(hs)
		}
		chunk := hs[off:end]
		wire = append(wire, 0x16, 0x03, 0x01)
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(chunk)))
		wire = append(wire, chunk...)
	}
	return wire
}

func FuzzFragmentation(f *testing.F) {
	f.Add([]byte{
		0x16, 0x03, 0x01, 0x00, 0x2D, // TLS Handshake, 1.0, len 45
		0x01, 0x00, 0x00, 0x29, // ClientHello, len 41
		0x03, 0x03, // TLS 1.2
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
		0x00,                   // sid
		0x00, 0x02, 0x13, 0x01, // ciphers
		0x01, 0x00, // comp
	}, 10)
	multiSeed := buildMultiRecordClientHelloSeed("pq-multi.example.com", 20000)
	f.Add(multiSeed, 2)
	f.Add(multiSeed, 16389)

	f.Fuzz(func(t *testing.T, data []byte, splitIdx int) {
		if len(data) < 10 || len(data) > 65536 || splitIdx <= 0 || splitIdx >= len(data) {
			return
		}
		origInfo, parseErr := tlsparse.ParseClientHello(data)
		// Step 5a (Phase 875c) unconditionally drops SSLv3 (0x0300), so only
		// non-SSLv3 valid ClientHellos are expected to reach the backend.
		isSSLv3 := origInfo != nil && (origInfo.LegacyVersion == 0x0300 || tlsparse.EffectiveTLSVersion(origInfo) == 0x0300)
		expectParity := parseErr == nil && origInfo != nil && !isSSLv3

		logger := logrus.New()
		logger.SetOutput(io.Discard)
		cfg := &config.Config{}
		cfg.Proxy.BufferSize = 65536
		cfg.Proxy.ReadTimeout = 2
		cfg.Proxy.ProxyProtocol = false
		no := false
		cfg.Security.EnforceTLSRecord = &no

		bl, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer bl.Close()
		receivedCh := make(chan []byte, 1)
		go func() {
			c, err := bl.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if expectParity {
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				got, _ := io.ReadAll(io.LimitReader(c, int64(len(data))+1024))
				receivedCh <- got
			}
		}()

		host, portStr, _ := net.SplitHostPort(bl.Addr().String())
		port, _ := strconv.Atoi(portStr)
		cfg.Proxy.BackendHost = host
		cfg.Proxy.BackendPort = config.FlexInt(port)

		p := &proxy{
			cfg:      cfg,
			log:      logger,
			pipeline: security.NewPipeline(&security.PipelineConfig{TLSEnforcerDisabled: true}, nil, logger),
		}

		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer l.Close()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			c, err := l.Accept()
			if err != nil {
				return
			}
			p.handleConn(ctx, c)
		}()

		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			return
		}
		defer conn.Close()

		_, _ = conn.Write(data[:splitIdx])
		time.Sleep(1 * time.Millisecond)
		_, _ = conn.Write(data[splitIdx:])
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}

		if expectParity {
			select {
			case got := <-receivedCh:
				if !bytes.Equal(got, data) {
					t.Fatalf("fragmented replay mismatch: got %d bytes, want %d (splitIdx=%d)", len(got), len(data), splitIdx)
				}
				gotInfo, gerr := tlsparse.ParseClientHello(got)
				if gerr != nil {
					t.Fatalf("backend bytes failed ParseClientHello: %v", gerr)
				}
				if gotInfo.SNI != origInfo.SNI {
					t.Fatalf("SNI mismatch after fragmentation: got %q, want %q", gotInfo.SNI, origInfo.SNI)
				}
				if gotJA4, wantJA4 := tlsparse.ComputeJA4(gotInfo), tlsparse.ComputeJA4(origInfo); gotJA4 != wantJA4 {
					t.Fatalf("JA4 mismatch after fragmentation: got %q, want %q", gotJA4, wantJA4)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for backend bytes on valid ClientHello (len=%d, splitIdx=%d)", len(data), splitIdx)
			}
		}
		<-doneCh
	})
}

func FuzzProtocolSmuggling(f *testing.F) {
	// Seed with non-TLS protocols
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2\r\n"))
	f.Add([]byte("220 smtp.example.com ESMTP Postfix\r\n"))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}) // Valid TLS to compare

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 || len(data) > 4096 {
			return
		}

		logger := logrus.New()
		logger.SetOutput(io.Discard)
		cfg := &config.Config{}
		cfg.Proxy.BufferSize = 4096
		cfg.Proxy.ReadTimeout = 1
		cfg.Proxy.ProxyProtocol = false
		yes := true
		cfg.Security.EnforceTLSRecord = &yes

		bl, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer bl.Close()

		// Capture backend data
		receivedCh := make(chan []byte, 1)
		beDone := make(chan struct{})
		go func() {
			defer close(beDone)
			c, err := bl.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
			buf := make([]byte, 4096)
			n, _ := c.Read(buf)
			if n > 0 {
				receivedCh <- buf[:n]
			}
		}()

		host, portStr, _ := net.SplitHostPort(bl.Addr().String())
		port, _ := strconv.Atoi(portStr)
		cfg.Proxy.BackendHost = host
		cfg.Proxy.BackendPort = config.FlexInt(port)

		p := &proxy{
			cfg:      cfg,
			log:      logger,
			pipeline: security.NewPipeline(&security.PipelineConfig{TLSEnforcerDisabled: true}, nil, logger),
		}

		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			_ = bl.Close()
			<-beDone
			return
		}

		ctx, cancel := context.WithCancel(context.Background())
		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			c, err := l.Accept()
			if err != nil {
				return
			}
			p.handleConn(ctx, c)
		}()

		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			cancel()
			_ = l.Close()
			_ = bl.Close()
			<-doneCh
			<-beDone
			return
		}

		_, _ = conn.Write(data)

		// Under EnforceTLSRecord=true, any non-0x16 first byte MUST forward 0 bytes.
		if data[0] != 0x16 {
			select {
			case d := <-receivedCh:
				_ = conn.Close()
				cancel()
				_ = l.Close()
				_ = bl.Close()
				<-doneCh
				<-beDone
				t.Fatalf("Protocol smuggling successful! Backend received %d bytes: %x", len(d), d)
			case <-time.After(20 * time.Millisecond):
				// OK
			}
		}
		_ = conn.Close()
		cancel()
		_ = l.Close()
		_ = bl.Close()
		<-doneCh
		<-beDone
	})
}
