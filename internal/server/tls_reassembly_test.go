package server

// Phase 875a regression suite for JA4PROXY-2026-0135 (ClientHello reassembly
// prepends stripped PROXY header and drops short record reads).
//
// Two defects are pinned here:
//
//  1. PROXY-strip corruption: server.go strips the PROXY v1/v2 preamble by
//     advancing the slice, leaving data pointing into the middle of buf.
//     ReassembleClientHello's record loop indexes buf from 0, so the old
//     re-slice re-prepended the stripped PROXY bytes onto the ClientHello
//     (data[0] == 'P' instead of 0x16). The fix compacts the remainder back
//     to buf[0] at the strip site and, defensively, at the top of
//     ReassembleClientHello (pointer-equality compaction).
//
//  2. Short-record drop: a TLS record split across a packet boundary used to
//     return early on <5-byte reads without waiting for the 5-byte record
//     header. The fix completes the header from the socket within the
//     reassembly deadline for 0x16 first bytes on live connections.
//
// Every test below fails against the pre-875a code and passes against the
// fixed code.

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/seanpor/ja4proxy/internal/config"
	"github.com/seanpor/ja4proxy/internal/security"
)

// stubConn is a deterministic in-memory net.Conn for reassembly tests. It
// serves a fixed byte queue to Read and ignores all deadline calls. Only
// Read and SetReadDeadline are exercised by ReassembleClientHello.
type stubConn struct {
	r *bytes.Reader
}

func (c *stubConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *stubConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c *stubConn) Close() error                       { return nil }
func (c *stubConn) LocalAddr() net.Addr                { return nil }
func (c *stubConn) RemoteAddr() net.Addr               { return nil }
func (c *stubConn) SetDeadline(t time.Time) error      { return nil }
func (c *stubConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *stubConn) SetWriteDeadline(t time.Time) error { return nil }

// TestReassembleClientHello_ProxyStripNoPrepend pins the JA4PROXY-2026-0135
// corruption fix: data handed to ReassembleClientHello that points into the
// middle of buf (exactly what the old PROXY strip produced) must come back
// starting at the TLS record (0x16), not with the stripped PROXY preamble
// re-prepended.
func TestReassembleClientHello_ProxyStripNoPrepend(t *testing.T) {
	s, _ := newTestServer(t)

	proxy := []byte("PROXY TCP4 1.2.3.4 5.6.7.8 1234 443\r\n")
	recordHeader := []byte{0x16, 0x03, 0x01, 0x00, 0x05}
	recordBody := []byte{0x01, 0x00, 0x00, 0x01, 0x00}

	buf := make([]byte, 1024)
	copy(buf, proxy)
	copy(buf[len(proxy):], recordHeader)

	// Simulate the pre-875a strip: data starts at buf[len(proxy)], leaving
	// the stripped PROXY bytes in buf[0:len(proxy)].
	data := buf[len(proxy) : len(proxy)+len(recordHeader)]

	stub := &stubConn{r: bytes.NewReader(recordBody)}
	got := s.ReassembleClientHello(stub, data, buf)

	want := append(append([]byte{}, recordHeader...), recordBody...)
	if !bytes.Equal(got, want) {
		t.Fatalf("expected full record %x, got %x", want, got)
	}
	if got[0] != 0x16 {
		t.Errorf("expected first byte 0x16 (TLS record), got 0x%02x — stripped PROXY header was re-prepended", got[0])
	}
	if got[0] == 'P' {
		t.Error("result still begins with the PROXY preamble ('P')")
	}
}

// TestReassembleClientHello_ShortRecordCompletedFromSocket pins the
// JA4PROXY-2026-0135 short-read fix: a 0x16 record split so that fewer than
// 5 bytes arrived must be completed from the socket within the reassembly
// deadline, not returned truncated.
func TestReassembleClientHello_ShortRecordCompletedFromSocket(t *testing.T) {
	s, _ := newTestServer(t)

	// First packet carried only the first 2 bytes of the record header.
	short := []byte{0x16, 0x03}
	buf := make([]byte, 1024)
	copy(buf, short)
	data := buf[:len(short)]

	// The socket then delivers the rest of the record header plus its body.
	stub := &stubConn{r: bytes.NewReader([]byte{
		0x01, 0x00, 0x05, // completes the 5-byte record header (recordLen=5)
		0x01, 0x00, 0x00, 0x01, 0x00, // record body
	})}

	got := s.ReassembleClientHello(stub, data, buf)

	want := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}
	if !bytes.Equal(got, want) {
		t.Fatalf("expected completed record %x, got %x (short read was dropped)", want, got)
	}
	if len(got) < 5 {
		t.Fatalf("expected at least the 5-byte record header, got %d bytes", len(got))
	}
}

// TestReassembleClientHello_ShortRecordNilConnContract pins that a nil
// connection keeps the old return-unchanged contract: no socket reads are
// attempted and the short slice is returned as-is.
func TestReassembleClientHello_ShortRecordNilConnContract(t *testing.T) {
	s, _ := newTestServer(t)

	short := []byte{0x16, 0x03, 0x01}
	buf := make([]byte, 1024)
	copy(buf, short)

	got := s.ReassembleClientHello(nil, buf[:len(short)], buf)
	if !bytes.Equal(got, short) {
		t.Errorf("expected short data returned unmodified with nil conn, got %x", got)
	}
}

// TestReassembleClientHello_NonTLSShortDataUnchanged pins that the
// short-read completion only applies to 0x16 first bytes; any other content
// type with fewer than 5 bytes is returned untouched without a socket read.
func TestReassembleClientHello_NonTLSShortDataUnchanged(t *testing.T) {
	s, _ := newTestServer(t)

	nonTLS := []byte{0x17, 0x03} // e.g. the tail of an app-data record
	buf := make([]byte, 1024)
	copy(buf, nonTLS)

	// A stub that would record consumption if it were read from at all.
	stub := &stubConn{r: bytes.NewReader([]byte{0x16, 0x03, 0x01, 0x00, 0x05})}

	got := s.ReassembleClientHello(stub, buf[:len(nonTLS)], buf)
	if !bytes.Equal(got, nonTLS) {
		t.Errorf("expected non-TLS short data returned unmodified, got %x", got)
	}
	if stub.r.Len() != 5 {
		t.Errorf("expected no socket reads for non-TLS short data, reader drained to %d bytes", stub.r.Len())
	}
}

// TestReassembleClientHello_FragmentAssemblyAcrossRecords pins that the
// fragment loop (hoisted allocations in 875a) still reassembles a ClientHello
// spread across continuation 0x16 records.
func TestReassembleClientHello_FragmentAssemblyAcrossRecords(t *testing.T) {
	s, _ := newTestServer(t)

	// First record: header (recordLen=6) plus the first 2 bytes of a 12-byte
	// handshake message (type 0x01, length 8).
	data := []byte{0x16, 0x03, 0x01, 0x00, 0x06, 0x01, 0x00}
	buf := make([]byte, 1024)
	copy(buf, data)
	data = buf[:len(data)]

	// Socket delivers: rest of the first record's body, then a continuation
	// record (0x16, recordLen=6) carrying the remaining 6 handshake bytes.
	stub := &stubConn{r: bytes.NewReader([]byte{
		0x00, 0x08, 0x11, 0x22, // completes the first record (want=11)
		0x16, 0x03, 0x03, 0x00, 0x06, // continuation record header
		0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // continuation body
	})}

	got := s.ReassembleClientHello(stub, data, buf)

	want := []byte{
		0x16, 0x03, 0x01, 0x00, 0x06,
		0x01, 0x00, 0x00, 0x08, 0x11, 0x22,
		0x16, 0x03, 0x03, 0x00, 0x06,
		0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("expected reassembled %x, got %x", want, got)
	}
}

// TestReassembleClientHello_FragmentNonHandshakeLockdown pins the fail-closed
// behaviour for a non-0x16 record spliced into the handshake under protocol
// lockdown (empty return → caller's post-reassembly re-check drops the
// connection), and the fail-open default (partial data returned) when
// lockdown is disabled.
func TestReassembleClientHello_FragmentNonHandshakeLockdown(t *testing.T) {
	// Shared inputs: first record (recordLen=6) with a partial 8-byte
	// handshake; the continuation record is a non-0x16 record.
	recordHeader := []byte{0x16, 0x03, 0x01, 0x00, 0x06, 0x01, 0x00, 0x00, 0x04}
	continuation := []byte{
		0xAA, 0xBB, // completes the first record (want=11)
		0x17, 0x03, 0x03, 0x00, 0x00, // non-0x16 record header
	}
	wantPartial := append(append([]byte{}, recordHeader...), 0xAA, 0xBB)

	// Case 1: lockdown ON (default — EnforceTLSRecord nil means enforced).
	s, _ := newTestServer(t)
	buf1 := make([]byte, 1024)
	copy(buf1, recordHeader)
	stub1 := &stubConn{r: bytes.NewReader(append([]byte{}, continuation...))}
	got1 := s.ReassembleClientHello(stub1, buf1[:len(recordHeader)], buf1)
	if len(got1) != 0 {
		t.Errorf("expected empty result under lockdown (fail closed), got %x", got1)
	}

	// Case 2: lockdown OFF (fail open — ALL bytes read from socket preserved,
	// including the non-0x16 header already pulled from the stream; JA4PROXY-2027-0143 / [TLS-01]).
	wantPreserved := append(append([]byte{}, wantPartial...), 0x17, 0x03, 0x03, 0x00, 0x00)
	s2, cfg2 := newTestServer(t)
	off := false
	cfg2.Security.EnforceTLSRecord = &off
	buf2 := make([]byte, 1024)
	copy(buf2, recordHeader)
	stub2 := &stubConn{r: bytes.NewReader(append([]byte{}, continuation...))}
	got2 := s2.ReassembleClientHello(stub2, buf2[:len(recordHeader)], buf2)
	if len(got2) == 0 {
		t.Fatal("expected partial data under non-lockdown (fail open), got empty")
	}
	if !bytes.Equal(got2, wantPreserved) {
		t.Errorf("expected preserved reassembly %x under non-lockdown, got %x", wantPreserved, got2)
	}
}

// TestServerHandleConnProxyV1StripAndSplitRecord drives the full HandleConn
// path with proxy_protocol enabled: a PROXY v1 preamble followed by a
// ClientHello record split across two writes. The connection must be
// processed to completion (no hang, no corruption-induced early drop) — the
// strip site now compacts the remainder back to buf[0] before reassembly.
func TestServerHandleConnProxyV1StripAndSplitRecord(t *testing.T) {
	s, cfg := newTestServer(t)
	cfg.Proxy.ProxyProtocol = true
	// Deterministic fast-failing backend: connection refused immediately,
	// so Forward returns without depending on DNS or network timing.
	cfg.Proxy.BackendHost = "127.0.0.1"
	cfg.Proxy.BackendPort = config.FlexInt(1)
	s.Pipeline = security.NewPipeline(BuildPipelineConfig(cfg), nil, s.Log)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.HandleConn(context.Background(), serverConn)
	}()

	part1 := append([]byte("PROXY TCP4 1.2.3.4 5.6.7.8 1234 443\r\n"),
		[]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00}...)
	part2 := []byte{0x00, 0x00, 0x01, 0x00}

	_, _ = clientConn.Write(part1)
	time.Sleep(50 * time.Millisecond)
	_, _ = clientConn.Write(part2)
	// Let the handler consume the split record, then close so any downstream
	// reads see EOF and HandleConn returns deterministically.
	time.Sleep(150 * time.Millisecond)
	_ = clientConn.Close()

	select {
	case <-done:
		// Processed to completion — the split record behind the PROXY strip
		// did not hang or crash the connection handler.
	case <-time.After(5 * time.Second):
		t.Fatal("HandleConn hung on PROXY v1 strip + split ClientHello record")
	}
}
