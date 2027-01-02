package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/seanpor/ja4proxy/internal/config"
	tlsparse "github.com/seanpor/ja4proxy/internal/tls"
)

// buildTestClientHelloHandshake builds a valid TLS 1.3 ClientHello handshake
// message (4-byte handshake header + body) padded via a dummy extension so we
// can deterministically split it across multiple TLS records.
func buildTestClientHelloHandshake(sni string, targetBodyMinLen int) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)                         // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...)                // random
	body = append(body, 0x00)                               // session_id len
	body = append(body, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02) // cipher suites
	body = append(body, 0x01, 0x00)                         // compression methods

	var exts []byte
	// SNI extension (0x0000)
	if sni != "" {
		nameBytes := []byte(sni)
		listLen := 3 + len(nameBytes)
		extLen := 2 + listLen
		exts = append(exts, 0x00, 0x00, byte(extLen>>8), byte(extLen), byte(listLen>>8), byte(listLen), 0x00, byte(len(nameBytes)>>8), byte(len(nameBytes)))
		exts = append(exts, nameBytes...)
	}
	// supported_versions (0x002b): TLS 1.3 + TLS 1.2
	exts = append(exts, 0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03)
	// ALPN (0x0010): h2
	exts = append(exts, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2')
	// Padding extension (0x0015) to hit target size
	if padNeeded := targetBodyMinLen - len(body) - 2 - len(exts) - 4; padNeeded > 0 {
		exts = append(exts, 0x00, 0x15, byte(padNeeded>>8), byte(padNeeded))
		exts = append(exts, make([]byte, padNeeded)...)
	}

	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	return hs
}

func wrapTLSHandshakeRecord(payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)
	return rec
}

// TestReassembleClientHello_CoalescedPartialSecondRecord verifies JA4PROXY-2027-0143 ([TLS-01]):
// when TCP coalesces all of TLS record 1 plus the first 3 bytes of TLS record 2's
// header into one read, ReassembleClientHello must not miscount record 1 length or
// read mid-payload on record 2. Returned bytes, JA4, and SNI must match single-record delivery.
func TestReassembleClientHello_CoalescedPartialSecondRecord(t *testing.T) {
	s, _ := newTestServer(t)

	hs := buildTestClientHelloHandshake("coalesce.example.com", 600)
	single := wrapTLSHandshakeRecord(hs)
	wantInfo, err := tlsparse.ParseClientHello(single)
	if err != nil {
		t.Fatalf("baseline single-record parse failed: %v", err)
	}
	wantJA4 := tlsparse.ComputeJA4(wantInfo)

	rec1 := wrapTLSHandshakeRecord(hs[:300])
	rec2 := wrapTLSHandshakeRecord(hs[300:])
	wire := append(append([]byte{}, rec1...), rec2...)

	// Simulate TCP coalescing: record 1 + first 3 bytes of record 2's header in buf,
	// remainder of record 2 arrives in the next TCP segment.
	split := len(rec1) + 3
	buf := make([]byte, 32768)
	copy(buf, wire[:split])
	data := buf[:split]

	clientEnd, serverEnd := net.Pipe()
	defer clientEnd.Close()
	defer serverEnd.Close()
	go func() {
		time.Sleep(10 * time.Millisecond)
		_, _ = clientEnd.Write(wire[split:])
	}()

	got := s.ReassembleClientHello(serverEnd, data, buf)
	if !bytes.Equal(got, wire) {
		t.Fatalf("reassembled wire mismatch: got %d bytes, want %d bytes", len(got), len(wire))
	}

	gotInfo, err := tlsparse.ParseClientHello(got)
	if err != nil {
		t.Fatalf("ParseClientHello failed on coalesced reassembly: %v", err)
	}
	if gotInfo.SNI != wantInfo.SNI {
		t.Fatalf("SNI mismatch: got %q, want %q", gotInfo.SNI, wantInfo.SNI)
	}
	if gotJA4 := tlsparse.ComputeJA4(gotInfo); gotJA4 != wantJA4 {
		t.Fatalf("JA4 mismatch: got %q, want %q", gotJA4, wantJA4)
	}
}

// TestReassembleClientHello_TwoByteFirstRecord verifies JA4PROXY-2027-0143 ([TLS-01]):
// splitting the 4-byte ClientHello handshake header so record 1 holds only 2 bytes
// must still reassemble cleanly and yield the exact JA4 and SNI.
func TestReassembleClientHello_TwoByteFirstRecord(t *testing.T) {
	s, _ := newTestServer(t)

	hs := buildTestClientHelloHandshake("tinyfrag.example.com", 200)
	single := wrapTLSHandshakeRecord(hs)
	wantInfo, err := tlsparse.ParseClientHello(single)
	if err != nil {
		t.Fatalf("baseline parse failed: %v", err)
	}
	wantJA4 := tlsparse.ComputeJA4(wantInfo)

	rec1 := wrapTLSHandshakeRecord(hs[:2])
	rec2 := wrapTLSHandshakeRecord(hs[2:])
	wire := append(append([]byte{}, rec1...), rec2...)

	buf := make([]byte, 32768)
	copy(buf, rec1)
	data := buf[:len(rec1)]

	clientEnd, serverEnd := net.Pipe()
	defer clientEnd.Close()
	defer serverEnd.Close()
	go func() {
		time.Sleep(10 * time.Millisecond)
		_, _ = clientEnd.Write(rec2)
	}()

	got := s.ReassembleClientHello(serverEnd, data, buf)
	if !bytes.Equal(got, wire) {
		t.Fatalf("reassembled wire mismatch: got %d bytes, want %d bytes", len(got), len(wire))
	}

	gotInfo, err := tlsparse.ParseClientHello(got)
	if err != nil {
		t.Fatalf("ParseClientHello failed on 2-byte first record: %v", err)
	}
	if gotInfo.SNI != wantInfo.SNI {
		t.Fatalf("SNI mismatch: got %q, want %q", gotInfo.SNI, wantInfo.SNI)
	}
	if gotJA4 := tlsparse.ComputeJA4(gotInfo); gotJA4 != wantJA4 {
		t.Fatalf("JA4 mismatch: got %q, want %q", gotJA4, wantJA4)
	}
}

// TestReassembleClientHello_NonHandshakeSecondRecordPreservesBytesOrLocksDown verifies
// JA4PROXY-2027-0143 ([TLS-01]): when a non-0x16 record follows a partial handshake record,
// non-lockdown mode must preserve all bytes read from the socket (no local-slice loss),
// while lockdown mode fails closed (empty slice).
func TestReassembleClientHello_NonHandshakeSecondRecordPreservesBytesOrLocksDown(t *testing.T) {
	rec1 := wrapTLSHandshakeRecord([]byte{0x01, 0x00, 0x01, 0x90, 0x03, 0x03}) // declares 400B ClientHello
	appData := []byte{0x17, 0x03, 0x03, 0x00, 0x04, 'T', 'E', 'S', 'T'}
	wire := append(append([]byte{}, rec1...), appData...)

	// Non-lockdown: preserve all read bytes.
	sOpen, cfgOpen := newTestServer(t)
	off := false
	cfgOpen.Security.EnforceTLSRecord = &off
	bufOpen := make([]byte, 32768)
	copy(bufOpen, rec1)
	stubOpen := &stubConn{r: bytes.NewReader(appData)}
	gotOpen := sOpen.ReassembleClientHello(stubOpen, bufOpen[:len(rec1)], bufOpen)
	if !bytes.Equal(gotOpen, wire) {
		t.Fatalf("non-lockdown dropped bytes: got %x (%dB), want %x (%dB)", gotOpen, len(gotOpen), wire, len(wire))
	}

	// Lockdown: fail closed with empty slice.
	sLock, _ := newTestServer(t)
	bufLock := make([]byte, 32768)
	copy(bufLock, rec1)
	stubLock := &stubConn{r: bytes.NewReader(appData)}
	gotLock := sLock.ReassembleClientHello(stubLock, bufLock[:len(rec1)], bufLock)
	if len(gotLock) != 0 {
		t.Fatalf("lockdown expected empty result, got %x", gotLock)
	}
}

// TestServerReload_ZeroConfigAndHMACRaces verifies JA4PROXY-2027-0144 ([MEM-06]):
// concurrent ReassembleClientHello, StreamEventWorker, and Reload-style config/HMAC swaps
// must run race-free under -race.
func TestServerReload_ZeroConfigAndHMACRaces(t *testing.T) {
	s, cfg := newTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s.StreamEventQueue = make(chan []byte, 256)
	go s.StreamEventWorker(ctx, "events:connection", 50*time.Millisecond)

	sample := wrapTLSHandshakeRecord(buildTestClientHelloHandshake("race.example.com", 100))

	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		buf := make([]byte, 32768)
		for i := 0; i < 200; i++ {
			copy(buf, sample)
			_ = s.ReassembleClientHello(nil, buf[:len(sample)], buf)
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			s.EnqueueStreamEvent([]byte(`{"event":"test"}`))
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			c := *cfg
			on := i%2 == 0
			c.Security.EnforceTLSRecord = &on
			s.Mu.Lock()
			s.Cfg = &c
			s.StreamHMACSecret = "secret-" + FormatUint36(uint64(i))
			s.Mu.Unlock()
		}
	}()

	wg.Wait()
	_ = config.FlexInt(0) // keep config import explicit
}
