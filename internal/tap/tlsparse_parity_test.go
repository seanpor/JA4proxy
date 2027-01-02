package tap

import (
	"bytes"
	"testing"
)

// TestExtractFirstHandshake_ParityWithInlineParser verifies JA4PROXY-2027-0147 ([TLS-04]):
// ja4-tap must match internal/tls on record version 0x0304, >16 KiB post-quantum
// multi-record ClientHellos, and leading non-ClientHello messages on the client stream
// while preserving ServerHello HelloRetryRequest skipping (T-001).
func TestExtractFirstHandshake_ParityWithInlineParser(t *testing.T) {
	t.Run("accepts record version 0x0304", func(t *testing.T) {
		ch := clientHelloMessage(40)
		rec := tlsRecord(tlsContentHandshake, ch)
		rec[1], rec[2] = 0x03, 0x04
		res := extractFirstHandshake(rec, handshakeClientHello)
		if !res.complete || res.fatal {
			t.Fatalf("version 0x0304 should be accepted, got %+v", res)
		}
	})

	t.Run("reassembles 22 KiB post-quantum ClientHello across two records", func(t *testing.T) {
		ch := clientHelloMessage(22000)
		var buf []byte
		buf = append(buf, tlsRecord(tlsContentHandshake, ch[:16000])...)
		buf = append(buf, tlsRecord(tlsContentHandshake, ch[16000:])...)
		if len(buf) <= 16384 {
			t.Fatalf("test fixture too small: %d bytes", len(buf))
		}
		if maxHandshakeBytes < 65536 {
			t.Fatalf("maxHandshakeBytes = %d, want >= 65536 for post-quantum ClientHellos", maxHandshakeBytes)
		}
		res := extractFirstHandshake(buf, handshakeClientHello)
		if !res.complete || res.fatal {
			t.Fatalf("expected complete 22 KiB PQ ClientHello, got %+v", res)
		}
		if !bytes.Equal(res.message, ch) {
			t.Fatalf("reassembled PQ ClientHello mismatch: got %d bytes, want %d", len(res.message), len(ch))
		}
	})

	t.Run("rejects leading non-ClientHello message in client direction", func(t *testing.T) {
		const handshakeCertificate = 11
		cert := handshakeMsg(handshakeCertificate, bytes.Repeat([]byte{0x22}, 8))
		ch := clientHelloMessage(40)
		var buf []byte
		buf = append(buf, tlsRecord(tlsContentHandshake, cert)...)
		buf = append(buf, tlsRecord(tlsContentHandshake, ch)...)
		res := extractFirstHandshake(buf, handshakeClientHello)
		if !res.fatal {
			t.Fatalf("leading non-ClientHello on client stream must return fatal=true, got %+v", res)
		}
	})
}
