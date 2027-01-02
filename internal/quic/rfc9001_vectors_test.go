package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func buildTestTLSClientHelloBody(sni string, alpn string, includeGREASE bool, reverseExtOrder bool) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)          // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session_id len

	var ciphers []uint16
	if includeGREASE {
		ciphers = append(ciphers, 0x0a0a)
	}
	ciphers = append(ciphers, 0x1301, 0x1302)
	body = append(body, byte((len(ciphers)*2)>>8), byte(len(ciphers)*2))
	for _, cs := range ciphers {
		body = append(body, byte(cs>>8), byte(cs))
	}
	body = append(body, 0x01, 0x00) // compression methods

	makeExt := func(typ uint16, data []byte) []byte {
		out := make([]byte, 4+len(data))
		binary.BigEndian.PutUint16(out[0:2], typ)
		binary.BigEndian.PutUint16(out[2:4], uint16(len(data)))
		copy(out[4:], data)
		return out
	}

	var extList [][]byte
	if includeGREASE {
		extList = append(extList, makeExt(0x2a2a, nil))
	}
	if sni != "" {
		sniData := make([]byte, 5+len(sni))
		binary.BigEndian.PutUint16(sniData[0:2], uint16(3+len(sni)))
		sniData[2] = 0x00
		binary.BigEndian.PutUint16(sniData[3:5], uint16(len(sni)))
		copy(sniData[5:], sni)
		extList = append(extList, makeExt(0x0000, sniData))
	}
	if alpn != "" {
		alpnData := make([]byte, 3+len(alpn))
		binary.BigEndian.PutUint16(alpnData[0:2], uint16(1+len(alpn)))
		alpnData[2] = byte(len(alpn))
		copy(alpnData[3:], alpn)
		extList = append(extList, makeExt(0x0010, alpnData))
	}
	sv := []byte{0x02, 0x03, 0x04}
	if includeGREASE {
		sv = []byte{0x04, 0x4a, 0x4a, 0x03, 0x04}
	}
	extList = append(extList, makeExt(0x002b, sv))
	extList = append(extList, makeExt(0x000d, []byte{0x00, 0x04, 0x04, 0x03, 0x08, 0x04}))

	var exts []byte
	if reverseExtOrder {
		for i := len(extList) - 1; i >= 0; i-- {
			exts = append(exts, extList[i]...)
		}
	} else {
		for _, e := range extList {
			exts = append(exts, e...)
		}
	}

	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	return body
}

// buildProtectedQUICv1Initial constructs a valid RFC 9001 Client Initial packet
// with AEAD encryption and AES-ECB header protection so tests exercise the full
// unprotection path without any QUIC_SECRET_LOG.
func buildProtectedQUICv1Initial(t *testing.T, dcid []byte, chBody []byte) []byte {
	t.Helper()
	key, iv, hp, err := DeriveClientInitialKeys(Version1, dcid)
	if err != nil {
		t.Fatalf("DeriveClientInitialKeys: %v", err)
	}

	// Wrap ClientHello in TLS handshake header + QUIC CRYPTO frame (type 0x06, off 0, len).
	hs := make([]byte, 4+len(chBody))
	hs[0] = 0x01
	hs[1] = byte(len(chBody) >> 16)
	hs[2] = byte(len(chBody) >> 8)
	hs[3] = byte(len(chBody))
	copy(hs[4:], chBody)

	var plain []byte
	plain = append(plain, 0x06, 0x00) // CRYPTO frame, offset 0
	if len(hs) < 64 {
		plain = append(plain, byte(len(hs)))
	} else {
		lenVar := uint16(0x4000 | len(hs))
		plain = append(plain, byte(lenVar>>8), byte(lenVar))
	}
	plain = append(plain, hs...)
	// Pad plaintext so total UDP datagram is >= 1200 bytes.
	for len(plain) < 1150 {
		plain = append(plain, 0x00)
	}

	// Packet Number: 2 bytes (0x0001), encoded in first byte low 2 bits = 0x01.
	pn := []byte{0x00, 0x01}
	lengthField := len(pn) + len(plain) + 16 // PN + payload + GCM tag
	var hdr []byte
	hdr = append(hdr, 0xc1) // Long Header (0x80) | Fixed (0x40) | Initial (0x00) | pnLen=2 (0x01)
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x01)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00) // SCID len = 0
	hdr = append(hdr, 0x00) // token len = 0
	lenVar := uint16(0x4000 | lengthField)
	hdr = append(hdr, byte(lenVar>>8), byte(lenVar))
	pnOffset := len(hdr)
	hdr = append(hdr, pn...)

	// AES-128-GCM encrypt with full unprotected header as AD.
	var nonce [12]byte
	copy(nonce[:], iv)
	for i := range pn {
		nonce[12-len(pn)+i] ^= pn[i]
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher(key): %v", err)
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	ct := aead.Seal(nil, nonce[:], plain, hdr)

	pkt := append(append([]byte{}, hdr...), ct...)

	// Apply AES-128-ECB header protection (RFC 9001 §5.4).
	hpBlk, err := aes.NewCipher(hp)
	if err != nil {
		t.Fatalf("aes.NewCipher(hp): %v", err)
	}
	var mask [16]byte
	hpBlk.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := range pn {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt
}

// TestRFC9001_AppendixA1_KeyDerivation verifies JA4PROXY-2027-0148 ([TLS-05]) against
// the published IETF RFC 9001 Appendix A.1 Initial key derivation vectors.
func TestRFC9001_AppendixA1_KeyDerivation(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	key, iv, hp, err := DeriveClientInitialKeys(Version1, dcid)
	if err != nil {
		t.Fatalf("DeriveClientInitialKeys failed: %v", err)
	}
	if got, want := hex.EncodeToString(key), "1f369613dd76d5467730efcbe3b1a22d"; got != want {
		t.Errorf("key mismatch: got %s, want %s", got, want)
	}
	if got, want := hex.EncodeToString(iv), "fa044b2f42a3fd3b46fb255c"; got != want {
		t.Errorf("iv mismatch: got %s, want %s", got, want)
	}
	if got, want := hex.EncodeToString(hp), "9f50449e04a0e810283a1e9933adedd2"; got != want {
		t.Errorf("hp mismatch: got %s, want %s", got, want)
	}
}

// TestDecodeInitial_DecryptsRFC9001ProtectedPacketWithoutKeyLog verifies JA4PROXY-2027-0148 ([TLS-05]).
func TestDecodeInitial_DecryptsRFC9001ProtectedPacketWithoutKeyLog(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	chBody := buildTestTLSClientHelloBody("quic.example.com", "h3", true, false)
	pkt := buildProtectedQUICv1Initial(t, dcid, chBody)

	dec := NewDecoder(nil) // NO QUIC_SECRET_LOG
	nf := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{198, 51, 100, 1})
	udp := &layers.UDP{SrcPort: 54321, DstPort: 443, BaseLayer: layers.BaseLayer{Payload: pkt}}
	res, err := dec.DecodeInitial(nf, udp, gopacket.CaptureInfo{Timestamp: time.Now()}, 64)
	if err != nil {
		t.Fatalf("DecodeInitial error: %v", err)
	}
	if res == nil || res.Features == nil {
		t.Fatalf("expected decrypted ClientHelloFeatures without KeyLog, got %+v", res)
	}
	if res.Features.SNI != "quic.example.com" {
		t.Errorf("SNI = %q, want quic.example.com", res.Features.SNI)
	}
	if len(res.Features.CipherSuites) < 2 {
		t.Errorf("expected parsed cipher suites, got %+v", res.Features.CipherSuites)
	}
	ja4q := ComputeJA4Q(res.Version, res.Features)
	if len(ja4q) != 36 || !strings.HasPrefix(ja4q, "q13d") {
		t.Errorf("ComputeJA4Q = %q, want 36-char canonical q13d...", ja4q)
	}
	if strings.Contains(ja4q, "quic.example.com") {
		t.Errorf("ComputeJA4Q leaked raw SNI: %q", ja4q)
	}
}

// TestComputeJA4Q_CanonicalFoxIO_GREASEAndOrderInvariant_NoRawSNI verifies JA4PROXY-2027-0148 ([TLS-05]).
func TestComputeJA4Q_CanonicalFoxIO_GREASEAndOrderInvariant_NoRawSNI(t *testing.T) {
	f1, err := ParseClientHelloFeatures(buildTestTLSClientHelloBody("alice.example", "h3", true, false))
	if err != nil {
		t.Fatalf("parse f1: %v", err)
	}
	f2, err := ParseClientHelloFeatures(buildTestTLSClientHelloBody("bob.example", "h3", false, true))
	if err != nil {
		t.Fatalf("parse f2: %v", err)
	}
	fp1 := ComputeJA4Q(Version1, f1)
	fp2 := ComputeJA4Q(Version1, f2)
	if fp1 != fp2 {
		t.Fatalf("JA4Q not GREASE/order/SNI invariant: %q != %q", fp1, fp2)
	}
	if len(fp1) != 36 || !strings.HasPrefix(fp1, "q13d") {
		t.Fatalf("unexpected JA4Q format: %q", fp1)
	}
	if strings.Contains(fp1, "alice") || strings.Contains(fp1, "bob") {
		t.Fatalf("JA4Q must not contain raw SNI: %q", fp1)
	}
}

// TestDecoder_MaxActiveEvictsOldestOnUDPSpoofFlood verifies JA4PROXY-2027-0148 ([TLS-05]).
func TestDecoder_MaxActiveEvictsOldestOnUDPSpoofFlood(t *testing.T) {
	dec := NewDecoder(nil)
	nf := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{198, 51, 100, 1})
	base := time.Now()
	for i := 0; i < MaxActive+64; i++ {
		dcid := make([]byte, 8)
		binary.BigEndian.PutUint64(dcid, uint64(i+1))
		pkt := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 8}
		pkt = append(pkt, dcid...)
		pkt = append(pkt, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00)
		udp := &layers.UDP{SrcPort: 40000, DstPort: 443, BaseLayer: layers.BaseLayer{Payload: pkt}}
		if _, err := dec.DecodeInitial(nf, udp, gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(i) * time.Millisecond)}, 64); err != nil {
			t.Fatalf("spoof packet %d rejected instead of evicting oldest: %v", i, err)
		}
	}
	if got := dec.ActiveCount(); got > MaxActive {
		t.Fatalf("ActiveCount = %d, exceeded MaxActive = %d", got, MaxActive)
	}
	validDCID, _ := hex.DecodeString("8394c8f03e515708")
	validPkt := buildProtectedQUICv1Initial(t, validDCID, buildTestTLSClientHelloBody("ok.example.com", "h3", true, false))
	udp := &layers.UDP{SrcPort: 41000, DstPort: 443, BaseLayer: layers.BaseLayer{Payload: validPkt}}
	res, err := dec.DecodeInitial(nf, udp, gopacket.CaptureInfo{Timestamp: base.Add(time.Minute)}, 64)
	if err != nil || res == nil || res.Features == nil {
		t.Fatalf("valid QUIC packet failed after spoof flood: res=%+v err=%v", res, err)
	}
}
