package quic

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

// QUIC_SECRET_LOG format (NSS/Chrome convention):
//   QUIC_SECRET <label> <hex_secret> <hex_clientiv> <hex_serveriv>
//
// Labels:
//   QUIC_SECRET_HANDSHAKE_TRAFFIC_SECRET <secret>
//   QUIC_SECRET_CLIENT_HANDSHAKE_TRAFFIC_SECRET <secret>
//   QUIC_SECRET_SERVER_HANDSHAKE_TRAFFIC_SECRET <secret>
//   QUIC_SECRET_CLIENT_TRAFFIC_SECRET_0 <secret>
//   QUIC_SECRET_SERVER_TRAFFIC_SECRET_0 <secret>
//
// For Initial packet decryption we only need the HANDSHAKE_TRAFFIC_SECRET
// (or the derived handshake key) to decrypt the Initial packet.

// KeyLog parses a QUIC_SECRET_LOG file and provides traffic keys for decryption.
type KeyLog struct {
	mu      sync.RWMutex
	entries map[string]*keyLogEntry // label -> entry
}

type keyLogEntry struct {
	Secret   []byte
	ClientIV []byte
	ServerIV []byte
}

// NewKeyLog creates a KeyLog and loads keys from the given reader.
func NewKeyLog(r io.Reader) (*KeyLog, error) {
	kl := &KeyLog{
		entries: make(map[string]*keyLogEntry),
	}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := kl.parseLine(line); err != nil {
			continue // skip malformed lines
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("keylog scan: %w", err)
	}
	return kl, nil
}

// LoadFromEnv loads keys from the QUIC_SECRET_LOG environment variable.
func LoadFromEnv() (*KeyLog, error) {
	path := os.Getenv("QUIC_SECRET_LOG")
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open QUIC_SECRET_LOG %q: %w", path, err)
	}
	defer f.Close()
	return NewKeyLog(f)
}

// parseLine parses a single QUIC_SECRET_LOG line:
//
//	QUIC_SECRET <label> <hex_clientsecret> <hex_serversecret>
func (kl *KeyLog) parseLine(line string) error {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return fmt.Errorf("expected at least 3 fields, got %d", len(fields))
	}
	// fields[0] is "QUIC_SECRET"
	label := fields[1]
	clientSecret, err := hex.DecodeString(fields[2])
	if err != nil {
		return fmt.Errorf("invalid client secret hex: %w", err)
	}

	entry := &keyLogEntry{
		Secret: clientSecret,
	}

	if len(fields) >= 4 {
		iv, err := hex.DecodeString(fields[3])
		if err == nil {
			entry.ClientIV = iv
		}
	}
	if len(fields) >= 5 {
		iv, err := hex.DecodeString(fields[4])
		if err == nil {
			entry.ServerIV = iv
		}
	}

	kl.mu.Lock()
	kl.entries[label] = entry
	kl.mu.Unlock()
	return nil
}

// GetSecret returns the client secret for the given label, or nil if not found.
func (kl *KeyLog) GetSecret(label string) []byte {
	if kl == nil {
		return nil
	}
	kl.mu.RLock()
	defer kl.mu.RUnlock()
	entry, ok := kl.entries[label]
	if !ok {
		return nil
	}
	return entry.Secret
}

// HasKeys reports whether any handshake keys are available.
func (kl *KeyLog) HasKeys() bool {
	if kl == nil {
		return false
	}
	kl.mu.RLock()
	defer kl.mu.RUnlock()
	return len(kl.entries) > 0
}

// RFC 9001 §5.2 Initial salts for QUIC Initial packet protection.
var (
	initialSaltV1 = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
	}
	initialSaltV2 = []byte{
		0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
		0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
	}
	initialSaltDraft29 = []byte{
		0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97,
		0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
	}
)

// DeriveClientInitialKeys derives the client Initial AEAD key, IV, and header
// protection key strictly from the cleartext DCID per RFC 9001 §5.2 (no
// QUIC_SECRET_LOG required).
func DeriveClientInitialKeys(version uint32, dcid []byte) (key, iv, hp []byte, err error) {
	if len(dcid) == 0 {
		return nil, nil, nil, fmt.Errorf("empty DCID")
	}
	salt := initialSaltV1
	keyLabel, ivLabel, hpLabel := "quic key", "quic iv", "quic hp"
	switch {
	case version == Version2:
		salt = initialSaltV2
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	case version >= 0xff000000:
		salt = initialSaltDraft29
	}

	initialSecret := hkdfExtract(salt, dcid)
	clientInitialSecret := hkdfExpandLabel(initialSecret, []byte("client in"), nil, 32)
	key = hkdfExpandLabel(clientInitialSecret, []byte(keyLabel), nil, 16)
	iv = hkdfExpandLabel(clientInitialSecret, []byte(ivLabel), nil, 12)
	hp = hkdfExpandLabel(clientInitialSecret, []byte(hpLabel), nil, 16)
	return key, iv, hp, nil
}

// UnprotectAndDecryptInitial removes RFC 9001 §5.4 AES-128-ECB header
// protection and decrypts an Initial packet using the full unprotected header
// as AES-128-GCM associated data (JA4PROXY-2027-0148 / [TLS-05]).
func UnprotectAndDecryptInitial(rawPacket []byte, pnOffset, pktEnd int, version uint32, dcid []byte) ([]byte, error) {
	if pnOffset < 1 || pktEnd > len(rawPacket) || pnOffset+20 > pktEnd {
		return nil, fmt.Errorf("quic: packet too short for header protection sample")
	}
	key, iv, hp, err := DeriveClientInitialKeys(version, dcid)
	if err != nil {
		return nil, err
	}
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, fmt.Errorf("AES hp cipher: %w", err)
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], rawPacket[pnOffset+4:pnOffset+20])

	pkt := make([]byte, pktEnd)
	copy(pkt, rawPacket[:pktEnd])
	// Long header: low 4 bits are protected (RFC 9001 §5.4.1).
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&0x03) + 1
	if pnLen > 4 || pnOffset+pnLen+16 > pktEnd {
		return nil, fmt.Errorf("quic: truncated packet number or GCM tag")
	}
	var nonce [12]byte
	copy(nonce[:], iv)
	maskBytes := mask[1 : 1+pnLen]
	nonceTail := nonce[12-pnLen : 12]
	pktPN := pkt[pnOffset : pnOffset+pnLen]
	for i, m := range maskBytes {
		pktPN[i] ^= m
		nonceTail[i] ^= pktPN[i]
	}
	ad := pkt[:pnOffset+pnLen]
	ct := pkt[pnOffset+pnLen : pktEnd]
	return DecryptInitial(ct, key, nonce[:], ad)
}

// DeriveInitialKey derives the AEAD key and IV for a QUIC Initial packet
// using RFC 8446 §7.1 TLS 1.3 HKDF-Expand-Label (fixed in JA4PROXY-2027-0148).
func DeriveInitialKey(dcid, handshakeSecret []byte) (key, iv []byte, err error) {
	if len(handshakeSecret) == 0 {
		return nil, nil, fmt.Errorf("empty handshake secret")
	}
	key = hkdfExpandLabel(handshakeSecret, []byte("quic key"), nil, 16)
	iv = hkdfExpandLabel(handshakeSecret, []byte("quic iv"), dcid, 12)
	return key, iv, nil
}

// hkdfExtract implements HKDF-Extract (RFC 5869 §2.2) with HMAC-SHA256.
func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

// hkdfExpandLabel implements TLS 1.3 HKDF-Expand-Label (RFC 8446 §7.1).
func hkdfExpandLabel(secret, label, context []byte, length uint16) []byte {
	rawLabel := strings.TrimPrefix(string(label), "tls13 ")
	labelFull := []byte("tls13 " + rawLabel)
	if len(labelFull) > 255 || len(context) > 255 {
		return nil
	}

	hkdfLabel := make([]byte, 2+1+len(labelFull)+1+len(context))
	binary.BigEndian.PutUint16(hkdfLabel[0:2], length)
	hkdfLabel[2] = byte(len(labelFull) & 0xff)
	copy(hkdfLabel[3:], labelFull)
	off := 3 + len(labelFull)
	hkdfLabel[off] = byte(len(context) & 0xff)
	copy(hkdfLabel[off+1:], context)

	return hkdfExpand(secret, hkdfLabel, int(length))
}

// hkdfExpand implements HKDF-Expand (RFC 5869 §2.2) with HMAC-SHA256.
func hkdfExpand(secret, info []byte, length int) []byte {
	var result []byte
	var prev []byte
	for i := byte(1); len(result) < length; i++ {
		mac := hmac.New(sha256.New, secret)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{i})
		prev = mac.Sum(nil)
		result = append(result, prev...)
	}
	return result[:length]
}

// DecryptInitial decrypts a QUIC Initial packet using the derived key and IV.
// Returns the decrypted payload (CRYPTO frames) or an error.
func DecryptInitial(ciphertext, key, iv, ad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("AES-GCM: %w", err)
	}

	if len(ciphertext) < aead.Overhead() {
		return nil, fmt.Errorf("ciphertext too short: %d < %d overhead", len(ciphertext), aead.Overhead())
	}

	nonce := iv
	if len(nonce) != aead.NonceSize() {
		// If IV is too long, truncate; if too short, zero-pad
		nonce = make([]byte, aead.NonceSize())
		copy(nonce, iv)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, ad)
	if err != nil {
		return nil, fmt.Errorf("AEAD open: %w", err)
	}
	return plaintext, nil
}
