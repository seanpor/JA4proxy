package tls

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"testing"
	"time"
)

var ja4xFormatRe = regexp.MustCompile(`^[0-9a-f]{12}_[0-9a-f]{12}_[0-9a-f]{12}$`)

func seedJA4XCert(t *testing.T) ([]byte, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey failed: %v", err)
	}
	u, _ := url.Parse("https://example.com/san")
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "JA4X Fuzz Subject", Organization: []string{"JA4proxy"}},
		Issuer:                pkix.Name{CommonName: "JA4X Fuzz Issuer"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"example.com"},
		EmailAddresses:        []string{"sec@example.com"},
		IPAddresses:           []net.IP{net.ParseIP("203.0.113.5")},
		URIs:                  []*url.URL{u},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate failed: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return der, pemBytes
}

// FuzzExtractJA4X exercises X.509 ASN.1 DER and PEM parsing in ExtractJA4X /
// ExtractJA4XFromPEM, enforcing zero panics and bounded canonical 38-char output.
func FuzzExtractJA4X(f *testing.F) {
	der, pemBytes := seedJA4XCert(&testing.T{})
	f.Add(der)
	f.Add(pemBytes)
	if len(der) > 16 {
		f.Add(der[:16])
		f.Add(der[:len(der)/2])
	}
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x82, 0x01, 0x00, 0x30, 0x01})
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		gotDER := ExtractJA4X(data)
		if !ja4xFormatRe.MatchString(gotDER) {
			t.Fatalf("ExtractJA4X returned invalid format %q (len=%d)", gotDER, len(gotDER))
		}
		gotPEM := ExtractJA4XFromPEM(data)
		if !ja4xFormatRe.MatchString(gotPEM) {
			t.Fatalf("ExtractJA4XFromPEM returned invalid format %q (len=%d)", gotPEM, len(gotPEM))
		}
	})
}
