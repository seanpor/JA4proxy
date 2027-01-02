package security

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMTLSVerifier_EmptyPEMPath_AlwaysFalse(t *testing.T) {
	v := NewMTLSVerifier("")
	if v.Verify([]byte("anything")) {
		t.Error("empty PEM path: Verify should always return false")
	}
}

func TestMTLSVerifier_InvalidCert_ReturnsFalse(t *testing.T) {
	v := NewMTLSVerifier("")
	if v.Verify([]byte("not a certificate")) {
		t.Error("invalid cert: Verify should return false")
	}
}

func TestMTLSVerifier_NilCert_ReturnsFalse(t *testing.T) {
	v := NewMTLSVerifier("")
	if v.Verify(nil) {
		t.Error("nil cert: Verify should return false")
	}
}

func TestMTLSVerifier_RejectsServerAuthOnlyCert(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		t.Fatal(err)
	}

	makeLeaf := func(serial int64, eku x509.ExtKeyUsage) []byte {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "leaf"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	v := NewMTLSVerifier(caPath)
	serverOnly := makeLeaf(2, x509.ExtKeyUsageServerAuth)
	if v.Verify(serverOnly) {
		t.Fatal("MTLSVerifier accepted server-auth-only certificate lacking ExtKeyUsageClientAuth")
	}
	clientCert := makeLeaf(3, x509.ExtKeyUsageClientAuth)
	if !v.Verify(clientCert) {
		t.Fatal("MTLSVerifier rejected valid ExtKeyUsageClientAuth certificate")
	}
}
