package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"
)

func TestGenerateSelfSignedCert(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := GenerateSelfSignedCert(key, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Subject.CommonName != "phpanel-agent-bootstrap" {
		t.Fatalf("unexpected CN: %s", parsed.Subject.CommonName)
	}
	if parsed.NotAfter.Before(time.Now().Add(23 * time.Hour)) {
		t.Fatal("cert expires too soon")
	}
}
