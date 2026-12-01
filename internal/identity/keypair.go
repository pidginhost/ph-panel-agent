package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"
)

func GenerateAndSaveKey(path string) (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal key: %w", err)
	}

	pemBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBlock, 0600); err != nil {
		return nil, fmt.Errorf("write key: %w", err)
	}

	return key, nil
}

func LoadKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path is the agent's own key file path from AgentConfig
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse key: %w", err)
	}
	return key, nil
}

func CreateCSR(key *ecdsa.PrivateKey, hostname string) ([]byte, error) {
	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   "phpanel-agent",
			Organization: []string{"PHPanel"},
		},
		DNSNames: []string{hostname},
	}
	return x509.CreateCertificateRequest(rand.Reader, template, key)
}

// CreateRenewalCSR builds a CSR whose Subject.CommonName is the agent's
// node id, matching what the panel's RenewCert handler expects. The
// bootstrap flow uses CreateCSR (CN "phpanel-agent") because the panel
// overrides the CN when signing; the renewal flow carries the real
// identity in-band so the panel can cross-check it against the peer
// cert's CN before signing.
func CreateRenewalCSR(key *ecdsa.PrivateKey, nodeID string) ([]byte, error) {
	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   nodeID,
			Organization: []string{"PHPanel"},
		},
	}
	return x509.CreateCertificateRequest(rand.Reader, template, key)
}

// GenerateKey returns a fresh ECDSA P-256 key without persisting it.
// Used by the renewal loop, which writes the new key only after the
// panel has signed the CSR — avoids leaving a half-rotated keypair
// on disk if the panel round-trip fails.
func GenerateKey() (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return key, nil
}

// MarshalKeyPEM returns the PEM encoding of an ECDSA private key,
// matching the format GenerateAndSaveKey writes. Separate from the
// file write so callers can sequence "sign → write key → write cert"
// atomically at the FS level.
func MarshalKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}
