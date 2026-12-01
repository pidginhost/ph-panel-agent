package ssl_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
)

// testChainPEM returns a leaf for domains signed by a throwaway CA, the
// leaf's key, and the CA certificate.
func testChainPEM(t *testing.T, domains ...string) (leaf, key, ca []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test intermediate"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: domains[0]},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), DNSNames: domains,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

// TestProvisionRejectsCustomCertificateNginxCannotLoad proves every block of
// a panel-supplied chain is parsed and the key and name checked before
// anything is written. nginx loads the whole chain on nginx -t, and a block
// it rejects fails the check for every vhost on the node.
func TestProvisionRejectsCustomCertificateNginxCannotLoad(t *testing.T) {
	const domain = "secure.example.com"
	leaf, key, ca := testChainPEM(t, domain)
	otherLeaf, otherKey := testCertPEM(t, "other.example.com")
	_, foreignKey := testCertPEM(t, domain)
	join := func(parts ...[]byte) []byte {
		var out []byte
		for _, part := range parts {
			out = append(out, part...)
		}
		return out
	}
	tests := []struct {
		name      string
		cert, key []byte
		want      string
	}{
		{"not PEM", []byte("not a certificate"), key, "no certificate"},
		{"unparsable leaf", fakeCert, key, "parse certificate 1"},
		{"unparsable chain block", join(leaf, fakeCert), key, "parse certificate 2"},
		{"non-certificate block", join(leaf, key), key, "PEM block 2"},
		{"malformed block", join(leaf, []byte("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"), ca), key, "malformed PEM"},
		{"key for another certificate", leaf, foreignKey, "does not match"},
		{"leaf for another name", otherLeaf, otherKey, "does not cover " + domain},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certDir := t.TempDir()
			p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
			result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				Username: "alice", HomeDir: "/home/alice",
				Domains: []provisioner.DomainInfo{{Name: domain, SSLEnabled: true, CustomCert: tt.cert, CustomKey: tt.key}},
			})
			require.ErrorContains(t, err, tt.want)
			assert.Nil(t, result)
			assert.NoDirExists(t, filepath.Join(certDir, domain))
		})
	}
}

// TestProvisionAcceptsCustomCertificateChains covers valid inputs: a leaf
// with its intermediate, and a wildcard leaf for a name one label below it.
func TestProvisionAcceptsCustomCertificateChains(t *testing.T) {
	leaf, key, ca := testChainPEM(t, "site.example")
	wildLeaf, wildKey := testCertPEM(t, "*.example")
	for name, pair := range map[string][2][]byte{
		"leaf and intermediate": {append(append([]byte{}, leaf...), ca...), key},
		"wildcard":              {wildLeaf, wildKey},
	} {
		t.Run(name, func(t *testing.T) {
			r := newTLSReconcile(t, false)
			r.tenant.Domains[0].CustomCert, r.tenant.Domains[0].CustomKey = pair[0], pair[1]
			r.pass(t)
			installed, err := os.ReadFile(filepath.Join(r.root, "certs", "site.example", "cert.pem"))
			require.NoError(t, err)
			assert.Equal(t, pair[0], installed)
		})
	}
}

func TestCustomCertificatePreflightRejectsPEMBeforeMutation(t *testing.T) {
	leaf, key, ca := testChainPEM(t, "site.example")
	keyBlock, _ := pem.Decode(key)
	require.NotNil(t, keyBlock)
	relabel := func(label string) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: keyBlock.Bytes})
	}
	withHeaders := func(data []byte) []byte {
		block, _ := pem.Decode(data)
		require.NotNil(t, block)
		block.Headers = map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00000000000000000000000000000000"}
		return pem.EncodeToMemory(block)
	}
	malformedKey := []byte("-----BEGIN EC PRIVATE KEY-----\n!!!\n-----END EC PRIVATE KEY-----\n")
	firstCert, firstKey := testCertPEM(t, "first.example")
	for _, tc := range []struct {
		name      string
		cert, key []byte
		want      string
	}{
		{"leaf headers", withHeaders(leaf), key, "PEM headers"},
		{"chain headers", bytes.Join([][]byte{leaf, withHeaders(ca)}, nil), key, "PEM headers"},
		{"key headers", leaf, withHeaders(key), "PEM headers"},
		{"skipped malformed key", leaf, bytes.Join([][]byte{malformedKey, key}, nil), "malformed PEM"},
		{"trailing malformed key", leaf, bytes.Join([][]byte{key, malformedKey}, nil), "malformed PEM"},
		{"unknown key label", leaf, relabel("UNKNOWN PRIVATE KEY"), "unsupported private key PEM type"},
		{"SEC1 mislabeled as PKCS1", leaf, relabel("RSA PRIVATE KEY"), "private key encoding"},
		{"SEC1 mislabeled as PKCS8", leaf, relabel("PRIVATE KEY"), "private key encoding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTLSReconcile(t, false)
			r.pass(t)
			before := snapshotTree(t, r.root)
			reloads := *r.reloads
			r.tenant.Domains[0].CustomCert, r.tenant.Domains[0].CustomKey = tc.cert, tc.key
			// A later invalid pair must not let an earlier domain install.
			r.tenant.Domains = append([]provisioner.DomainInfo{{
				Name: "first.example", SSLEnabled: true, CustomCert: firstCert, CustomKey: firstKey,
			}}, r.tenant.Domains...)
			result, err := r.tls.Provision(context.Background(), r.tenant)
			require.ErrorContains(t, err, tc.want)
			assert.Nil(t, result)
			assert.Equal(t, before, snapshotTree(t, r.root))
			assert.Equal(t, reloads, *r.reloads)
		})
	}
}

func TestCustomCertificateErrorsDoNotEchoPEMContent(t *testing.T) {
	leaf, key := testCertPEM(t, "site.example")
	const marker = "untrusted-input-marker"
	block := pem.EncodeToMemory(&pem.Block{Type: marker, Bytes: []byte("invalid")})
	largeBlock := pem.EncodeToMemory(&pem.Block{Type: strings.Repeat(marker, 16384), Bytes: []byte("invalid")})
	otherLeaf, otherKey := testCertPEM(t, marker+".example")
	keyBlock, _ := pem.Decode(key)
	require.NotNil(t, keyBlock)
	signer, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	require.NoError(t, err)
	san, err := asn1.Marshal([]asn1.RawValue{{Class: 2, Tag: 6, Bytes: []byte("https://" + marker + "%zz.example")}})
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	require.NoError(t, err)
	malformedCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for _, tc := range []struct {
		name      string
		cert, key []byte
	}{
		{"certificate label", bytes.Join([][]byte{leaf, block}, nil), key},
		{"key label", leaf, block},
		{"oversized certificate label", bytes.Join([][]byte{leaf, largeBlock}, nil), key},
		{"oversized key label", leaf, largeBlock},
		{"certificate parser details", malformedCert, key},
		{"certificate names", otherLeaf, otherKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := ssl.NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil)
			_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				Username: "alice", HomeDir: "/home/alice",
				Domains: []provisioner.DomainInfo{{Name: "site.example", SSLEnabled: true, CustomCert: tc.cert, CustomKey: tc.key}},
			})
			require.Error(t, err)
			assert.NotContains(t, err.Error(), marker)
			assert.Less(t, len(err.Error()), 256)
		})
	}
}

func TestProvisionAcceptsCustomPrivateKeyFormats(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		key    crypto.Signer
		format string
		prefix []byte
		crlf   bool
	}{
		{name: "RSA PKCS1", key: rsaKey, format: "RSA PRIVATE KEY"},
		{name: "RSA PKCS8", key: rsaKey, format: "PRIVATE KEY"},
		{name: "ECDSA SEC1", key: ecKey, format: "EC PRIVATE KEY"},
		{name: "ECDSA PKCS8", key: ecKey, format: "PRIVATE KEY"},
		{name: "Ed25519 PKCS8", key: edKey, format: "PRIVATE KEY"},
		{name: "bag attributes", key: ecKey, format: "PRIVATE KEY", prefix: []byte("Bag Attributes\n    friendlyName: site.example\n")},
		{name: "EC parameters", key: ecKey, format: "EC PRIVATE KEY", prefix: pem.EncodeToMemory(&pem.Block{
			Type: "EC PARAMETERS", Bytes: []byte{6, 8, 42, 134, 72, 206, 61, 3, 1, 7},
		})},
		{name: "CRLF", key: ecKey, format: "EC PRIVATE KEY", crlf: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(1), DNSNames: []string{"site.example"},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			}
			certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, tc.key.Public(), tc.key)
			require.NoError(t, err)
			var keyDER []byte
			switch tc.format {
			case "RSA PRIVATE KEY":
				keyDER = x509.MarshalPKCS1PrivateKey(tc.key.(*rsa.PrivateKey))
			case "EC PRIVATE KEY":
				keyDER, err = x509.MarshalECPrivateKey(tc.key.(*ecdsa.PrivateKey))
			default:
				keyDER, err = x509.MarshalPKCS8PrivateKey(tc.key)
			}
			require.NoError(t, err)
			cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
			key := bytes.Join([][]byte{tc.prefix, pem.EncodeToMemory(&pem.Block{Type: tc.format, Bytes: keyDER})}, nil)
			if tc.crlf {
				cert = bytes.ReplaceAll(cert, []byte("\n"), []byte("\r\n"))
				key = bytes.ReplaceAll(key, []byte("\n"), []byte("\r\n"))
			}
			r := newTLSReconcile(t, false)
			r.tenant.Domains[0].CustomCert, r.tenant.Domains[0].CustomKey = cert, key
			r.pass(t)
			before := snapshotTree(t, r.root)
			reloads := *r.reloads
			webChanged, tlsChanged := r.pass(t)
			assert.Zero(t, webChanged)
			assert.Zero(t, tlsChanged)
			assert.Equal(t, before, snapshotTree(t, r.root))
			assert.Equal(t, reloads, *r.reloads)
		})
	}
}
