package listener

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func selfSignedPEM(t *testing.T, cn string) ([]byte, []byte) {
	t.Helper()
	return selfSignedForName(t, cn, cn)
}

func selfSignedForName(t *testing.T, cn, name string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{name},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func selfSignedCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	certPEM, keyPEM := selfSignedPEM(t, cn)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return cert
}

func writeSelfSigned(t *testing.T, certPath, keyPath, cn string) {
	t.Helper()
	certPEM, keyPEM := selfSignedPEM(t, cn)
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
}

func leafCN(t *testing.T, cert *tls.Certificate) string {
	t.Helper()
	require.NotNil(t, cert)
	require.NotEmpty(t, cert.Certificate)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	return leaf.Subject.CommonName
}

func TestReloadingCertHotReloadsOnChange(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "host.crt")
	keyPath := filepath.Join(dir, "host.key")
	writeSelfSigned(t, certPath, keyPath, "first.example.com")

	rc, err := NewReloadingCert(certPath, keyPath)
	require.NoError(t, err)
	got, err := rc.GetCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, "first.example.com", leafCN(t, got))

	// A renewal rewrites the files in place. Bump the modtime explicitly so
	// the staleness check fires regardless of filesystem mtime resolution.
	writeSelfSigned(t, certPath, keyPath, "second.example.com")
	future := time.Now().Add(time.Second)
	require.NoError(t, os.Chtimes(certPath, future, future))
	require.NoError(t, os.Chtimes(keyPath, future, future))

	got, err = rc.GetCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, "second.example.com", leafCN(t, got))
}

func TestReloadingCertDoesNotCacheUnstableFileSnapshot(t *testing.T) {
	first := selfSignedCert(t, "first.example.com")
	second := selfSignedCert(t, "second.example.com")
	base := time.Unix(100, 0)

	tests := []struct {
		name  string
		stats []time.Time
		want  string
	}{
		{
			name: "reloads when retry sees stable files",
			stats: []time.Time{
				base.Add(time.Second),     // stale check
				base.Add(time.Second),     // first load, before
				base.Add(2 * time.Second), // first load, after: files changed
				base.Add(2 * time.Second), // retry, before
				base.Add(2 * time.Second), // retry, after: stable
			},
			want: "second.example.com",
		},
		{
			name: "keeps cached cert when files keep changing",
			stats: []time.Time{
				base.Add(time.Second),     // stale check
				base.Add(time.Second),     // first load, before
				base.Add(2 * time.Second), // first load, after: files changed
				base.Add(2 * time.Second), // retry, before
				base.Add(3 * time.Second), // retry, after: files changed again
			},
			want: "first.example.com",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			statCalls := 0
			rc := &ReloadingCert{
				certFile: "host.crt",
				keyFile:  "host.key",
				cached:   &first,
				certMod:  base,
				keyMod:   base,
				loadKeyPair: func(_, _ string) (tls.Certificate, error) {
					return second, nil
				},
				statModTimes: func(_, _ string) (time.Time, time.Time, error) {
					require.Less(t, statCalls, len(tc.stats), "unexpected modtime read")
					mt := tc.stats[statCalls]
					statCalls++
					return mt, mt, nil
				},
			}

			got, err := rc.GetCertificate(nil)
			require.NoError(t, err)
			assert.Equal(t, tc.want, leafCN(t, got))
			assert.Equal(t, len(tc.stats), statCalls)
		})
	}
}

func TestReloadingCertMissingFilesFailsConstruction(t *testing.T) {
	dir := t.TempDir()
	_, err := NewReloadingCert(filepath.Join(dir, "nope.crt"), filepath.Join(dir, "nope.key"))
	require.Error(t, err)
}

func TestPendingReloadingCertServesOnceFilesExist(t *testing.T) {
	// First boot: the DAV listener starts before the host certificate is
	// issued. Handshakes fail until it exists, then the cert is served.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "host.crt")
	keyPath := filepath.Join(dir, "host.key")
	_, err := NewReloadingCert(certPath, keyPath)
	require.ErrorIs(t, err, os.ErrNotExist)

	rc := NewPendingReloadingCert(certPath, keyPath)
	cert, err := rc.GetCertificate(nil)
	require.Error(t, err)
	assert.Nil(t, cert)

	writeSelfSigned(t, certPath, keyPath, "host.example.com")
	cert, err = rc.GetCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, "host.example.com", leafCN(t, cert))
}

func TestPendingReloadingCertRejectsIncompletePairs(t *testing.T) {
	certPEM, keyPEM := selfSignedPEM(t, "host.example.com")
	_, otherKeyPEM := selfSignedPEM(t, "other.example.com")
	for _, tc := range []struct {
		name string
		cert []byte
		key  []byte
	}{
		{name: "both missing"},
		{name: "certificate missing", key: keyPEM},
		{name: "key missing", cert: certPEM},
		{name: "malformed certificate", cert: []byte("invalid PEM"), key: keyPEM},
		{name: "malformed key", cert: certPEM, key: []byte("invalid PEM")},
		{name: "mismatched pair", cert: certPEM, key: otherKeyPEM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath := filepath.Join(dir, "host.crt"), filepath.Join(dir, "host.key")
			if tc.cert != nil {
				require.NoError(t, os.WriteFile(certPath, tc.cert, 0o600))
			}
			if tc.key != nil {
				require.NoError(t, os.WriteFile(keyPath, tc.key, 0o600))
			}
			rc := NewPendingReloadingCert(certPath, keyPath)
			cert, err := rc.GetCertificate(nil)
			require.Error(t, err)
			assert.Nil(t, cert, "an empty holder must never return (nil, nil)")

			require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
			require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
			cert, err = rc.GetCertificate(nil)
			require.NoError(t, err)
			assert.Equal(t, "host.example.com", leafCN(t, cert))
		})
	}
}

// The _caldavs/_carddavs SRV records send clients to mail.<domain>, so
// DAV presents that domain's pair from the mail/ directory beside its
// default certificate, and the default for any other name.
func TestReloadingCertSelectsMailDomainBySNI(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "host.crt"), filepath.Join(dir, "host.key")
	writeSelfSigned(t, certPath, keyPath, "node1.example.net")
	require.NoError(t, os.Mkdir(filepath.Join(dir, "mail"), 0o700))
	writeSelfSigned(t, filepath.Join(dir, "mail", "alpha.example.crt"), filepath.Join(dir, "mail", "alpha.example.key"), "mail.alpha.example")

	r, err := NewReloadingCert(certPath, keyPath)
	require.NoError(t, err)
	get := func(name string) string {
		t.Helper()
		c, err := r.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
		require.NoError(t, err)
		return leafCN(t, c)
	}

	assert.Equal(t, "mail.alpha.example", get("mail.alpha.example"))
	assert.Equal(t, "mail.alpha.example", get("MAIL.Alpha.Example"))
	assert.Equal(t, "node1.example.net", get(""))
	assert.Equal(t, "node1.example.net", get("mail.beta.example"), "no pair: the default")
	assert.Equal(t, "node1.example.net", get("alpha.example"))
	assert.Equal(t, "node1.example.net", get("mail.../host"), "never a path outside the directory")

	// A renewal is picked up, and a removed pair falls back.
	time.Sleep(10 * time.Millisecond)
	renewed, key := selfSignedForName(t, "mail.alpha.example renewed", "mail.alpha.example")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mail", "alpha.example.crt"), renewed, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mail", "alpha.example.key"), key, 0o600))
	future := time.Now().Add(time.Minute)
	for _, p := range []string{"alpha.example.crt", "alpha.example.key"} {
		require.NoError(t, os.Chtimes(filepath.Join(dir, "mail", p), future, future))
	}
	assert.Equal(t, "mail.alpha.example renewed", get("mail.alpha.example"))
	require.NoError(t, os.Remove(filepath.Join(dir, "mail", "alpha.example.crt")))
	assert.Equal(t, "node1.example.net", get("mail.alpha.example"))
}

func TestDAVMailFallbackForUnusablePair(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "host.crt"), filepath.Join(dir, "host.key")
	writeSelfSigned(t, cert, key, "host.example")
	r, err := NewReloadingCert(cert, key)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(r.mailDir, 0o700))
	for _, domain := range []string{"wrong.example", "missing.example"} {
		t.Run(domain, func(t *testing.T) {
			c, k := filepath.Join(r.mailDir, domain+".crt"), filepath.Join(r.mailDir, domain+".key")
			hello := &tls.ClientHelloInfo{ServerName: "mail." + domain}
			if domain == "missing.example" {
				writeSelfSigned(t, c, k, hello.ServerName)
				got, err := r.GetCertificate(hello)
				require.NoError(t, err)
				assert.Equal(t, hello.ServerName, leafCN(t, got))
				require.NoError(t, os.Remove(k))
			} else {
				writeSelfSigned(t, c, k, "mail.other.example")
			}
			got, err := r.GetCertificate(hello)
			require.NoError(t, err)
			assert.Equal(t, "host.example", leafCN(t, got))
		})
	}
}
