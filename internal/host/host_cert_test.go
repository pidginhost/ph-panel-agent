package host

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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/config"
)

// TestReadMailDomains covers the parser used by EnsureHostCert
// to derive the per-domain mail certificates from /etc/phpanel/mail/domains. The file
// is the postfix virtual_mailbox_domains source: one domain per
// line, optionally followed by a status word after a tab. We've
// shipped a bug here before (missed the trailing-tab format), so
// the table-driven cases lock down the format the mail provisioner
// emits today.
func TestReadMailDomains(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "missing file returns nil",
			body: "",
			want: nil,
		},
		{
			name: "single domain with OK suffix",
			body: "example.com\tOK\n",
			want: []string{"example.com"},
		},
		{
			name: "multiple domains, mixed whitespace",
			body: "alpha.example\tOK\nbeta.example OK\ngamma.example\n",
			want: []string{"alpha.example", "beta.example", "gamma.example"},
		},
		{
			name: "comments and blanks ignored",
			body: "# header comment\n\nalpha.example\tOK\n# trailing\n",
			want: []string{"alpha.example"},
		},
		{
			name: "duplicates collapsed (different cases)",
			body: "Alpha.Example\tOK\nalpha.example\tOK\n",
			want: []string{"alpha.example"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "domains")
			if tc.body != "" {
				if err := os.WriteFile(path, []byte(tc.body), 0644); err != nil {
					t.Fatal(err)
				}
			}
			got, err := readMailDomains(path)
			require.NoError(t, err)
			if !equalStringSlices(got, tc.want) {
				t.Errorf("readMailDomains(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}

// TestReadMailDomains_NonexistentFile checks the missing-file
// path doesn't surface as an error — bootstrap on a host with no
// mail provisioner should still issue a host-only cert.
func TestReadMailDomains_NonexistentFile(t *testing.T) {
	got, err := readMailDomains(filepath.Join(t.TempDir(), "does-not-exist"))
	require.NoError(t, err)
	if got != nil {
		t.Errorf("expected nil for missing file, got %v", got)
	}
}

// TestCertCoversAllSANs covers the SAN check that decides whether
// to skip re-issuance. A cert that still has 30+ days of validity
// but is missing a tenant's mail.<domain> SAN must trigger a
// re-issue — we got bitten on a previous deploy by an "is the
// cert recent?" check that didn't look at the SAN list.
func TestCertCoversAllSANs(t *testing.T) {
	hostCN := "phpanel-test-agent.example.net"
	mailA := "mail.alpha.example"
	mailB := "mail.beta.example"
	certPath, keyPath := writeTestCert(t, hostCN, []string{hostCN, mailA})

	cases := []struct {
		name   string
		wanted []string
		want   bool
	}{
		{"covers everything requested", []string{hostCN, mailA}, true},
		{"covers the primary SAN", []string{hostCN}, true},
		{"missing tenant SAN", []string{hostCN, mailA, mailB}, false},
		{"case-insensitive match", []string{"PHPanel-Test-Agent.Example.net", "Mail.Alpha.Example"}, true},
		{"empty wanted set: trivially true", []string{}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := certCoversAllSANs(certPath, keyPath, tc.wanted, 0)
			if got != tc.want {
				t.Errorf("certCoversAllSANs(%v) = %v, want %v", tc.wanted, got, tc.want)
			}
		})
	}
}

// TestCertCoversAllSANs_NonexistentFile guards the early-return
// branch — a missing cert path means "definitely not covered",
// triggering re-issue rather than crashing.
func TestCertCoversAllSANs_NonexistentFile(t *testing.T) {
	if certCoversAllSANs(filepath.Join(t.TempDir(), "missing.crt"), "missing.key", []string{"foo"}, 0) {
		t.Error("missing cert file should return false")
	}
}

// writeTestCert writes a self-signed cert with the given CN +
// DNSNames into a tempdir and returns the path. Just enough x509
// to populate the fields certCoversAllSANs reads — not validity
// or signing chain.
func writeTestCert(t *testing.T, cn string, sans []string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     sans,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "test.crt")
	body := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, body, 0644); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(filepath.Dir(path), "test.key")
	key, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, keyPath
}

func TestMergeHostCertSANs(t *testing.T) {
	base := []string{"host.example.com", "mail.t1.com"}

	tests := []struct {
		name    string
		dav     string
		want    []string
		wantErr bool
	}{
		{"empty dav unchanged", "", base, false},
		{"dav equals hostname", "host.example.com", base, false},
		{"dav already present", "mail.t1.com", base, false},
		{"valid name appended for shared preflight", "dav.example.com", append(append([]string{}, base...), "dav.example.com"), false},
		{"trims and normalizes fqdn", " DAV.Example.COM. ", append(append([]string{}, base...), "dav.example.com"), false},
		{"invalid name excluded", "203.0.113.10", base, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mergeHostCertSANs(append([]string{}, base...), tc.dav, "host.example.com")
			require.Equal(t, tc.wantErr, err != nil, "err = %v", err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestMergeHostCertSANsRejectsInvalidDAVHostname(t *testing.T) {
	base := []string{"host.example.com"}
	got, err := mergeHostCertSANs(append([]string{}, base...), "203.0.113.10", "host.example.com")
	require.Error(t, err)
	assert.Equal(t, base, got)
}

func TestDAVUsesManagedHostCert(t *testing.T) {
	tests := []struct {
		name string
		cfg  *config.Config
		want bool
	}{
		{
			name: "nil config",
			cfg:  nil,
			want: false,
		},
		{
			name: "disabled DAV",
			cfg: &config.Config{DAV: config.DAVConfig{
				Enabled:  false,
				CertFile: hostCertPath,
				KeyFile:  hostKeyPath,
			}},
			want: false,
		},
		{
			name: "managed host cert",
			cfg: &config.Config{DAV: config.DAVConfig{
				Enabled:  true,
				CertFile: hostCertPath,
				KeyFile:  hostKeyPath,
			}},
			want: true,
		},
		{
			name: "managed host cert with surrounding whitespace",
			cfg: &config.Config{DAV: config.DAVConfig{
				Enabled:  true,
				CertFile: " " + hostCertPath + " ",
				KeyFile:  " " + hostKeyPath + " ",
			}},
			want: true,
		},
		{
			name: "custom DAV cert",
			cfg: &config.Config{DAV: config.DAVConfig{
				Enabled:  true,
				CertFile: "/etc/custom/dav.crt",
				KeyFile:  hostKeyPath,
			}},
			want: false,
		},
		{
			name: "custom DAV key",
			cfg: &config.Config{DAV: config.DAVConfig{
				Enabled:  true,
				CertFile: hostCertPath,
				KeyFile:  "/etc/custom/dav.key",
			}},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, DAVUsesManagedHostCert(tt.cfg))
		})
	}
}

func TestMergeDAVHostCertSANsUsesOnlyManagedDAVCert(t *testing.T) {
	base := []string{"host.example.com"}

	t.Run("custom DAV cert leaves SANs unchanged", func(t *testing.T) {
		cfg := &config.Config{DAV: config.DAVConfig{
			Enabled:      true,
			CertFile:     "/etc/custom/dav.crt",
			KeyFile:      "/etc/custom/dav.key",
			ACMEHostname: "dav.example.com",
		}}
		got, err := mergeDAVHostCertSANs(append([]string{}, base...), cfg, "host.example.com")
		require.NoError(t, err)
		assert.Equal(t, base, got)
	})

	t.Run("managed DAV cert appends normalized hostname for shared preflight", func(t *testing.T) {
		cfg := &config.Config{DAV: config.DAVConfig{
			Enabled:      true,
			CertFile:     hostCertPath,
			KeyFile:      hostKeyPath,
			ACMEHostname: " DAV.Example.COM. ",
		}}
		got, err := mergeDAVHostCertSANs(append([]string{}, base...), cfg, "host.example.com")
		require.NoError(t, err)
		assert.Equal(t, []string{"host.example.com", "dav.example.com"}, got)
	})
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
