package host

import (
	"crypto/sha256"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRenderMTASTSNginxConf builds one TLS server block per enabled
// domain: listens on 443, presents the certificate chosen for that
// policy host, and serves the policy file from the domain's policy dir.
// Anything else 404s so the policy host never leaks other content.
func TestRenderMTASTSNginxConf(t *testing.T) {
	entries := []mtaSTSHost{
		{Domain: "example.com", Cert: "/etc/phpanel/certs/mail/example.com.crt", Key: "/etc/phpanel/certs/mail/example.com.key"},
		{Domain: "secure.org", Cert: hostCertPath, Key: hostKeyPath},
	}
	conf := renderMTASTSNginxConf(entries, false)

	for _, want := range []string{
		"server_name mta-sts.example.com;",
		"server_name mta-sts.secure.org;",
		"listen 443 ssl;",
		"listen [::]:443 ssl;",
		"ssl_certificate /etc/phpanel/certs/mail/example.com.crt;",
		"ssl_certificate_key /etc/phpanel/certs/mail/example.com.key;",
		"ssl_certificate /etc/phpanel/certs/host.crt;",
		"ssl_certificate_key /etc/phpanel/certs/host.key;",
		"root /var/lib/phpanel/mta-sts/example.com;",
		"location = /.well-known/mta-sts.txt {",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("conf missing %q\n---\n%s", want, conf)
		}
	}
	// nginx 1.25.1+ (Debian 13, Ubuntu 26.04) deprecates the inline
	// `listen ... http2` parameter in favour of the standalone `http2 on;`
	// directive. HTTP/2 is a per-server-block property, so exactly one
	// directive per block, not one per listen line (which nginx rejects
	// as a duplicate).
	if strings.Contains(conf, "ssl http2") {
		t.Errorf("conf uses deprecated inline http2 parameter:\n%s", conf)
	}
	if got := strings.Count(conf, "http2 on;"); got != len(entries) {
		t.Errorf("expected one `http2 on;` per server block (%d), got %d:\n%s", len(entries), got, conf)
	}
}

// TestRenderMTASTSNginxConfOldNginx: nginx before 1.25.1 (Ubuntu 24.04
// ships 1.24.0) rejects the standalone `http2` directive, which fails
// `nginx -t` for the whole host. Both listen lines carry the http2
// parameter instead.
func TestRenderMTASTSNginxConfOldNginx(t *testing.T) {
	entries := []mtaSTSHost{
		{Domain: "example.com", Cert: hostCertPath, Key: hostKeyPath},
		{Domain: "secure.org", Cert: hostCertPath, Key: hostKeyPath},
	}
	conf := renderMTASTSNginxConf(entries, true)

	assert.Equal(t, len(entries), strings.Count(conf, "server {\n    listen 443 ssl http2;\n    listen [::]:443 ssl http2;\n    server_name mta-sts."))
	assert.NotContains(t, conf, "http2 on;")
	assert.Equal(t, 2*len(entries), strings.Count(conf, "http2"))
}

// TestRenderMTASTSNginxConf_EmptyWhenNoEntries: no enabled domains
// means no server block (the caller removes the conf file).
func TestRenderMTASTSNginxConf_EmptyWhenNoEntries(t *testing.T) {
	if got := renderMTASTSNginxConf(nil, false); got != "" {
		t.Errorf("want empty conf for no entries, got %q", got)
	}
}

// TestWriteMTASTSPolicies writes one policy file per enabled domain at
// <policyDir>/<domain>/.well-known/mta-sts.txt with the rendered body,
// and prunes a domain whose policy is no longer wanted.
func TestWriteMTASTSPolicies(t *testing.T) {
	dir := t.TempDir()

	// Pre-seed a stale domain that should be pruned.
	stale := filepath.Join(dir, "old.example", ".well-known")
	if err := os.MkdirAll(stale, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "mta-sts.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	entries := []mtaStsEntry{{Domain: "example.com", Mode: "enforce"}}
	if err := writeMTASTSPolicies(dir, entries); err != nil {
		t.Fatalf("writeMTASTSPolicies: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(dir, "example.com", ".well-known", "mta-sts.txt"))
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	if !strings.Contains(string(got), "mode: enforce") {
		t.Errorf("policy body wrong: %q", got)
	}

	if _, err := os.Stat(filepath.Join(dir, "old.example")); !os.IsNotExist(err) {
		t.Errorf("stale domain dir not pruned: err=%v", err)
	}
}

func TestWriteMTASTSPoliciesRejectsUnsafeDomain(t *testing.T) {
	err := writeMTASTSPolicies(t.TempDir(), []mtaStsEntry{{Domain: "../escape.example", Mode: "enforce"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid mta-sts domain")
}

func TestReconcileMTASTSConfRemovesEmptyExistingConf(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "mta-sts.conf")
	require.NoError(t, os.WriteFile(confPath, nil, 0o644))

	changed, err := reconcileMTASTSConfAt("", confPath)
	require.NoError(t, err)
	assert.True(t, changed)

	_, err = os.Stat(confPath)
	assert.True(t, os.IsNotExist(err), "empty disabled conf should be removed, got %v", err)
}

func TestReconcileMTASTSConfReturnsExistingReadErrors(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "mta-sts.conf")
	require.NoError(t, os.Mkdir(confPath, 0o755))

	changed, err := reconcileMTASTSConfAt("", confPath)
	require.Error(t, err)
	assert.False(t, changed)
	assert.Contains(t, err.Error(), "read existing conf")
}

func TestMTASTSServedHostsRequirePolicySANs(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCert(t, "agent.example", []string{"agent.example", "mta-sts.example.com"})
	host := func(domain string) []mtaSTSHost {
		return mtaSTSServedHosts([]mtaStsEntry{{Domain: domain, Mode: "enforce"}}, filepath.Join(dir, "mail"), certPath, keyPath)
	}

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	require.NoError(t, err)
	assert.Equal(t, []mtaSTSHost{{Domain: "example.com", Cert: certPath, Key: keyPath, fingerprint: sha256.Sum256(pair.Certificate[0])}}, host("example.com"))
	assert.Empty(t, host("missing.example"))
	_, otherKey := writeTestCert(t, "other.example", nil)
	assert.Empty(t, mtaSTSServedHosts([]mtaStsEntry{{Domain: "example.com", Mode: "enforce"}}, dir, certPath, otherKey))
	assert.Empty(t, mtaSTSServedHosts([]mtaStsEntry{{Domain: "example.com", Mode: "enforce"}}, dir, certPath, filepath.Join(dir, "missing.key")))
}

func TestMTASTSServedHostsPreferTheDomainCertificate(t *testing.T) {
	mailDir := t.TempDir()
	hostCert, hostKey := writeTestCert(t, "agent.example", []string{"agent.example", "mta-sts.alpha.example"})
	cert, key := writeTestCert(t, "mail.alpha.example", []string{"mail.alpha.example", "mta-sts.alpha.example"})
	wantCert, wantKey := mailCertPaths(mailDir, "alpha.example")
	for src, dst := range map[string]string{cert: wantCert, key: wantKey} {
		body, err := os.ReadFile(src)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(dst, body, 0o600))
	}
	// A pair without the policy host does not serve it.
	onlyMail, onlyMailKey := writeTestCert(t, "mail.beta.example", []string{"mail.beta.example"})
	betaCert, betaKey := mailCertPaths(mailDir, "beta.example")
	for src, dst := range map[string]string{onlyMail: betaCert, onlyMailKey: betaKey} {
		body, err := os.ReadFile(src)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(dst, body, 0o600))
	}

	got := mtaSTSServedHosts([]mtaStsEntry{
		{Domain: "alpha.example", Mode: "testing"},
		{Domain: "beta.example", Mode: "testing"},
	}, mailDir, hostCert, hostKey)
	pair, err := tls.LoadX509KeyPair(wantCert, wantKey)
	require.NoError(t, err)
	assert.Equal(t, []mtaSTSHost{{Domain: "alpha.example", Cert: wantCert, Key: wantKey, fingerprint: sha256.Sum256(pair.Certificate[0])}}, got)
}

func TestMTASTSConfRetriesActivation(t *testing.T) {
	for _, conf := range []string{"new policy vhost", ""} {
		t.Run("wanted="+conf, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mta-sts.conf")
			require.NoError(t, os.WriteFile(path, []byte("old policy vhost"), 0o644))
			changed, err := reconcileMTASTSConfAt(conf, path)
			require.NoError(t, err)
			require.True(t, changed)
			// The first pass stopped after publication, before nginx reloaded.
			changed, err = reconcileMTASTSConfAt(conf, path)
			require.NoError(t, err)
			require.True(t, changed, "retry must reload the published configuration")
			require.NoError(t, completeMTASTSReload(path))
			changed, err = reconcileMTASTSConfAt(conf, path)
			require.NoError(t, err)
			assert.False(t, changed)
		})
	}
}
