package nginx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestRenderVHostUsesConfiguredCertificateDirectory(t *testing.T) {
	for _, name := range []string{"site.example", "sub.site.example"} {
		t.Run(name, func(t *testing.T) {
			certDir := t.TempDir()
			writeSymlinkGuardCert(t, certDir, name)
			_, err := provisioner.PrepareCertPairConfig(filepath.Join(certDir, name))
			require.NoError(t, err)
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
			conf, err := RenderVHost(tenant, provisioner.DomainInfo{Name: name, SSLEnabled: true}, t.TempDir(), certDir)
			require.NoError(t, err)
			include := filepath.Join(certDir, name, "live", "ssl_certificate.conf")
			assert.Contains(t, conf, "include "+include+";")
			data, err := os.ReadFile(include)
			require.NoError(t, err)
			fields := strings.Fields(string(data))
			require.Len(t, fields, 4)
			for _, path := range []string{fields[1], fields[3]} {
				assert.True(t, strings.HasPrefix(path, filepath.Join(certDir, name, "pair-")))
				assert.FileExists(t, strings.TrimSuffix(path, ";"))
			}
			assert.Equal(t, "ssl_certificate", fields[0])
			assert.Equal(t, "ssl_certificate_key", fields[2])
		})
	}
}

func TestLegacyCertificateRenderPinsBeforeRotation(t *testing.T) {
	certDir := t.TempDir()
	const name = "site.example"
	writeSymlinkGuardCert(t, certDir, name)
	p := NewProvisioner(t.TempDir(), t.TempDir(), certDir, nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{{Name: name, SSLEnabled: true}},
	})
	require.NoError(t, err)
	include, err := os.ReadFile(filepath.Join(certDir, name, "live", "ssl_certificate.conf"))
	require.NoError(t, err)
	fields := strings.Fields(string(include))
	require.Len(t, fields, 4)
	certPath, keyPath := strings.TrimSuffix(fields[1], ";"), strings.TrimSuffix(fields[3], ";")
	cert, err := os.ReadFile(certPath)
	require.NoError(t, err)
	_, err = provisioner.InstallCertPair(filepath.Join(certDir, name), []byte("new-cert"), []byte("new-key"))
	require.NoError(t, err)
	key, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	assert.Equal(t, "cert", string(cert))
	assert.Equal(t, "key", string(key))
}

func TestVHostPreflightDoesNotAdoptCertificates(t *testing.T) {
	certDir := t.TempDir()
	writeSymlinkGuardCert(t, certDir, "site.example")
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice", Domains: []provisioner.DomainInfo{
		{Name: "site.example", SSLEnabled: true},
		{Name: "bad.example", DocumentRoot: "../outside"},
	}}
	err := validateTenantVHosts(tenant, VHostDirs{ConfigDir: t.TempDir(), CertDir: certDir, SocketDir: t.TempDir(), DomlogsDir: t.TempDir()})
	require.ErrorIs(t, err, provisioner.ErrUnsafeDocumentRoot)
	for _, name := range []string{"cert.pem", "key.pem"} {
		info, err := os.Lstat(filepath.Join(certDir, "site.example", name))
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular(), "preflight must not publish certificate links")
	}
	entries, err := os.ReadDir(filepath.Join(certDir, "site.example"))
	require.NoError(t, err)
	assert.Len(t, entries, 2)
}

func TestManagedCertificateUsesOneGenerationInclude(t *testing.T) {
	for _, suspended := range []bool{false, true} {
		t.Run(map[bool]string{false: "active", true: "suspended"}[suspended], func(t *testing.T) {
			certDir, configDir := t.TempDir(), t.TempDir()
			domain := provisioner.DomainInfo{Name: "site.example", SSLEnabled: true}
			_, err := provisioner.InstallCertPair(filepath.Join(certDir, domain.Name), []byte("cert"), []byte("key"))
			require.NoError(t, err)
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice", Domains: []provisioner.DomainInfo{domain}}
			var conf string
			if suspended {
				p := NewProvisioner(configDir, t.TempDir(), certDir, nil).
					WithSuspendedDir(t.TempDir()).WithLogrotateDir(t.TempDir())
				_, err = p.Suspend(context.Background(), tenant)
				require.NoError(t, err)
				data, readErr := os.ReadFile(filepath.Join(configDir, domain.Name+".conf"))
				require.NoError(t, readErr)
				conf = string(data)
			} else {
				conf, err = RenderVHost(tenant, domain, t.TempDir(), certDir)
				require.NoError(t, err)
			}
			assert.Contains(t, conf, "include "+filepath.Join(certDir, domain.Name, "live", "ssl_certificate.conf")+";")
			assert.NotContains(t, conf, "ssl_certificate_key ", "both directives must come from the same opened include")
		})
	}
}
