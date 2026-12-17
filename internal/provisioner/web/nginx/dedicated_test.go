package nginx

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func dedicatedTenant(v6 bool, domains ...provisioner.DomainInfo) *provisioner.TenantInfo {
	t := goldenTenant("php", "8.4", domains...)
	t.Addresses = &provisioner.TenantAddresses{IPs: []netip.Addr{netip.MustParseAddr("198.51.100.10")}, DefaultDomain: "plain.example"}
	if v6 {
		t.Addresses.IPs = append(t.Addresses.IPs, netip.MustParseAddr("2001:db8::10"))
	}
	return t
}

func listenLines(vhost string) []string {
	var out []string
	for _, line := range strings.Split(vhost, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "listen ") {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}

func TestDedicatedAddressListens(t *testing.T) {
	SetLegacyHTTP2(t, false)
	root := t.TempDir()
	dirs := VHostDirs{ConfigDir: filepath.Join(root, "conf"), SocketDir: "/run/phpanel", CertDir: filepath.Join(root, "certs"), ModsecDir: "/etc/nginx/modsec/phpanel", DomlogsDir: "/var/log/phpanel/domlogs"}
	writeGoldenCert(t, dirs.CertDir, "plain.example")
	writeGoldenCert(t, dirs.CertDir, "blog.plain.example")

	plain := goldenDomains()["plain"]
	plain.SSLEnabled = true
	vhost, err := RenderVHostWithDirs(dedicatedTenant(true, plain), plain, dirs)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"listen 80;", "listen 198.51.100.10:80 default_server;", "listen [::]:80;", "listen [2001:db8::10]:80 default_server;",
		"listen 443 ssl;", "listen 198.51.100.10:443 default_server ssl;", "listen [::]:443 ssl;", "listen [2001:db8::10]:443 default_server ssl;",
	}, listenLines(vhost))

	// Apart from the listen lines the vhost is the one of a shared account.
	shared, err := RenderVHostWithDirs(goldenTenant("php", "8.4", plain), plain, dirs)
	require.NoError(t, err)
	var kept []string
	for _, line := range strings.Split(vhost, "\n") {
		if !strings.Contains(line, "listen 198.51.100.10") && !strings.Contains(line, "listen [") {
			kept = append(kept, line)
		}
	}
	assert.Equal(t, shared, strings.Join(kept, "\n"))

	// Another domain of the account listens on the address but is not its default.
	controls := goldenDomains()["controls"]
	vhost, err = RenderVHostWithDirs(dedicatedTenant(false, plain, controls), controls, dirs)
	require.NoError(t, err)
	assert.Equal(t, []string{"listen 80;", "listen 198.51.100.10:80;"}, listenLines(vhost))

	sub := provisioner.SubdomainInfo{Name: "blog.plain.example", DocumentRoot: "sites/blog", SSLEnabled: true}
	vhost, err = renderSubdomainVHost(dedicatedTenant(false, plain), sub, dirs.SocketDir, dirs.CertDir, dirs.ModsecDir, dirs.DomlogsDir)
	require.NoError(t, err)
	assert.Equal(t, []string{"listen 80;", "listen 198.51.100.10:80;", "listen 443 ssl;", "listen 198.51.100.10:443 ssl;"}, listenLines(vhost))
}

func TestDedicatedAddressStaticCanonicalRedirect(t *testing.T) {
	SetLegacyHTTP2(t, false)
	root := t.TempDir()
	dirs := VHostDirs{ConfigDir: filepath.Join(root, "conf"), SocketDir: "/run/phpanel", CertDir: filepath.Join(root, "certs"), DomlogsDir: "/var/log/phpanel/domlogs", StaticDir: filepath.Join(root, "static")}
	plain := goldenDomains()["plain"]
	plain.DocumentRoot = "sites/plain.example/current"
	plain.StaticSite = &provisioner.StaticSiteInfo{Site: "plain.example"}
	plain.CanonicalName = "www.plain.example"
	vhost, err := RenderVHostWithDirs(dedicatedTenant(false, plain), plain, dirs)
	require.NoError(t, err)
	blocks := strings.Split(vhost, "\nserver {")
	require.Len(t, blocks, 3, vhost)
	assert.Equal(t, []string{"listen 80;", "listen 198.51.100.10:80;"}, listenLines(blocks[1]), "the redirect block is not the default")
	assert.Equal(t, []string{"listen 80;", "listen 198.51.100.10:80 default_server;"}, listenLines(blocks[2]))
}

func TestDedicatedAddressSuspendedVHost(t *testing.T) {
	SetLegacyHTTP2(t, false)
	configDir, certDir, homeDir := t.TempDir(), t.TempDir(), t.TempDir()
	writeGoldenCert(t, certDir, "plain.example")
	tenant := dedicatedTenant(true, provisioner.DomainInfo{Name: "plain.example", DocumentRoot: filepath.Join(homeDir, "public_html"), SSLEnabled: true})
	tenant.HomeDir = homeDir
	p := NewProvisioner(configDir, "/run/phpanel", certDir, nil).WithSuspendedDir(t.TempDir()).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	SetTenantIDCheck(p, (platform.TenantIDFloor{UID: 1000, GID: os.Getgid()}).Check)
	_, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(configDir, "plain.example.conf"))
	require.NoError(t, err)
	assert.Equal(t, []string{
		"listen 80;", "listen 198.51.100.10:80 default_server;", "listen [::]:80;", "listen [2001:db8::10]:80 default_server;",
		"listen 443 ssl;", "listen 198.51.100.10:443 default_server ssl;", "listen [::]:443 ssl;", "listen [2001:db8::10]:443 default_server ssl;",
	}, listenLines(string(data)))
}

func TestDedicatedDefaultMatchesAbsoluteName(t *testing.T) {
	set := accountListens(dedicatedTenant(false), "Plain.Example.")
	assert.Contains(t, set.HTTP, "198.51.100.10:80 default_server")
	assert.Contains(t, set.TLS, "198.51.100.10:443 default_server")
}
