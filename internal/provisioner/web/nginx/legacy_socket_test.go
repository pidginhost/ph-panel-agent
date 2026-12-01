package nginx_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// legacySocketFixture lays out what the runtime provisioner leaves in the
// shared socket dir while a tenant migrates to its private socket dir: root
// symlinks at the old names (so vhosts written before the migration keep
// working) plus entries that are not the runtime's compatibility links.
func legacySocketFixture(t *testing.T) (socketDir string, links, others []string) {
	t.Helper()
	socketDir, err := os.MkdirTemp("/tmp", "phpanel-web-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(socketDir)) })
	require.NoError(t, os.Mkdir(filepath.Join(socketDir, "alice"), 0o750))
	links = []string{
		filepath.Join(socketDir, "alice.sock"),
		filepath.Join(socketDir, "alice.php-8.3.sock"),
	}
	for _, link := range links {
		require.NoError(t, os.Symlink(filepath.Join("alice", filepath.Base(link)), link))
		ln, err := net.Listen("unix", filepath.Join(socketDir, "alice", filepath.Base(link)))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, ln.Close()) })
	}
	others = []string{
		// A socket inode still bound by a pool the runtime could not move.
		filepath.Join(socketDir, "alice.php-7.4.sock"),
		// Another tenant's compatibility link.
		filepath.Join(socketDir, "bob.sock"),
	}
	require.NoError(t, os.WriteFile(others[0], nil, 0o600))
	require.NoError(t, os.Symlink(filepath.Join("bob", "bob.sock"), others[1]))
	return socketDir, links, others
}

func legacySocketTenant(t *testing.T) *provisioner.TenantInfo {
	t.Helper()
	return &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  t.TempDir(),
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{
			{Name: "main.example"},
			{Name: "legacy.example", PHPVersion: "8.3"},
		},
	}
}

func TestProvisionKeepsLegacySocketLinksForDrainingNginxWorkers(t *testing.T) {
	socketDir, links, others := legacySocketFixture(t)
	configDir := t.TempDir()
	plat := &recordingPlatform{webUser: "www-data"}
	p := newTestProvisioner(configDir, socketDir, t.TempDir(), plat).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

	_, err := p.Provision(context.Background(), legacySocketTenant(t))
	require.NoError(t, err)
	require.Equal(t, 1, plat.serviceReloadCalls)

	for _, name := range []string{"main.example", "legacy.example"} {
		data, readErr := os.ReadFile(filepath.Join(configDir, name+".conf"))
		require.NoError(t, readErr)
		assert.Contains(t, string(data), "fastcgi_pass unix:"+filepath.Join(socketDir, "alice")+"/")
	}
	for _, link := range links {
		// A successful reload only signals nginx. Old workers can still
		// dispatch requests through their previous backend paths afterward.
		conn, dialErr := net.Dial("unix", link)
		require.NoError(t, dialErr, "draining workers must still reach %s", link)
		require.NoError(t, conn.Close())
	}
	for _, other := range others {
		_, statErr := os.Lstat(other)
		assert.NoError(t, statErr, "nginx must preserve runtime-owned socket entries: %s", other)
	}
}

func TestProvisionKeepsLegacySocketLinksWhenReloadFails(t *testing.T) {
	socketDir, links, _ := legacySocketFixture(t)
	plat := &recordingPlatform{webUser: "www-data", serviceReloadErr: errors.New("reload refused")}
	p := newTestProvisioner(t.TempDir(), socketDir, t.TempDir(), plat).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

	_, err := p.Provision(context.Background(), legacySocketTenant(t))
	require.ErrorContains(t, err, "reload refused")

	for _, link := range links {
		info, statErr := os.Lstat(link)
		require.NoError(t, statErr, "running nginx still uses the old vhosts: %s must keep resolving", link)
		assert.NotZero(t, info.Mode()&os.ModeSymlink)
	}
}
