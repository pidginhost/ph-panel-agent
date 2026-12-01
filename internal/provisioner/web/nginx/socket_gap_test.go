package nginx

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestKnownGapTenantCanRedirectItsBackendSocket pins the runtime socket gap
// recorded in docs/STATUS.md. nginx reaches a tenant runtime through a name
// inside the tenant-owned <socket_dir>/<username> directory, and a unix
// connect follows a symlink at that name, so the tenant can point its own
// vhost's backend at any socket the web server's groups can open, another
// tenant's pool included. The runtime health check refuses a swapped socket
// at provision and reconcile time only. A fix that puts the name out of the
// tenant's reach, or hands the runtime a socket the agent opened, must
// invert this test together with the STATUS entry.
func TestKnownGapTenantCanRedirectItsBackendSocket(t *testing.T) {
	for _, tc := range []struct {
		name       string
		longTmpDir bool
	}{
		{name: "default_tmpdir"},
		{name: "long_tmpdir", longTmpDir: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.longTmpDir {
				tmpDir := filepath.Join(t.TempDir(), strings.Repeat("x", 120))
				require.NoError(t, os.Mkdir(tmpDir, 0o700))
				t.Setenv("TMPDIR", tmpDir)
			}
			checkTenantSocketRedirect(t)
		})
	}
}

func checkTenantSocketRedirect(t *testing.T) {
	t.Helper()

	tenant := multiPHPWebTenant()
	// TMPDIR can exceed the Unix socket path limit (including on macOS).
	// Keep the socket fixture short regardless of the test's temporary root.
	base, err := os.MkdirTemp("/tmp", "gap")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(base)) })
	socketDir := filepath.Join(base, "run")

	vhost, err := RenderVHost(tenant, tenant.Domains[0], socketDir, t.TempDir())
	require.NoError(t, err)
	backend := filepath.Join(socketDir, "alice", "alice.sock")
	require.Contains(t, vhost, "fastcgi_pass unix:"+backend+";",
		"nginx is pointed at a name inside the tenant's own socket directory")

	other, err := net.Listen("unix", filepath.Join(base, "other.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, other.Close()) })
	require.NoError(t, os.MkdirAll(filepath.Dir(backend), 0o750))
	require.NoError(t, os.Symlink(filepath.Join(base, "other.sock"), backend))

	conn, err := net.Dial("unix", backend)
	require.NoError(t, err, "a connect to the backend name follows the tenant's link")
	require.NoError(t, conn.Close())
	accepted, err := other.Accept()
	require.NoError(t, err)
	require.NoError(t, accepted.Close())
}
