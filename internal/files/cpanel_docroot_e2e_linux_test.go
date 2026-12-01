//go:build linux

package files

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestExtractCpanelDocrootLandsTenantOwnedE2E is the live proof behind the
// cPanel migration's document-root fix. Everything else about that fix is
// unit-tested, but the property that actually matters -- the extracted files
// belong to the tenant, not to root -- can only be observed on a real kernel
// with a real uid drop, so this test builds the agent, runs its file worker
// through the same WorkerClient the migration uses, and stats the result.
//
// Without the drop the site serves but the tenant's php-fpm owns none of it:
// WordPress cannot update core or plugins, cannot upload media, and the
// tenant cannot delete anything the migration created.
func TestExtractCpanelDocrootLandsTenantOwnedE2E(t *testing.T) {
	if os.Getenv("PHPANEL_MIGRATION_E2E") != "1" {
		t.Skip("set PHPANEL_MIGRATION_E2E=1 to run the live privilege-drop test")
	}
	if os.Geteuid() != 0 {
		t.Skip("the live privilege-drop test needs root, because dropping to another uid is what it checks")
	}

	const uid, gid = 65534, 65534

	// Not t.TempDir(): that is 0700 and root-owned, so the dropped child
	// could neither traverse it nor exec the binary inside it.
	base, err := os.MkdirTemp("", "phpanel-docroot-e2e-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	require.NoError(t, os.Chmod(base, 0o755))

	agentBin := filepath.Join(base, "phpanel-agent")
	build := exec.Command("go", "build", "-o", agentBin, "../../cmd/agent")
	build.Env = os.Environ()
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build agent: %v: %s", err, out)
	}
	require.NoError(t, os.Chmod(agentBin, 0o755))

	home := filepath.Join(base, "home")
	require.NoError(t, os.Mkdir(home, 0o755))
	require.NoError(t, os.Chown(home, uid, gid))

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	const body = "<?php echo 1;"
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     "cpmove-bob/homedir/public_html/index.php",
		Mode:     0o644,
		Size:     int64(len(body)),
		Typeflag: tar.TypeReg,
	}))
	_, err = tw.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	worker := &WorkerClient{executable: agentBin}
	tenant := &TenantInfo{HomeDir: home, Username: "bob", UID: uid, GID: gid}

	written, err := worker.ExtractCpanelDocroot(context.Background(), tenant, bytes.NewReader(buf.Bytes()), "homedir/public_html", "public_html")
	require.NoError(t, err)
	require.Equal(t, 1, written)

	for _, path := range []string{
		filepath.Join(home, "public_html"),
		filepath.Join(home, "public_html", "index.php"),
	} {
		info, err := os.Stat(path)
		require.NoError(t, err)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		require.Equal(t, uint32(uid), st.Uid, "%s must belong to the tenant, not to root", path)
		require.Equal(t, uint32(gid), st.Gid, "%s must belong to the tenant's group", path)
	}

	got, err := os.ReadFile(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	require.Equal(t, body, string(got))
}
