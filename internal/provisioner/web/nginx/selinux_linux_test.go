package nginx

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// TestSELinuxCommandReachesPinnedDirectoryThroughDescriptor runs the real
// command seam: the descriptor is the child's fd 3 and the pinned operand
// resolves through it, so swapping the path for a link after the open does
// not redirect the child. procfs makes this Linux-only, like the RHEL
// relabel it serves.
func TestSELinuxCommandReachesPinnedDirectoryThroughDescriptor(t *testing.T) {
	homeDir := t.TempDir()
	outside := t.TempDir()
	docRoot := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.Mkdir(docRoot, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(docRoot, "index.html"), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret"), nil, 0o600))

	home, err := tenantfs.OpenRoot(homeDir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, home.Close()) })
	dir, err := home.OpenDir("public_html")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, dir.Close()) })
	pinned, err := dir.File()
	require.NoError(t, err)
	defer pinned.Close()

	require.NoError(t, os.Rename(docRoot, docRoot+".moved"))
	require.NoError(t, os.Symlink(outside, docRoot))

	out, err := selinuxCommandOutput(context.Background(), []*os.File{pinned}, "ls", "-A", pinnedDirOperand)
	require.NoError(t, err, string(out))
	assert.Equal(t, "index.html\n", string(out))
}
