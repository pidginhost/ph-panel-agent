//go:build linux

package tenantcmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// Regular files expose accidental writes or truncation without requiring a
// writable cgroup hierarchy, so CI can guard the non-destructive preflight.
func TestCommandCgroupCheckKillDoesNotWrite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		initial string
	}{
		{name: "empty control"},
		{name: "existing contents", initial: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cgroup := &commandCgroup{dir: t.TempDir()}
			control := filepath.Join(cgroup.dir, "cgroup.kill")
			require.NoError(t, os.WriteFile(control, []byte(tc.initial), 0o600))

			require.NoError(t, cgroup.checkKill())
			contents, err := os.ReadFile(control)
			require.NoError(t, err)
			assert.Equal(t, tc.initial, string(contents), "preflight must never trigger cgroup.kill")

			// Checking readiness must still leave the later cleanup able to
			// issue the kill, rather than making all kill operations no-ops.
			require.NoError(t, cgroup.kill())
			contents, err = os.ReadFile(control)
			require.NoError(t, err)
			assert.Equal(t, "1", string(contents))
		})
	}
}

func TestPlaceInCgroupRejectsPendingRemoval(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "tenant-alice")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(base, ".removing-tenant-alice"), 0o700))
	cgroup, err := placeInCgroup(exec.Command("true"), dir)
	require.ErrorIs(t, err, provisioner.ErrCgroupRemoving)
	assert.Nil(t, cgroup)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestCommandCgroupRemovalRejectsMissingEvents(t *testing.T) {
	dir := t.TempDir()
	err := (&commandCgroup{dir: dir}).remove()
	require.Error(t, err)
	assert.DirExists(t, dir)
}

func TestCommandCgroupCheckKillFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		directory bool
		wantErr   error
	}{
		{name: "missing control", wantErr: os.ErrNotExist},
		{name: "control cannot be opened for writing", directory: true, wantErr: syscall.EISDIR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cgroup := &commandCgroup{dir: t.TempDir()}
			control := filepath.Join(cgroup.dir, "cgroup.kill")
			if tc.directory {
				require.NoError(t, os.Mkdir(control, 0o700))
			}

			err := cgroup.checkKill()
			require.ErrorIs(t, err, tc.wantErr)
			assert.ErrorContains(t, err, "open command cgroup kill control")
			if tc.directory {
				assert.DirExists(t, control)
			} else {
				_, err := os.Stat(control)
				assert.ErrorIs(t, err, os.ErrNotExist, "preflight must not create a missing control")
			}
		})
	}
}
