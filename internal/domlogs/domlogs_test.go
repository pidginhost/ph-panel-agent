package domlogs_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/domlogs"
)

func statOwner(t *testing.T, path string) (uid, gid uint32, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	return st.Uid, st.Gid, info.Mode()
}

func TestEnsureTenantDirCreatesRootOwnedGroupReadableTree(t *testing.T) {
	base := filepath.Join(t.TempDir(), "var", "log", "phpanel", "domlogs")

	dir, err := domlogs.EnsureTenantDir(base, "alice", os.Getgid())
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(base, "alice"), dir)

	uid, _, mode := statOwner(t, base)
	assert.Equal(t, uint32(os.Geteuid()), uid, "base dir must belong to the agent")
	assert.True(t, mode.IsDir())
	assert.Equal(t, os.FileMode(0o755), mode.Perm(), "base dir must not be writable by tenants")

	uid, gid, mode := statOwner(t, dir)
	assert.Equal(t, uint32(os.Geteuid()), uid, "tenant log dir must belong to the agent, not the tenant")
	assert.Equal(t, uint32(os.Getgid()), gid, "tenant log dir group must be the tenant group")
	assert.True(t, mode.IsDir())
	assert.Equal(t, os.FileMode(0o750), mode.Perm(), "tenant group reads, only the agent writes")
}

func TestEnsureTenantDirRepairsLooseModes(t *testing.T) {
	base := filepath.Join(t.TempDir(), "domlogs")
	require.NoError(t, os.MkdirAll(filepath.Join(base, "alice"), 0o755))
	require.NoError(t, os.Chmod(base, 0o777))
	require.NoError(t, os.Chmod(filepath.Join(base, "alice"), 0o777))

	dir, err := domlogs.EnsureTenantDir(base, "alice", -1)
	require.NoError(t, err)

	_, _, mode := statOwner(t, base)
	assert.Equal(t, os.FileMode(0o755), mode.Perm())
	_, _, mode = statOwner(t, dir)
	assert.Equal(t, os.FileMode(0o750), mode.Perm())
}

func TestEnsureTenantDirRefusesPlantedSymlink(t *testing.T) {
	base := filepath.Join(t.TempDir(), "domlogs")
	require.NoError(t, os.MkdirAll(base, 0o755))
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.Mkdir(victim, 0o700))
	require.NoError(t, os.Symlink(victim, filepath.Join(base, "alice")))

	_, err := domlogs.EnsureTenantDir(base, "alice", os.Getgid())
	require.Error(t, err)

	_, _, mode := statOwner(t, victim)
	assert.Equal(t, os.FileMode(0o700), mode.Perm(), "symlink target must not be chmodded")
	info, err := os.Lstat(filepath.Join(base, "alice"))
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink, "planted symlink must be left for an operator, not followed")
}

func TestEnsureTenantDirRefusesSymlinkedBase(t *testing.T) {
	parent := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.Mkdir(victim, 0o700))
	base := filepath.Join(parent, "domlogs")
	require.NoError(t, os.Symlink(victim, base))

	_, err := domlogs.EnsureTenantDir(base, "alice", -1)
	require.Error(t, err)
	assert.NoDirExists(t, filepath.Join(victim, "alice"), "nothing may be created through a symlinked base")
	_, _, mode := statOwner(t, victim)
	assert.Equal(t, os.FileMode(0o700), mode.Perm())
}

func TestEnsureTenantDirRefusesRegularFile(t *testing.T) {
	base := filepath.Join(t.TempDir(), "domlogs")
	require.NoError(t, os.MkdirAll(base, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(base, "alice"), []byte("x"), 0o600))

	_, err := domlogs.EnsureTenantDir(base, "alice", -1)
	require.Error(t, err)
}

func TestEnsureTenantDirRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name     string
		base     string
		username string
	}{
		{name: "traversal username", username: "../root"},
		{name: "uppercase username", username: "Alice"},
		{name: "empty username", username: ""},
		{name: "relative base", base: "var/log/domlogs", username: "alice"},
		{name: "unclean base", base: "/var/log/../log/domlogs", username: "alice"},
		{name: "root base", base: "/", username: "alice"},
		{name: "whitespace base", base: "/var/log/dom logs", username: "alice"},
		{name: "config delimiter base", base: "/var/log/domlogs;", username: "alice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parent := t.TempDir()
			base := tt.base
			if base == "" {
				base = filepath.Join(parent, "domlogs")
			}
			_, err := domlogs.EnsureTenantDir(base, tt.username, -1)
			require.Error(t, err)
			entries, readErr := os.ReadDir(parent)
			require.NoError(t, readErr)
			assert.Empty(t, entries, "invalid input must not create anything")
		})
	}
}

func TestTenantDirValidatesUsername(t *testing.T) {
	dir, err := domlogs.TenantDir("/var/log/phpanel/domlogs", "alice")
	require.NoError(t, err)
	assert.Equal(t, "/var/log/phpanel/domlogs/alice", dir)

	_, err = domlogs.TenantDir("/var/log/phpanel/domlogs", "../alice")
	require.Error(t, err)
}

func TestRemoveTenantDirRemovesLogs(t *testing.T) {
	base := filepath.Join(t.TempDir(), "domlogs")
	dir, err := domlogs.EnsureTenantDir(base, "alice", -1)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "example.com-access.log"), []byte("x\n"), 0o644))

	require.NoError(t, domlogs.RemoveTenantDir(base, "alice"))
	assert.NoDirExists(t, dir)
	assert.DirExists(t, base, "the shared base survives tenant removal")

	require.NoError(t, domlogs.RemoveTenantDir(base, "alice"), "removal is idempotent")
}

func TestRemoveTenantDirMissingBaseIsNoop(t *testing.T) {
	require.NoError(t, domlogs.RemoveTenantDir(filepath.Join(t.TempDir(), "missing"), "alice"))
}

func TestRemoveTenantDirDoesNotFollowSymlinks(t *testing.T) {
	base := filepath.Join(t.TempDir(), "domlogs")
	require.NoError(t, os.MkdirAll(base, 0o755))
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.Mkdir(victim, 0o700))
	victimFile := filepath.Join(victim, "keep.txt")
	require.NoError(t, os.WriteFile(victimFile, []byte("keep"), 0o600))

	// The tenant entry itself is a symlink.
	require.NoError(t, os.Symlink(victim, filepath.Join(base, "alice")))
	require.NoError(t, domlogs.RemoveTenantDir(base, "alice"))
	assert.FileExists(t, victimFile)
	_, err := os.Lstat(filepath.Join(base, "alice"))
	assert.True(t, os.IsNotExist(err), "the symlink itself is unlinked")

	// A symlink inside a real tenant dir.
	dir, err := domlogs.EnsureTenantDir(base, "bob", -1)
	require.NoError(t, err)
	require.NoError(t, os.Symlink(victim, filepath.Join(dir, "escape")))
	require.NoError(t, domlogs.RemoveTenantDir(base, "bob"))
	assert.FileExists(t, victimFile)
	assert.NoDirExists(t, dir)
}

func TestRemoveTenantDirRefusesSymlinkedBase(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.MkdirAll(filepath.Join(victim, "alice"), 0o700))
	base := filepath.Join(t.TempDir(), "domlogs")
	require.NoError(t, os.Symlink(victim, base))

	require.Error(t, domlogs.RemoveTenantDir(base, "alice"))
	assert.DirExists(t, filepath.Join(victim, "alice"))
}

func TestRemoveTenantDirRejectsInvalidUsername(t *testing.T) {
	base := filepath.Join(t.TempDir(), "domlogs")
	require.NoError(t, os.MkdirAll(filepath.Join(base, "keep"), 0o755))
	require.Error(t, domlogs.RemoveTenantDir(base, ".."))
	require.Error(t, domlogs.RemoveTenantDir(base, ""))
	assert.DirExists(t, filepath.Join(base, "keep"))
}

func TestLogNames(t *testing.T) {
	assert.Equal(t, "example.com-access.log", domlogs.AccessLogName("example.com"))
	assert.Equal(t, "example.com-error.log", domlogs.ErrorLogName("example.com"))
	assert.Equal(t, "bandwidth.log", domlogs.BandwidthLogName)
}

func TestIsErrorLogName(t *testing.T) {
	assert.True(t, domlogs.IsErrorLogName("example.com-error.log"))
	assert.False(t, domlogs.IsErrorLogName("example.com-access.log"))
	assert.False(t, domlogs.IsErrorLogName("bandwidth.log"))
	assert.False(t, domlogs.IsErrorLogName("-error.log"))
}

func TestRequireTenantDir(t *testing.T) {
	base := filepath.Join(t.TempDir(), "domlogs")
	require.Error(t, domlogs.RequireTenantDir(base, "alice"), "missing dir is not ready")

	_, err := domlogs.EnsureTenantDir(base, "alice", -1)
	require.NoError(t, err)
	require.NoError(t, domlogs.RequireTenantDir(base, "alice"))

	require.NoError(t, os.Symlink(filepath.Join(base, "alice"), filepath.Join(base, "bob")))
	require.Error(t, domlogs.RequireTenantDir(base, "bob"), "a symlink is not a prepared dir")
	require.Error(t, domlogs.RequireTenantDir(base, "../alice"))
}

func TestLogPathStaysInTenantDir(t *testing.T) {
	path, err := domlogs.LogPath("/var/log/phpanel/domlogs/alice", domlogs.AccessLogName("example.com"))
	require.NoError(t, err)
	assert.Equal(t, "/var/log/phpanel/domlogs/alice/example.com-access.log", path)

	for _, name := range []string{"", ".", "..", "../x-access.log", "a/b-error.log", "x\x00-error.log"} {
		_, err := domlogs.LogPath("/var/log/phpanel/domlogs/alice", name)
		require.Error(t, err, "name %q", name)
	}
}

// A reserved system name never gets a log directory, but one created for it
// before the name became reserved must still be removable on teardown.
func TestReservedTenantNameLogDirIsRemovableButNeverCreated(t *testing.T) {
	base := filepath.Join(t.TempDir(), "domlogs")
	_, err := domlogs.EnsureTenantDir(base, "alice", -1)
	require.NoError(t, err)

	_, err = domlogs.TenantDir(base, "staff")
	require.ErrorContains(t, err, "reserved")
	_, err = domlogs.EnsureTenantDir(base, "staff", -1)
	require.ErrorContains(t, err, "reserved")

	legacy := filepath.Join(base, "staff")
	require.NoError(t, os.Mkdir(legacy, 0o750))
	require.NoError(t, domlogs.RemoveTenantDir(base, "staff"))
	assert.NoDirExists(t, legacy)

	require.Error(t, domlogs.RemoveTenantDir(base, "../alice"), "teardown still refuses unsafe names")
}
