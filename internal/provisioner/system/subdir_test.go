package system

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// The tenant owns everything inside its home and can swap public_html or
// logs for a symbolic link at any time, from PHP or cron. The provisioner
// runs as root on every reconcile, so following that link would create or
// chown whatever the tenant pointed it at, /etc included.
func TestEnsureTenantSubdirRefusesSymlinkedSubdir(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target func(outside string) string
	}{
		{name: "absolute link outside the home", target: func(outside string) string { return outside }},
		{name: "relative link outside the home", target: func(outside string) string {
			return filepath.Join("..", filepath.Base(outside))
		}},
		{name: "dangling link outside the home", target: func(outside string) string { return filepath.Join(outside, "missing") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			home := filepath.Join(parent, "home")
			outside := filepath.Join(parent, "outside")
			require.NoError(t, os.Mkdir(home, 0o755))
			require.NoError(t, os.Mkdir(outside, 0o750))
			require.NoError(t, os.WriteFile(filepath.Join(outside, "marker"), []byte("keep"), 0o600))
			before := ownership(t, outside)
			uid, gid := ChownTarget(t, outside)

			link := filepath.Join(home, "public_html")
			require.NoError(t, os.Symlink(tc.target(outside), link))

			err := ensureTenantSubdir(home, "public_html", uid, gid)
			require.ErrorIs(t, err, tenantfs.ErrSymlink)

			assert.Equal(t, before, ownership(t, outside), "the link target must keep its owner and mode")
			entries, err := os.ReadDir(outside)
			require.NoError(t, err)
			require.Len(t, entries, 1, "nothing may be created through the link")
			assert.Equal(t, "marker", entries[0].Name())
			body, err := os.ReadFile(filepath.Join(outside, "marker"))
			require.NoError(t, err)
			assert.Equal(t, "keep", string(body))

			info, err := os.Lstat(link)
			require.NoError(t, err)
			assert.NotZero(t, info.Mode()&os.ModeSymlink, "the tenant's link is refused, not replaced")
		})
	}
}

// A symbolic link that stays inside the home is refused too: root must not
// chown anything the tenant can point it at, including root-owned entries
// kept in the home.
func TestEnsureTenantSubdirRefusesLinkInsideHome(t *testing.T) {
	home := t.TempDir()
	inner := filepath.Join(home, "inner")
	require.NoError(t, os.Mkdir(inner, 0o700))
	before := ownership(t, inner)
	uid, gid := ChownTarget(t, inner)
	require.NoError(t, os.Symlink("inner", filepath.Join(home, "logs")))

	err := ensureTenantSubdir(home, "logs", uid, gid)
	require.ErrorIs(t, err, tenantfs.ErrSymlink)
	assert.Equal(t, before, ownership(t, inner))
}

func TestEnsureTenantSubdirRefusesNonDirectory(t *testing.T) {
	home := t.TempDir()
	file := filepath.Join(home, "public_html")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	before := ownership(t, file)
	uid, gid := ChownTarget(t, file)

	err := ensureTenantSubdir(home, "public_html", uid, gid)
	require.ErrorContains(t, err, "not a directory")
	assert.Equal(t, before, ownership(t, file))
}

// A FIFO where public_html belongs must fail the seed at once: an open that
// waits for a writer would stall every reconcile after it.
func TestEnsureTenantSubdirDoesNotBlockOnFIFO(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, syscall.Mkfifo(filepath.Join(home, "public_html"), 0o600))

	done := make(chan error, 1)
	go func() { done <- ensureTenantSubdir(home, "public_html", 0, 0) }()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "not a directory")
	case <-time.After(5 * time.Second):
		t.Fatal("seeding blocked on a FIFO")
	}
}

func TestEnsureTenantSubdirCreatesAndChownsDirectory(t *testing.T) {
	home := t.TempDir()
	uid, gid := ChownTarget(t, home)

	require.NoError(t, ensureTenantSubdir(home, "public_html", uid, gid))
	got := ownership(t, filepath.Join(home, "public_html"))
	assert.True(t, got.mode.IsDir())
	assert.Equal(t, os.FileMode(0o755)&^umask(t), got.mode.Perm())
	assert.Equal(t, uint32(uid), got.uid)
	assert.Equal(t, uint32(gid), got.gid)

	// Reconcile runs every tick: an existing directory converges again.
	require.NoError(t, ensureTenantSubdir(home, "public_html", uid, gid))
}

func TestEnsureTenantSubdirRestoresHomeOwnership(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing bool
	}{
		{name: "missing home"},
		{name: "retry after home creation", existing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			home := filepath.Join(parent, "home")
			uid, gid := ChownTarget(t, parent)
			if tc.existing {
				require.NoError(t, os.Mkdir(home, 0o750))
			}

			require.NoError(t, ensureTenantSubdir(home, "public_html", uid, gid))
			for _, name := range []string{"", "public_html"} {
				got := ownership(t, filepath.Join(home, name))
				assert.True(t, got.mode.IsDir())
				assert.Equal(t, uint32(uid), got.uid)
				assert.Equal(t, uint32(gid), got.gid)
			}
			assert.Equal(t, os.FileMode(0o750)&^umask(t), ownership(t, home).mode.Perm())
		})
	}
}

func TestEnsureTenantSubdirPreservesExistingTree(t *testing.T) {
	for _, name := range []string{"public_html", "logs"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			home := filepath.Join(parent, "home")
			nested := filepath.Join(home, name, "nested")
			require.NoError(t, os.MkdirAll(nested, 0o700))
			outside := filepath.Join(parent, "outside")
			require.NoError(t, os.WriteFile(outside, []byte("keep"), 0o600))
			require.NoError(t, os.Link(outside, filepath.Join(nested, "hardlink")))
			homeMode := ownership(t, home).mode
			subdirMode := ownership(t, filepath.Join(home, name)).mode
			nestedBefore := ownership(t, nested)
			fileBefore := ownership(t, outside)
			uid, gid := ChownTarget(t, home)

			require.NoError(t, ensureTenantSubdir(home, name, uid, gid))

			assert.Equal(t, homeMode, ownership(t, home).mode)
			assert.Equal(t, subdirMode, ownership(t, filepath.Join(home, name)).mode)
			assert.Equal(t, nestedBefore, ownership(t, nested), "do not recursively chown directories")
			assert.Equal(t, fileBefore, ownership(t, outside), "do not chown existing hard-linked files")
			body, err := os.ReadFile(outside)
			require.NoError(t, err)
			assert.Equal(t, "keep", string(body))
		})
	}
}

func TestEnsureTenantSubdirRefusesUnsafeHomeRecovery(t *testing.T) {
	for _, tc := range []struct {
		name string
		link bool
	}{
		{name: "missing configured parent"},
		{name: "dangling home symlink", link: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			missing := filepath.Join(parent, "missing")
			home := filepath.Join(missing, "home")
			if tc.link {
				home = filepath.Join(parent, "home")
				require.NoError(t, os.Symlink(missing, home))
			}

			err := ensureTenantSubdir(home, "public_html", 0, 0)
			if tc.link {
				require.ErrorIs(t, err, tenantfs.ErrSymlink)
			} else {
				require.ErrorIs(t, err, os.ErrNotExist)
			}
			_, err = os.Lstat(missing)
			assert.ErrorIs(t, err, os.ErrNotExist, "do not create paths beyond the home entry")
		})
	}
}

func TestEnsureTenantSubdirSkipsChownForUnresolvedIDs(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, ensureTenantSubdir(home, "logs", 0, 0))
	got := ownership(t, filepath.Join(home, "logs"))
	assert.True(t, got.mode.IsDir())
	assert.Equal(t, ownership(t, home).gid, got.gid)
}

type fileOwnership struct {
	uid  uint32
	gid  uint32
	mode os.FileMode
}

func ownership(t *testing.T, path string) fileOwnership {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok, "expected *syscall.Stat_t from FileInfo.Sys()")
	return fileOwnership{uid: st.Uid, gid: st.Gid, mode: info.Mode()}
}

func umask(t *testing.T) os.FileMode {
	t.Helper()
	probe := filepath.Join(t.TempDir(), "probe")
	require.NoError(t, os.Mkdir(probe, 0o777))
	info, err := os.Stat(probe)
	require.NoError(t, err)
	return 0o777 &^ info.Mode().Perm()
}

// chownTarget returns a uid and gid that this process may give path to, with
// a group that differs from path's current one, so a chown that lands on the
// wrong path is visible. Root can use any id. Any other user can only move
// its own files between its own groups. Without another group, keep the
// current IDs: refusal is still checked by error, and the root test run
// verifies that ownership cannot change through a link.
func chownTarget(t *testing.T, path string) (int, int) {
	t.Helper()
	if os.Geteuid() == 0 {
		return 4242, 4242
	}
	current := ownership(t, path).gid
	groups, err := os.Getgroups()
	require.NoError(t, err)
	for _, g := range groups {
		if g > 0 && uint32(g) != current {
			return os.Getuid(), g
		}
	}
	return os.Geteuid(), int(current)
}
