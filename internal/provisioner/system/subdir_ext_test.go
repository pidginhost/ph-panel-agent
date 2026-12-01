package system_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/system"
)

// unprivilegedTestFloor admits the ids a non-root test run can chown to (its
// own uid, which sits below UID_MIN on a developer machine) while still
// refusing root. These tests are about link and home handling, not the
// floor, which identity_test.go covers.
var unprivilegedTestFloor = platform.TenantIDFloor{UID: 1, GID: 1}

// Every reconcile seeds public_html and logs as root. A tenant that swapped
// public_html for a link to a directory it does not own must not get that
// directory chowned to it, and the rest of the provision (the other subdir,
// the nftables rule, quotas) must still converge.
func TestProvisionDoesNotFollowTenantSymlinkedSubdir(t *testing.T) {
	parent := t.TempDir()
	home := filepath.Join(parent, "home")
	outside := filepath.Join(parent, "outside")
	require.NoError(t, os.Mkdir(home, 0o755))
	require.NoError(t, os.Mkdir(outside, 0o750))
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "public_html")))
	before := statOwner(t, outside)
	uid, gid := system.ChownTarget(t, outside)

	plat := &mockPlatform{absentBeforeCreate: true, lookupUID: uid, lookupGID: gid}
	p := system.New(plat, parent, &fakeQuota{})
	system.SetTenantIDCheck(p, unprivilegedTestFloor.Check)
	tenant := newTenant()
	tenant.HomeDir = home

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err, "a refused tenant subdir is logged, not fatal")

	assert.Equal(t, before, statOwner(t, outside), "the link target must keep its owner and mode")
	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Empty(t, entries)

	logs := statOwner(t, filepath.Join(home, "logs"))
	assert.True(t, logs.mode.IsDir())
	assert.Equal(t, uint32(gid), logs.gid)
	assert.Contains(t, plat.actions, "nft-add:"+strconv.Itoa(uid))
}

func TestProvisionRecoversMissingHome(t *testing.T) {
	parent := t.TempDir()
	home := filepath.Join(parent, "home")
	// Ids this process may hand the recreated home to; root gets a
	// tenant-range id rather than 0, which the floor refuses.
	uid, gid := system.ChownTarget(t, parent)
	plat := &mockPlatform{
		exists: true, managed: true,
		lookupUID: uid, lookupGID: gid,
	}
	p := system.New(plat, parent, &fakeQuota{})
	system.SetTenantIDCheck(p, unprivilegedTestFloor.Check)
	tenant := newTenant()
	tenant.HomeDir = home

	for range 2 {
		_, err := p.Provision(context.Background(), tenant)
		require.NoError(t, err)
		for _, name := range []string{"", "public_html", "logs"} {
			info, err := os.Stat(filepath.Join(home, name))
			require.NoError(t, err, "reconcile must restore %q", name)
			assert.True(t, info.IsDir())
		}
	}
	assert.NotContains(t, plat.actions, "create-user:"+tenant.Username)
	assert.Contains(t, plat.actions, "nft-add:"+strconv.Itoa(tenant.UID))
}

type ownerAndMode struct {
	uid  uint32
	gid  uint32
	mode os.FileMode
}

func statOwner(t *testing.T, path string) ownerAndMode {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok, "expected *syscall.Stat_t from FileInfo.Sys()")
	return ownerAndMode{uid: st.Uid, gid: st.Gid, mode: info.Mode()}
}
