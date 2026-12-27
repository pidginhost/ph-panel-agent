package sites

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// unmount takes the release volume away and leaves the empty folder it was
// mounted on. mount brings it back.
func (n *node) unmount() (mount func()) {
	n.t.Helper()
	aside, device := n.managedRoot+".aside", n.device
	require.NoError(n.t, os.Rename(n.managedRoot, aside))
	require.NoError(n.t, os.Mkdir(n.managedRoot, 0o755))
	n.device = nil // all of the test is on one
	n.restart()
	return func() {
		require.NoError(n.t, os.Remove(n.managedRoot))
		require.NoError(n.t, os.Rename(aside, n.managedRoot))
		n.device = device
		n.restart()
	}
}

// A volume that is not mounted looks empty. An operator who is told that all
// is settled gives up the disk, and with it the only copy of a version.
func TestApplyRevisionsWithTheVolumeNotMounted(t *testing.T) {
	const domain = "example.com"
	two := func(t *testing.T, keep uint32) *node {
		n := managedNode(t, 1<<20)
		n.deploy(releaseOne, site(t, "one"))
		n.deploy(releaseTwo, site(t, "two"))
		n.keep(keep)
		return n
	}
	sign := func(t *testing.T, n *node) {
		t.Helper()
		file := n.path(domain, "revisions", releaseOne+".manifest")
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
		require.NoError(t, os.WriteFile(file, nil, 0o644))
	}
	for name, tc := range map[string]struct {
		setup   func(t *testing.T) *node
		settles bool // with the volume mounted
	}{
		"no live version": {func(t *testing.T) *node {
			n := two(t, 5)
			require.NoError(t, os.Remove(n.path(domain, "current")))
			require.NoError(t, os.Remove(n.path(domain, "previous")))
			return n
		}, false},
		"previous leads to the assets of a stopped move": {func(t *testing.T) *node {
			n := two(t, 0)
			require.NoError(t, os.MkdirAll(n.path(domain, "assets", releaseOne), 0o755))
			require.NoError(t, os.Remove(n.path(domain, "previous")))
			require.NoError(t, os.Symlink("assets/"+releaseOne, n.path(domain, "previous")))
			return n
		}, false},
		// The volume still has its files, which only a look there tells.
		"a domain that left": {func(t *testing.T) *node {
			n := two(t, 5)
			n.change(alice, func(a *agentv1.Tenant) { a.Domains = nil })
			return n
		}, true},
		"a stopped move of a domain that left, with nothing to keep": {func(t *testing.T) *node {
			n := two(t, 0)
			sign(t, n)
			n.change(alice, func(a *agentv1.Tenant) { a.Domains = nil })
			return n
		}, false},
		"a stopped move with nothing to keep": {func(t *testing.T) *node {
			n := two(t, 0)
			sign(t, n)
			require.NoError(t, os.Remove(n.path(domain, "previous")))
			return n
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			n := tc.setup(t)
			var logs bytes.Buffer
			n.logs = slog.NewTextHandler(&logs, nil)
			mount := n.unmount()
			before := tree(t, n.home("alice"))
			state := n.apply()
			assert.True(t, state.GetSet())
			assert.False(t, state.GetSettled())
			assert.Equal(t, before, tree(t, n.home("alice")), "nothing goes that tells of a move")
			mount()
			assert.Contains(t, logs.String(), "the release volume is not mounted")
			assert.Equal(t, tc.settles, n.apply().GetSettled())
		})
	}
}

// Nobody waits for the volume to publish.
func TestPublishWithTheVolumeNotMounted(t *testing.T) {
	for _, keep := range []uint32{0, 5} {
		n := managedNode(t, 1<<20)
		n.keep(keep)
		n.unmount()
		n.deploy(releaseOne, site(t, "one"))
		n.deploy(releaseTwo, site(t, "two"))
		assert.Equal(t, "two", n.live())
		assert.False(t, n.apply().GetSettled())
		checkSite(t, n, "example.com")
	}
}

// The volume can go while the call is at work.
func TestVolumeUnmountedDuringApplyRevisions(t *testing.T) {
	for _, op := range []string{sitefs.OpSettle, sitefs.OpPurge} {
		t.Run(op, func(t *testing.T) {
			n := managedNode(t, 1<<20)
			var gone atomic.Bool
			mounted := n.device
			n.device = func(dir string) (uint64, error) {
				if gone.Load() {
					return 1, nil
				}
				return mounted(dir)
			}
			n.restart()
			n.keep(0)
			n.deploy(releaseOne, site(t, "one"))
			assert.True(t, n.apply().GetSettled())
			settles, purges := len(n.worker.requests(sitefs.OpSettle)), len(n.worker.requests(sitefs.OpPurge))
			n.worker.set(func(_ context.Context, r sitefs.Request) error {
				if r.Op == op {
					gone.Store(true)
				}
				return nil
			}, nil)
			assert.False(t, n.apply().GetSettled())
			settles, purges = len(n.worker.requests(sitefs.OpSettle))-settles, len(n.worker.requests(sitefs.OpPurge))-purges
			if op == sitefs.OpSettle {
				assert.Equal(t, 1, settles, "not the second site")
				assert.Zero(t, purges)
				assert.Equal(t, "example.com", n.svc.applied.last[alice], "the next call goes on after it")
			} else {
				assert.Equal(t, 1, purges)
			}
		})
	}
}

// Without automatic quotas an account can have a mount of its own below a root
// that is none.
func TestApplyRevisionsWithAMountPerAccount(t *testing.T) {
	setup := func(t *testing.T, own bool) *node {
		n := managedNode(t, 1<<20)
		n.device = func(dir string) (uint64, error) {
			if own && dir == filepath.Join(n.managedRoot, alice) {
				return 2, nil
			}
			if dir == n.home("alice") {
				return 3, nil
			}
			return 1, nil
		}
		n.restart()
		n.deploy(releaseOne, site(t, "one"))
		n.deploy(releaseTwo, site(t, "two"))
		n.keep(5)
		return n
	}
	assert.True(t, setup(t, true).apply().GetSettled())
	assert.False(t, setup(t, false).apply().GetSettled())
}

// These are the operator's two ways, in the guide, with the files of a domain
// that left its account.
func TestFilesOfADomainThatLeft(t *testing.T) {
	const domain = "example.com"
	setup := func(t *testing.T) (n *node, back func()) {
		n = managedNode(t, 1<<20)
		n.deploy(releaseOne, site(t, "one"))
		n.deploy(releaseTwo, site(t, "two"))
		n.keep(5)
		var domains []*agentv1.Domain
		n.change(alice, func(a *agentv1.Tenant) { domains, a.Domains = a.Domains, nil })
		assert.True(t, n.apply().GetSettled())
		require.DirExists(t, n.onVolume(domain, releaseOne))
		return n, func() { n.change(alice, func(a *agentv1.Tenant) { a.Domains = domains }) }
	}
	folder := func(n *node) string { return filepath.Dir(filepath.Dir(n.onVolume(domain, releaseOne))) }
	t.Run("it comes back", func(t *testing.T) {
		n, back := setup(t)
		back()
		assert.True(t, n.apply().GetSettled())
		assert.NoDirExists(t, folder(n))
		assertList(t, n, map[string]string{releaseTwo: "live", releaseOne: "previous"})
	})
	t.Run("its folder is removed", func(t *testing.T) {
		n, back := setup(t)
		require.Equal(t, "releases/"+releaseTwo, linkIn(t, n, "current"))
		require.NoError(t, os.RemoveAll(folder(n)))
		require.NoError(t, os.Remove(n.path(domain, "managed")))
		back()
		assert.False(t, n.apply().GetSettled(), "previous leads to what is gone")
		require.NoError(t, os.Remove(n.path(domain, "previous")))
		assert.True(t, n.apply().GetSettled())
		assert.Equal(t, "two", n.live())
	})
}
