package sites

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

func TestReleasesLive(t *testing.T) {
	setup := func(t *testing.T) (*node, func(wanted string) (*nginx.LiveRelease, error)) {
		n := newNode(t)
		tenant := &provisioner.TenantInfo{ID: alice, Username: "alice", HomeDir: n.home("alice"), UID: 1001, GID: 1001}
		return n, func(wanted string) (*nginx.LiveRelease, error) {
			return n.svc.Releases().Live(ctxOf(t), tenant, "example.com", wanted)
		}
	}
	unlink := func(t *testing.T, n *node) {
		t.Helper()
		require.NoError(t, os.Remove(filepath.Join(n.siteDir(), "current")))
	}

	t.Run("no site", func(t *testing.T) {
		n, live := setup(t)
		for _, wanted := range []string{"", releaseOne, "../x"} {
			got, err := live(wanted)
			require.NoError(t, err)
			assert.Nil(t, got)
		}
		assert.NoDirExists(t, filepath.Join(n.home("alice"), "sites"))
	})

	t.Run("the live version, whatever is wanted", func(t *testing.T) {
		n, live := setup(t)
		n.deploy(releaseOne, page(t, "one"))
		n.deploy(releaseTwo, zipOf(t, map[string]string{"index.html": "two", "pidgin.toml": "spa = false\n"}))
		got, err := live(releaseOne)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, releaseTwo, got.ID)
		assert.Equal(t, 1, got.HTMLFiles)
		require.NotNil(t, got.Config)
		assert.False(t, *got.Config.SPA)
		require.NoError(t, got.ConfigErr)
		assert.Equal(t, "two", n.live())
	})

	t.Run("links the wanted version when current is missing", func(t *testing.T) {
		n, live := setup(t)
		n.deploy(releaseOne, page(t, "one"))
		unlink(t, n)
		got, err := live(releaseTwo)
		require.NoError(t, err)
		assert.Nil(t, got, "the wanted version is not kept")
		assert.Empty(t, n.live())
		got, err = live(releaseOne)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, releaseOne, got.ID)
		assert.Nil(t, got.Config)
		assert.Equal(t, "one", n.live())
	})

	t.Run("settings that are no longer valid", func(t *testing.T) {
		n, live := setup(t)
		n.deploy(releaseOne, page(t, "one"))
		require.NoError(t, os.WriteFile(filepath.Join(n.siteDir(), "releases", releaseOne+".toml"), []byte("nope = 1\n"), 0o600))
		got, err := live("")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Nil(t, got.Config)
		var invalid *siteconfig.Error
		require.ErrorAs(t, got.ConfigErr, &invalid)
		assert.Equal(t, 1, invalid.Line)
	})

	t.Run("a read that fails", func(t *testing.T) {
		n, live := setup(t)
		n.deploy(releaseOne, page(t, "one"))
		n.worker.set(failOp(sitefs.OpInspect), nil)
		_, err := live("")
		require.Error(t, err)
		n.worker.set(nil, nil)
		unlink(t, n)
		require.NoError(t, os.Mkdir(filepath.Join(n.siteDir(), "current"), 0o755))
		_, err = live(releaseOne)
		var mistake *sitefs.Error
		require.ErrorAs(t, err, &mistake)
	})

	// A pass holds the account's lock, so it must not wait out a deploy.
	t.Run("a deploy at work", func(t *testing.T) {
		n, live := setup(t)
		n.deploy(releaseOne, page(t, "one"))
		unlock, err := n.svc.sites.Lock(ctxOf(t), "example.com")
		require.NoError(t, err)
		defer unlock()
		got, err := live("")
		require.NoError(t, err)
		assert.Equal(t, releaseOne, got.ID, "reading needs no lock")
		unlink(t, n)
		n.svc.linkWait = 20 * time.Millisecond
		_, err = live(releaseOne)
		require.ErrorIs(t, err, errSiteBusy)
		assert.Empty(t, n.live())
	})

	t.Run("a deploy that ended while the pass waited", func(t *testing.T) {
		n, live := setup(t)
		n.deploy(releaseOne, page(t, "one"))
		n.deploy(releaseTwo, page(t, "two"))
		unlink(t, n)
		unlock, err := n.svc.sites.Lock(ctxOf(t), "example.com")
		require.NoError(t, err)
		type answer struct {
			live *nginx.LiveRelease
			err  error
		}
		done := make(chan answer, 1)
		go func() {
			got, err := live(releaseOne)
			done <- answer{got, err}
		}()
		select {
		case got := <-done:
			t.Fatalf("the pass did not wait: %+v", got)
		case <-time.After(100 * time.Millisecond):
		}
		require.NoError(t, os.Symlink("releases/"+releaseTwo, filepath.Join(n.siteDir(), "current")))
		unlock()
		got := <-done
		require.NoError(t, got.err)
		assert.Equal(t, releaseTwo, got.live.ID)
		assert.Equal(t, "two", n.live())
	})
}

// A pass builds the account for the worker from its own, so the setting has
// to travel with it.
func TestReleasesLiveCarriesStaticRevisions(t *testing.T) {
	none, five := 0, 5
	for name, keep := range map[string]*int{"absent": nil, "keeps none": &none, "keeps five": &five} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			tenant := &provisioner.TenantInfo{ID: alice, Username: "alice", HomeDir: n.home("alice"), UID: 1001, GID: 1001, Revisions: keep}
			_, err := n.svc.Releases().Live(ctxOf(t), tenant, "example.com", "")
			require.NoError(t, err)
			require.NotEmpty(t, n.worker.homes)
			for _, home := range n.worker.homes {
				assert.Equal(t, keep, home.Revisions)
			}
		})
	}
}
