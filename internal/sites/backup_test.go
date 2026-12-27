package sites

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// managedBackups are the ways the folder of the volume's versions can be in a
// backup of the home.
var managedBackups = map[string]func(t *testing.T, n *node){
	"link": func(*testing.T, *node) {},
	"no link": func(t *testing.T, n *node) {
		require.NoError(t, os.Remove(n.path("example.com", "managed")))
	},
	"folder": func(t *testing.T, n *node) {
		managed := n.path("example.com", "managed")
		require.NoError(t, os.Remove(managed))
		require.NoError(t, os.MkdirAll(filepath.Join(managed, releaseOne), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(managed, releaseOne, "index.html"), []byte("one"), 0o644))
	},
}

// restoredNode has a home from before its sites left the release volume: two
// is live and previous leads to one, which was on the volume.
func restoredNode(t *testing.T, keep uint32, kind string) *node {
	t.Helper()
	n := managedNode(t, 1<<20)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	n.keep(keep)
	require.Equal(t, "managed/"+releaseOne, linkIn(t, n, "previous"))
	managedBackups[kind](t, n)
	require.NoError(t, os.RemoveAll(n.managedRoot))
	n.managedRoot = ""
	n.restart()
	return n
}

func linkIn(t *testing.T, n *node, name string) string {
	t.Helper()
	target, err := os.Readlink(n.path("example.com", name))
	if os.IsNotExist(err) {
		return ""
	}
	require.NoError(t, err)
	return target
}

// siteCalls are all calls for one site.
func siteCalls(t *testing.T) map[string]func(n *node) error {
	return map[string]func(n *node) error{
		"GetSite": func(n *node) error {
			resp, err := n.client.GetSite(ctxOf(t), &agentv1.GetSiteRequest{TenantId: alice, Domain: "example.com"})
			if err == nil {
				assert.Equal(t, releaseTwo, resp.GetLive().GetId())
			}
			return err
		},
		"ListReleases": func(n *node) error {
			resp, err := n.client.ListReleases(ctxOf(t), &agentv1.ListSiteReleasesRequest{TenantId: alice, Domain: "example.com"})
			if err == nil && assert.Len(t, resp.GetReleases(), 1) {
				assert.True(t, resp.GetReleases()[0].GetLive())
			}
			return err
		},
		"Deploy": func(n *node) error {
			resp, err := n.client.Deploy(ctxOf(t), n.request(releaseThree, site(t, "three")))
			return answerOf(resp.GetError(), err)
		},
		"Activate": func(n *node) error {
			resp, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseTwo})
			return answerOf(resp.GetError(), err)
		},
		"DeleteRelease": func(n *node) error {
			resp, err := n.client.DeleteRelease(ctxOf(t), &agentv1.DeleteSiteReleaseRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
			return answerOf(resp.GetError(), err)
		},
		"pass": func(n *node) error {
			_, err := livePass(n, "")
			return err
		},
	}
}

func answerOf(refused *agentv1.SiteError, err error) error {
	if err == nil && refused != nil {
		err = &sitefs.Error{Code: sitefs.Code(refused.GetCode()), Message: refused.GetMessage()}
	}
	return err
}

func TestRestoredBackupFromBeforeTheMove(t *testing.T) {
	for kind := range managedBackups {
		for _, keep := range []uint32{0, 5} {
			for name, call := range siteCalls(t) {
				t.Run(kind+"/"+name, func(t *testing.T) {
					n := restoredNode(t, keep, kind)
					require.NoError(t, call(n))
				})
			}
			t.Run(kind+"/ApplyRevisions", func(t *testing.T) {
				n := restoredNode(t, keep, kind)
				assert.True(t, n.apply().GetSettled())
				assert.Equal(t, "managed/"+releaseOne, linkIn(t, n, "previous"), "for a volume that comes back")
				assert.Equal(t, "two", n.live())
				n.deploy(releaseThree, site(t, "three"))
				assert.Equal(t, "three", n.live())
				want := map[string]string{releaseThree: "live", releaseTwo: "previous"}
				if keep == 0 {
					want = map[string]string{releaseThree: "live"}
				}
				assertList(t, n, want)
			})
		}
	}
}

// With a release root in the configuration nobody but the volume can tell
// whether the version is gone, also when it is only not mounted.
func TestPreviousOnAVolumeThatIsNotMounted(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, n *node){
		"no root folder": func(t *testing.T, n *node) { require.NoError(t, os.RemoveAll(n.managedRoot)) },
		"empty mount point": func(t *testing.T, n *node) {
			require.NoError(t, os.RemoveAll(filepath.Join(n.managedRoot, alice)))
			n.device = nil // all of the test is on one
		},
		"mounted and without the account": func(t *testing.T, n *node) {
			require.NoError(t, os.RemoveAll(filepath.Join(n.managedRoot, alice)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := managedNode(t, 1<<20)
			n.deploy(releaseOne, site(t, "one"))
			n.deploy(releaseTwo, site(t, "two"))
			n.keep(5)
			change(t, n)
			n.restart()
			before := tree(t, n.siteDir())
			for call, do := range siteCalls(t) {
				err := do(n)
				require.Error(t, err, call)
				if call != "pass" { // that is no call over gRPC
					assert.Equal(t, codes.Internal, status.Code(err), call)
				}
			}
			state, err := n.client.ApplyRevisions(ctxOf(t), &agentv1.ApplyRevisionsRequest{TenantId: alice})
			if err == nil {
				assert.False(t, state.GetSettled())
			}
			assert.Equal(t, before, tree(t, n.siteDir()))
			for _, r := range n.worker.reqs {
				assert.False(t, r.NoReleaseRoot, r.Op)
			}
		})
	}
}

// A backup can be from the middle of a switch, with the live version on the
// volume. It is lost, so the customer has to publish again and is told so.
func TestRestoredBackupWithoutTheLiveVersion(t *testing.T) {
	for _, keep := range []uint32{0, 5} {
		setup := func(t *testing.T) *node {
			n := restoredNode(t, keep, "link")
			require.NoError(t, os.Remove(n.path("example.com", "current")))
			require.NoError(t, os.Symlink("managed/"+releaseOne, n.path("example.com", "current")))
			return n
		}
		n := setup(t)
		before := tree(t, n.siteDir())
		for call, do := range siteCalls(t) {
			err := do(n)
			require.Error(t, err, call)
			assert.NotEqual(t, codes.Internal, status.Code(err), call)
			assert.Contains(t, err.Error(), "publish the site again", call)
		}
		assert.False(t, n.apply().GetSettled())
		assert.Equal(t, before, tree(t, n.siteDir()))

		require.NoError(t, os.Remove(n.path("example.com", "current")))
		n.deploy(releaseFour, site(t, "four"))
		assert.Equal(t, "four", n.live())

		n = setup(t)
		_, err := n.client.RemoveSite(ctxOf(t), &agentv1.RemoveSiteRequest{TenantId: alice, Domain: "example.com"})
		require.NoError(t, err)
		assert.Empty(t, linkIn(t, n, "current"))
	}
}

func TestRemoveARestoredBackup(t *testing.T) {
	for kind := range managedBackups {
		n := restoredNode(t, 5, kind)
		_, err := n.client.RemoveSite(ctxOf(t), &agentv1.RemoveSiteRequest{TenantId: alice, Domain: "example.com"})
		require.NoError(t, err, kind)
		assert.Empty(t, linkIn(t, n, "current"), kind)
		assert.Empty(t, linkIn(t, n, "previous"), kind)
	}
}

// rootTakenAway is a node whose operator took the release root out of the
// configuration too early. back undoes that.
func rootTakenAway(t *testing.T, keep uint32) (n *node, back func()) {
	t.Helper()
	n = managedNode(t, 1<<20)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	n.keep(keep)
	root := n.managedRoot
	n.managedRoot = ""
	n.restart()
	return n, func() {
		n.managedRoot = root
		n.restart()
	}
}

// The version that previous leads to is still on the volume, and only that link
// tells the move that it was live.
func TestReleaseRootTakenAwayTooEarly(t *testing.T) {
	refuse := func(t *testing.T, n *node) {
		n.web.reload = func(nginx.StaticActivation) error { return errors.New("nginx did not take it") }
		resp, err := n.client.Deploy(ctxOf(t), n.request(releaseThree, site(t, "three")))
		require.Error(t, answerOf(resp.GetError(), err))
		n.web.reload = nil
	}
	for name, call := range map[string]func(t *testing.T, n *node){
		"round": func(t *testing.T, n *node) {
			n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "") })
			n.svc.pruneAll(ctxOf(t))
			assert.NotEmpty(t, n.worker.requests(sitefs.OpSettle))
		},
		"ApplyRevisions": func(t *testing.T, n *node) {
			assert.True(t, n.apply().GetSettled())
		},
		"a publish that is undone": refuse,
		"RemoveSite of another": func(t *testing.T, n *node) {
			_, err := n.client.RemoveSite(ctxOf(t), &agentv1.RemoveSiteRequest{TenantId: alice, Domain: second})
			require.NoError(t, err)
		},
		"calls": func(t *testing.T, n *node) {
			for name, do := range siteCalls(t) {
				if name != "Deploy" && name != "DeleteRelease" {
					require.NoError(t, do(n), name)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			n, back := rootTakenAway(t, 5)
			call(t, n)
			assert.Equal(t, "managed/"+releaseOne, linkIn(t, n, "previous"))
			assert.Equal(t, "two", n.live())
			back()
			state := n.apply()
			assert.True(t, state.GetSettled())
			assert.EqualValues(t, 1, state.GetRevisions())
			assertList(t, n, map[string]string{releaseTwo: "live", releaseOne: "previous"})
			require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
			assert.Equal(t, "one", n.live())
		})
	}
	t.Run("the customer deletes it", func(t *testing.T) {
		n, back := rootTakenAway(t, 5)
		require.NoError(t, siteCalls(t)["DeleteRelease"](n))
		assert.Empty(t, linkIn(t, n, "previous"))
		back()
		assert.True(t, n.apply().GetSettled())
		assertList(t, n, map[string]string{releaseTwo: "live"})
	})
}

// The round looks at every site each hour, and nothing changes meanwhile.
func TestAPreviousOutOfReachIsLoggedOnce(t *testing.T) {
	n, _ := rootTakenAway(t, 5)
	var logs bytes.Buffer
	n.logs = slog.NewTextHandler(&logs, nil)
	n.restart()
	for range 3 {
		n.apply()
	}
	n.stop()
	assert.Equal(t, 1, strings.Count(logs.String(), "the version before the live one is out of reach"))
	assert.Contains(t, logs.String(), "release="+releaseOne)
}
