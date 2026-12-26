package sites

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// unsettledNode has three live, two replaced and not settled, and one as a
// revision.
func unsettledNode(t *testing.T, keep uint32, volume bool) *node {
	t.Helper()
	n := newNode(t)
	if volume {
		n = managedNode(t, 1<<20)
	}
	n.keep(keep)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	n.worker.set(failOp(sitefs.OpSettle), nil)
	n.deploy(releaseThree, site(t, "three"))
	n.worker.set(nil, nil)
	assertList(t, n, map[string]string{releaseThree: "live", releaseTwo: "previous", releaseOne: "kept"})
	return n
}

// What the list offers can be made live and nothing else goes with a deletion,
// also when the last publish is not settled yet.
func TestActivateBeforeSettling(t *testing.T) {
	for keep, want := range map[uint32]map[string]string{
		1: {releaseOne: "live", releaseThree: "previous"},
		5: {releaseOne: "live", releaseThree: "previous", releaseTwo: "kept"},
	} {
		for _, volume := range []bool{false, true} {
			t.Run(fmt.Sprint(keep, "/volume ", volume), func(t *testing.T) {
				n := unsettledNode(t, keep, volume)
				resp := n.activate("example.com", releaseOne, false)
				require.Nil(t, resp.GetError(), "%v", resp.GetError())
				assert.Equal(t, "one", n.live())
				assertList(t, n, want)
				checkSite(t, n, "example.com")

				n = unsettledNode(t, keep, volume)
				require.Nil(t, n.activate("example.com", releaseTwo, false).GetError())
				assert.Equal(t, "two", n.live())
				checkSite(t, n, "example.com")
			})
		}
	}
}

func TestDeleteBeforeSettling(t *testing.T) {
	for _, keep := range []uint32{1, 5} {
		for _, volume := range []bool{false, true} {
			t.Run(fmt.Sprint(keep, "/volume ", volume), func(t *testing.T) {
				n := unsettledNode(t, keep, volume)
				resp, err := n.client.DeleteRelease(ctxOf(t), &agentv1.DeleteSiteReleaseRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseTwo})
				require.NoError(t, err)
				require.Nil(t, resp.GetError())
				assertList(t, n, map[string]string{releaseThree: "live", releaseOne: "previous"})
				require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
				checkSite(t, n, "example.com")
			})
		}
	}
}

// hourly runs the hourly round for example.com.
func hourly(n *node) {
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "") })
	n.svc.pruneAll(n.t.Context())
}

// Every call that moves a site is followed by a settling, which trims.
func TestSettlingFollowsAMove(t *testing.T) {
	for name, do := range map[string]func(n *node){
		"publish":      func(n *node) { n.deploy(releaseFour, site(t, "four")) },
		"hourly round": hourly,
		"going back again": func(n *node) {
			require.Nil(t, n.activate("example.com", releaseThree, false).GetError())
		},
		"ApplyRevisions": func(n *node) { assert.True(t, n.apply().GetSettled()) },
		"turned off": func(n *node) {
			n.keep(0)
			state := n.apply()
			assert.True(t, state.GetSettled())
			assert.Zero(t, state.GetRevisions())
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := unsettledNode(t, 1, true)
			do(n)
			require.NotEmpty(t, n.worker.requests(sitefs.OpAdopt))
			want := 2
			if name == "turned off" {
				want = 1
			}
			assert.Len(t, n.list("example.com"), want)
			checkSite(t, n, "example.com")
		})
	}
}

// A move that fails, as on a full quota, is followed by the settling of a site
// in the home, which can free history. Going back goes on after that.
func TestSettlingAfterAFailedMove(t *testing.T) {
	back := func(n *node) (*agentv1.ActivateSiteResponse, error) {
		return n.client.Activate(ctxOf(n.t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	}
	t.Run("going back", func(t *testing.T) {
		n := unsettledNode(t, 1, true)
		n.worker.set(func(_ context.Context, r sitefs.Request) error {
			if r.Op == sitefs.OpAdopt || r.Op == sitefs.OpSettle {
				return errors.New("no room")
			}
			return nil
		}, nil)
		_, err := back(n)
		assert.Equal(t, codes.Internal, status.Code(err))
		assert.Equal(t, "three", n.live())
		n.worker.set(failOp(sitefs.OpAdopt), nil)
		resp, err := back(n)
		require.NoError(t, err)
		require.Nil(t, resp.GetError())
		assert.Equal(t, "one", n.live())
		assertList(t, n, map[string]string{releaseOne: "live", releaseThree: "previous"})
		checkSite(t, n, "example.com")
	})
	t.Run("a volume that cannot be read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root may read anything")
		}
		n := unsettledNode(t, 1, true)
		require.NoError(t, os.Chmod(n.managedRoot, 0))
		t.Cleanup(func() { _ = os.Chmod(n.managedRoot, 0o755) })
		_, err := back(n)
		assert.Equal(t, codes.Internal, status.Code(err), "nobody knows what is there")
		assert.Equal(t, "three", n.live())
	})
	t.Run("deleting", func(t *testing.T) {
		n := unsettledNode(t, 1, true)
		n.worker.set(failOp(sitefs.OpAdopt), nil)
		resp, err := n.client.DeleteRelease(ctxOf(t), &agentv1.DeleteSiteReleaseRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseTwo})
		require.NoError(t, err)
		require.Nil(t, resp.GetError())
		assertList(t, n, map[string]string{releaseThree: "live", releaseOne: "previous"})
	})
	t.Run("hourly round", func(t *testing.T) {
		n := unsettledNode(t, 5, true)
		n.worker.set(failOp(sitefs.OpAdopt), nil)
		hourly(n)
		checkSite(t, n, "example.com")
	})
	t.Run("repeated deploy", func(t *testing.T) {
		n := unsettledNode(t, 5, true)
		n.extracted(releaseFour, site(t, "four"))
		extracted := len(n.worker.requests(sitefs.OpExtract))
		n.worker.set(failOp(sitefs.OpAdopt), nil)
		n.deploy(releaseFour, site(t, "four"))
		assert.Equal(t, "four", n.live())
		assert.Len(t, n.worker.requests(sitefs.OpExtract), extracted, "it was there already")
		var revisions []string
		for _, e := range []string{releaseOne, releaseTwo, releaseThree} {
			if _, err := os.Stat(n.path("example.com", "revisions", e+".manifest")); err == nil {
				revisions = append(revisions, e)
			}
		}
		assert.Equal(t, []string{releaseOne, releaseTwo, releaseThree}, revisions)
		checkSite(t, n, "example.com")
	})
}

// The version is still there, so the answer must not be that it is gone.
func TestActivateRevisionOfAHeldSite(t *testing.T) {
	n := mixedNode(t)
	n.deploy(releaseThree, site(t, "three"))
	require.NoError(t, os.MkdirAll(filepath.Join(n.managedRoot, alice, "sites", "example.com", "releases"), 0o755))
	require.NoError(t, os.Symlink("/elsewhere", n.path("example.com", "managed")))
	_, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	assert.Contains(t, status.Convert(err).Message(), "try again later")
	resp := n.activate("example.com", releaseFour, false)
	assert.Equal(t, "release_missing", resp.GetError().GetCode())
	require.NoError(t, os.Remove(n.path("example.com", "managed")))
	require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
	assert.Equal(t, "one", n.live())
}

// Only previous tells that a version replaced is not settled, and the switch to
// one that never was live takes that link.
func TestActivateCandidateBeforeSettling(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.worker.set(failOp(sitefs.OpSettle), nil)
	n.deploy(releaseTwo, site(t, "two"))
	n.worker.set(nil, nil)
	n.extracted(releaseThree, site(t, "three"))
	require.Nil(t, n.activate("example.com", releaseThree, false).GetError())
	assertList(t, n, map[string]string{releaseThree: "live", releaseTwo: "previous", releaseOne: "kept"})
	checkSite(t, n, "example.com")
}

// The version of a deploy whose answer was lost never went live, so going back
// meanwhile, which makes the live one the newer, does not end it.
func TestRepeatedDeployAfterGoingBack(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	req := n.request(releaseThree, site(t, "three"))
	n.worker.set(nil, failOp(sitefs.OpExtract))
	_, err := n.client.Deploy(ctxOf(t), req)
	require.Error(t, err)
	n.worker.set(nil, nil)
	n.restart()
	time.Sleep(5 * time.Millisecond) // the clock of the disk
	require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
	resp, err := n.client.Deploy(ctxOf(t), req)
	require.NoError(t, err)
	require.Nil(t, resp.GetError())
	assert.True(t, resp.GetRelease().GetLive())
	assert.Equal(t, "three", n.live())
	assertList(t, n, map[string]string{releaseThree: "live", releaseOne: "previous", releaseTwo: "kept"})
	checkSite(t, n, "example.com")
}

// With the setting off every revision goes, whatever became of its site, and
// only those.
func TestApplyRevisionsOffEverywhere(t *testing.T) {
	setup := func(t *testing.T) *node {
		n := keepNode(t, 5)
		for _, domain := range []string{"example.com", second} {
			n.deployTo(domain, releaseOne, site(t, "one"))
			n.deployTo(domain, releaseTwo, site(t, "two"))
		}
		return n
	}
	t.Run("a domain that left", func(t *testing.T) {
		n := setup(t)
		n.keep(0)
		n.change(alice, func(a *agentv1.Tenant) { a.Domains = a.Domains[:1] })
		state := n.apply()
		assert.True(t, state.GetSettled())
		assert.Zero(t, state.GetRevisions())
		assert.NoDirExists(t, n.path(second, "revisions"))
		assert.FileExists(t, n.path(second, ".history"))
		assert.Equal(t, "two", read(t, n.path(second, "current", "index.html")))
		assert.Equal(t, "two", n.live())
	})
	t.Run("a version not settled", func(t *testing.T) {
		n := setup(t)
		n.worker.set(failOp(sitefs.OpSettle), nil)
		n.deploy(releaseThree, site(t, "three"))
		n.keep(0)
		state := n.apply()
		assert.False(t, state.GetSettled())
		assert.Zero(t, state.GetRevisions())
		assert.True(t, n.kept(releaseTwo), "whole until it is settled")
		assert.Equal(t, "three", n.live())
		n.worker.set(nil, nil)
		assert.True(t, n.apply().GetSettled())
		assert.False(t, n.kept(releaseTwo))
	})
	t.Run("the account is busy at the end", func(t *testing.T) {
		n := setup(t)
		n.keep(0)
		n.change(alice, func(a *agentv1.Tenant) { a.Domains = nil })
		n.svc.linkWait = 20 * time.Millisecond
		unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
		require.NoError(t, err)
		state := n.apply()
		assert.False(t, state.GetSettled())
		assert.EqualValues(t, 2, state.GetRevisions())
		unlock()
		assert.True(t, n.apply().GetSettled())
	})
	t.Run("something cannot be removed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root may write anywhere")
		}
		n := keepNode(t, 0)
		left := n.path("left.example", "revisions")
		require.NoError(t, os.MkdirAll(left, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(left, ".tmp-"+releaseOne+".manifest"), nil, 0o644))
		require.NoError(t, os.Chmod(left, 0o555))
		t.Cleanup(func() { _ = os.Chmod(left, 0o755) })
		state := n.apply()
		assert.Zero(t, state.GetRevisions())
		assert.False(t, state.GetSettled())
		require.NoError(t, os.Chmod(left, 0o755))
		assert.True(t, n.apply().GetSettled())
	})
	t.Run("the setting is on again", func(t *testing.T) {
		n := setup(t)
		n.keep(0)
		n.change(alice, func(a *agentv1.Tenant) { a.Domains = a.Domains[:1] })
		n.worker.set(nil, func(_ context.Context, r sitefs.Request) error {
			if r.Op == sitefs.OpSettle {
				n.keep(5)
			}
			return nil
		})
		assert.False(t, n.apply().GetSettled())
		assert.FileExists(t, n.path(second, "revisions", releaseOne+".manifest"))
	})
	t.Run("still kept", func(t *testing.T) {
		n := setup(t)
		n.keep(1)
		n.change(alice, func(a *agentv1.Tenant) { a.Domains = a.Domains[:1] })
		assert.True(t, n.apply().GetSettled())
		assert.FileExists(t, n.path(second, "revisions", releaseOne+".manifest"))
	})
}

// With revisions off the versions that were live stay known, so a repeat of a
// deploy whose answer was lost does not put old content live.
func TestRepeatedDeployAfterApplyRevisionsOff(t *testing.T) {
	n := keepNode(t, 5)
	first := n.request(releaseOne, site(t, "one"))
	_, err := n.client.Deploy(ctxOf(t), first)
	require.NoError(t, err)
	n.deploy(releaseTwo, site(t, "two"))
	n.keep(0)
	assert.True(t, n.apply().GetSettled())
	n.restart()
	switched := len(n.web.calls)
	again, err := n.client.Deploy(ctxOf(t), first)
	require.NoError(t, err)
	require.Nil(t, again.GetError())
	assert.False(t, again.GetRelease().GetLive())
	assert.Equal(t, "two", n.live())
	assert.Len(t, n.web.calls, switched)
	checkSite(t, n, "example.com")
}

// Pages open since before the last publish find their assets for an hour, with
// revisions off too.
func TestOpenPagesAfterApplyRevisionsOff(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	n.keep(0)
	asset := n.path("example.com", "previous", "assets", "one-3f9a1c2b.js")
	for range 2 {
		assert.True(t, n.apply().GetSettled())
		assert.Equal(t, "one", read(t, asset))
	}
	old := time.Now().Add(-61 * time.Minute)
	require.NoError(t, os.Chtimes(n.path("example.com", "assets", releaseOne), old, old))
	state := n.apply()
	assert.True(t, state.GetSettled())
	assert.Zero(t, state.GetBytes())
	for _, name := range []string{"assets", "previous"} {
		_, err := os.Lstat(n.path("example.com", name))
		assert.ErrorIs(t, err, os.ErrNotExist, name)
	}
}

// An adoption stopped halfway leaves the only whole copy on the volume and the
// manifest in the home as its sign.
func TestApplyRevisionsOffAfterAStoppedAdoption(t *testing.T) {
	n := managedNode(t, 1<<20)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	n.keep(5)
	sign := n.path("example.com", "revisions", releaseOne+".manifest")
	require.NoError(t, os.MkdirAll(filepath.Dir(sign), 0o755))
	require.NoError(t, os.WriteFile(sign, nil, 0o644))
	require.NoError(t, os.Remove(n.path("example.com", "previous"))) // as without hashed assets
	n.keep(0)
	n.worker.set(failOp(sitefs.OpAdopt), nil)
	assert.False(t, n.apply().GetSettled())
	assert.FileExists(t, sign)

	// A round before the account had the setting could prune there.
	home, err := os.OpenRoot(n.home("alice"))
	require.NoError(t, err)
	defer home.Close() //nolint:errcheck // a test's handle
	volume, err := os.OpenRoot(filepath.Join(n.managedRoot, alice))
	require.NoError(t, err)
	defer volume.Close() //nolint:errcheck // a test's handle
	keep := 0
	_, err = sitefs.RunManaged(home, volume, sitefs.Request{Op: sitefs.OpPrune, Domain: "example.com", Keep: &keep}, nil, time.Now())
	require.NoError(t, err)
	assert.Equal(t, "one", read(t, filepath.Join(n.onVolume("example.com", releaseOne), "index.html")))

	n.worker.set(nil, nil)
	state := n.apply()
	assert.True(t, state.GetSettled())
	assert.Zero(t, state.GetRevisions())
	assert.Equal(t, "two", n.live())
	assert.NoDirExists(t, filepath.Join(n.managedRoot, alice, "sites", "example.com"))
	checkSite(t, n, "example.com")
}

// What a site still on the release volume has there is not touched.
func TestApplyRevisionsOffOnTheVolume(t *testing.T) {
	n := mixedNode(t)
	n.keep(0)
	volume := filepath.Join(n.managedRoot, alice, "sites", second)
	inHome, onVolume := tree(t, n.path(second)), tree(t, volume)
	state := n.apply()
	assert.False(t, state.GetSettled())
	assert.Zero(t, state.GetRevisions())
	assert.Equal(t, inHome, tree(t, n.path(second)))
	assert.Equal(t, onVolume, tree(t, volume))
	require.Nil(t, n.activate(second, releaseOne, false).GetError())
	assert.Equal(t, "one", read(t, n.path(second, "current", "index.html")))
	require.NoError(t, os.Remove(n.path(second, "revisions")))
	assert.True(t, n.apply().GetSettled())
	assert.NoDirExists(t, volume)
}

// A real deploy holds the account: nothing goes under it, and the repeat ends
// what the setting asks for.
func TestApplyRevisionsOffDuringADeploy(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	n.svc.linkWait = 20 * time.Millisecond
	unpacking, goOn := make(chan struct{}), make(chan struct{})
	n.worker.set(func(_ context.Context, r sitefs.Request) error {
		if r.Op == sitefs.OpExtract {
			close(unpacking)
			<-goOn
		}
		return nil
	}, nil)
	req := n.request(releaseThree, site(t, "three"))
	answer := make(chan error, 1)
	go func() {
		resp, err := n.client.Deploy(ctxOf(t), req)
		if err == nil && resp.GetError() != nil {
			err = errors.New(resp.GetError().GetMessage())
		}
		answer <- err
	}()
	<-unpacking
	n.keep(0)
	before := tree(t, n.siteDir())
	state := n.apply()
	assert.False(t, state.GetSettled())
	assert.EqualValues(t, 1, state.GetRevisions())
	assert.Equal(t, before, tree(t, n.siteDir()))
	close(goOn)
	require.NoError(t, <-answer)
	state = n.apply()
	assert.True(t, state.GetSettled())
	assert.Zero(t, state.GetRevisions())
	assert.Equal(t, "three", n.live())
	assertList(t, n, map[string]string{releaseThree: "live"})
}

// heldNode has example.com held on the release volume and three revisions of
// second.example in the home, 1 MiB each. free is what its quota leaves.
func heldNode(t *testing.T, free uint64) *node {
	t.Helper()
	n := managedNode(t, 64<<20)
	n.deployTo("example.com", releaseOne, large(t, "a", 1))
	n.deployTo(second, releaseOne, large(t, "a", 1))
	n.keep(5)
	require.NoError(t, os.WriteFile(n.path("example.com", "revisions"), nil, 0o644))
	for i, id := range []string{releaseTwo, releaseThree, releaseFour} {
		n.deployTo(second, id, large(t, string(rune('b'+i)), 1))
	}
	require.Len(t, n.list(second), 4)
	limit := blocksUsed(t, n.home("alice")) + free
	n.quotaFree = func(context.Context, string) (uint64, bool, error) {
		return limit - min(limit, blocksUsed(t, n.home("alice"))), true, nil
	}
	n.restart()
	// The kernel of the test machine has no quota.
	n.worker.set(func(_ context.Context, r sitefs.Request) error {
		if r.Op != sitefs.OpPrepare || r.Domain != "example.com" {
			return nil
		}
		next := blocksUsed(t, n.onVolume(r.Domain, r.ReleaseID))
		if blocksUsed(t, n.home("alice"))-blocksUsed(t, n.path(r.Domain, "releases"))+next > limit {
			return &sitefs.Error{Code: sitefs.CodeQuotaExceeded, Message: "no room"}
		}
		return nil
	}, nil)
	return n
}

const releaseFour = "7b1f0000-1b2c-4d3e-8f4a-5b6c7d8e9f00"

func large(t *testing.T, letter string, mib int) []byte {
	return zipOf(t, map[string]string{"index.html": letter, "about.html": "a", "big.css": strings.Repeat(letter, mib<<20)})
}

// The volume has the new version already, but it goes live in the home, where
// earlier versions of the other sites must not stop it.
func TestManagedPublishFreesHistory(t *testing.T) {
	n := heldNode(t, 512<<10)
	n.deployTo("example.com", releaseTwo, large(t, "z", 2))
	assert.Equal(t, "z", n.live())
	var left []string
	for _, r := range n.list(second) {
		left = append(left, r.GetId())
	}
	assert.Equal(t, []string{releaseFour, releaseThree}, left, "the oldest two went, no more")
	checkSite(t, n, second)
	tries := 0
	for _, r := range n.worker.requests(sitefs.OpPrepare) {
		if r.ReleaseID == releaseTwo {
			tries++
		}
	}
	assert.Equal(t, 2, tries)
}

func TestManagedPublishRefusedFreesNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		mib    int
		change func(n *node)
		code   string
	}{
		"not even without history": {mib: 9, code: "quota_exceeded"},
		"the live sites alone are too much": {mib: 2, code: "quota_exceeded", change: func(n *node) {
			n.worker.set(nil, nil)
			n.change(alice, func(a *agentv1.Tenant) { a.Limits.DiskQuotaBytes = 3 << 20 })
		}},
		"nginx refuses the rules": {mib: 2, code: "rules_rejected", change: func(n *node) {
			n.worker.set(nil, nil)
			n.web.on(nil, func(nginx.StaticActivation) error { return nginx.ErrRulesRejected })
		}},
		"the node is full": {mib: 2, change: func(n *node) {
			n.worker.set(func(_ context.Context, r sitefs.Request) error {
				if r.Op == sitefs.OpPrepare {
					return errNodeFull
				}
				return nil
			}, nil)
		}},
		"the volume is full": {mib: 2, change: func(n *node) {
			n.worker.set(func(_ context.Context, r sitefs.Request) error {
				if r.Op == sitefs.OpExtract {
					return errNodeFull
				}
				return nil
			}, nil)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			n := heldNode(t, 512<<10)
			if tc.change != nil {
				tc.change(n)
			}
			before := tree(t, n.path(second))
			resp, err := n.client.Deploy(ctxOf(t), n.request(releaseTwo, large(t, "z", tc.mib)))
			if tc.code == "" {
				assert.Equal(t, codes.ResourceExhausted, status.Code(err))
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.code, resp.GetError().GetCode())
			}
			assert.Equal(t, before, tree(t, n.path(second)))
			assert.Equal(t, "a", n.live())
		})
	}
}

// Calls that end before all sites are settled reach every one in turn.
func TestApplyRevisionsGoesOn(t *testing.T) {
	n := keepNode(t, 5)
	n.change(alice, func(a *agentv1.Tenant) {
		a.Domains = nil
		for _, name := range []string{"a.example", "b.example", "c.example", "d.example"} {
			a.Domains = append(a.Domains, domain(name))
		}
	})
	var settled []string
	for range 4 {
		ctx, cancel := context.WithCancel(t.Context())
		n.worker.set(nil, func(_ context.Context, r sitefs.Request) error {
			if r.Op == sitefs.OpSettle {
				settled = append(settled, r.Domain)
				cancel()
			}
			return nil
		})
		_, err := n.svc.ApplyRevisions(ctx, &agentv1.ApplyRevisionsRequest{TenantId: alice})
		require.Error(t, err)
		cancel()
	}
	assert.Equal(t, []string{"a.example", "b.example", "c.example", "d.example"}, settled)

	// One that takes all the time does not keep the others from their turn.
	settled = nil
	for range 4 {
		ctx, cancel := context.WithCancel(t.Context())
		n.worker.set(func(_ context.Context, r sitefs.Request) error {
			if r.Op == sitefs.OpSettle && r.Domain == "a.example" {
				cancel()
				return errors.New("too long")
			}
			return nil
		}, func(_ context.Context, r sitefs.Request) error {
			if r.Op == sitefs.OpSettle {
				settled = append(settled, r.Domain)
			}
			return nil
		})
		_, err := n.svc.ApplyRevisions(ctx, &agentv1.ApplyRevisionsRequest{TenantId: alice})
		require.Error(t, err)
		cancel()
	}
	assert.Subset(t, settled, []string{"b.example", "c.example", "d.example"})
	n.worker.set(nil, nil)
	assert.True(t, n.apply().GetSettled())
}

// Without a live version nothing settles the one replaced.
func TestApplyRevisionsWithoutALiveVersion(t *testing.T) {
	n := unsettledNode(t, 5, false)
	require.NoError(t, os.Remove(n.path("example.com", "current")))
	state := n.apply()
	assert.False(t, state.GetSettled())
	assert.EqualValues(t, 1, state.GetRevisions())
	assert.True(t, n.kept(releaseTwo))

	n = keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	require.NoError(t, os.Remove(n.path("example.com", "current")))
	assert.True(t, n.apply().GetSettled(), "nothing waits here")
}

// The round waits little for locks, but reading the state of a large node may
// take its time.
func TestHourlyRoundOnALargeNode(t *testing.T) {
	n := unsettledNode(t, 5, false)
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "") })
	ds, err := orchestrator.LoadDesiredState(n.store)
	require.NoError(t, err)
	many := &agentv1.Tenant{Id: "many", Username: "many", Status: "active"}
	for i := range 20_000 {
		many.Domains = append(many.Domains, domain(fmt.Sprintf("d%d.example", i)))
	}
	n.save(append(ds.GetTenants(), many)...)
	n.svc.idleWait = time.Millisecond
	n.svc.pruneAll(ctxOf(t))
	assert.False(t, n.kept(releaseTwo))
	checkSite(t, n, "example.com")
}

func TestHourlyRoundLogsWhatItSkips(t *testing.T) {
	skipped := func(rounds ...int) string {
		return logged(t, func(n *node) {
			n.keep(5)
			n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "") })
			for _, count := range rounds {
				unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
				require.NoError(t, err)
				for range count {
					n.svc.pruneAll(ctxOf(t))
				}
				unlock()
				n.svc.pruneAll(ctxOf(t))
			}
		})
	}
	assert.NotContains(t, skipped(2, 2), "busy in several rounds")
	out := skipped(3)
	assert.Contains(t, out, "busy in several rounds")
	assert.Contains(t, out, "rounds=3")
	assert.Contains(t, out, "site=example.com")
}

// Passes and deploys wait for the account while the round has it.
func TestHourlyRoundLimitsAnAdoption(t *testing.T) {
	n := mixedNode(t)
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "") })
	var limits []time.Duration
	n.worker.set(func(ctx context.Context, r sitefs.Request) error {
		if r.Op == sitefs.OpAdopt {
			until, _ := ctx.Deadline()
			limits = append(limits, time.Until(until).Round(time.Minute))
			return errors.New("killed")
		}
		return nil
	}, nil)
	n.svc.pruneAll(context.Background())
	_, err := n.svc.ApplyRevisions(context.Background(), &agentv1.ApplyRevisionsRequest{TenantId: alice})
	require.NoError(t, err)
	assert.Equal(t, []time.Duration{2 * time.Minute, 15 * time.Minute, 15 * time.Minute}, limits)
}

// The caller is gone between the restore and the switch: the site is as before.
func TestActivateGivenUpAfterTheRestore(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	before := tree(t, n.siteDir())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n.worker.set(nil, func(_ context.Context, r sitefs.Request) error {
		if r.Op == sitefs.OpRestore {
			assert.True(t, n.kept(releaseOne))
			cancel()
		}
		return nil
	})
	_, err := n.svc.Activate(ctx, &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	assert.Equal(t, codes.Canceled, status.Code(err))
	assert.Equal(t, before, tree(t, n.siteDir()))
	n.worker.set(nil, nil)
	require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
	assert.Equal(t, "one", n.live())
	checkSite(t, n, "example.com")
}

// The customer let the settings of a version grow past what a revision holds.
// All files it lists are there, so there is nothing to name.
func TestActivateIncompleteWithoutPaths(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, zipOf(t, map[string]string{"index.html": "one", "pidgin.toml": "not_found = \"index.html\"\n"}))
	require.NoError(t, os.WriteFile(n.path("example.com", "releases", releaseOne+".toml"), []byte("#"+strings.Repeat("x", 70<<10)), 0o644))
	n.deploy(releaseTwo, site(t, "two"))
	resp := n.activate("example.com", releaseOne, false)
	assert.Equal(t, "revision_incomplete", resp.GetError().GetCode())
	assert.Zero(t, resp.GetError().GetCount())
	assert.Empty(t, resp.GetError().GetPaths())
	assert.Equal(t, "two", n.live())
	require.Nil(t, n.activate("example.com", releaseOne, true).GetError())
	assert.Equal(t, "one", n.live())
	checkSite(t, n, "example.com")
}

// On the release volume too, an account without the setting is served by the
// same operations in the same order as ever.
func TestManagedWithoutTheField(t *testing.T) {
	n := managedNode(t, 1<<20)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	require.Nil(t, n.activate("example.com", releaseOne, true).GetError())
	_, err := n.client.DeleteRelease(ctxOf(t), &agentv1.DeleteSiteReleaseRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseTwo})
	require.NoError(t, err)
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "") })
	n.svc.pruneAll(ctxOf(t))
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = domain("example.com") })
	_, err = n.client.RemoveSite(ctxOf(t), &agentv1.RemoveSiteRequest{TenantId: alice, Domain: "example.com"})
	require.NoError(t, err)
	var ops []string
	for _, r := range n.worker.reqs {
		assert.Equal(t, filepath.Join(n.managedRoot, alice), r.ManagedRoot)
		ops = append(ops, r.Op)
	}
	publish := "inspect extract inspect list recover-managed prepare-managed commit-managed recover-managed prune"
	assert.Equal(t, strings.Join([]string{
		publish, publish,
		"inspect list recover-managed prepare-managed commit-managed recover-managed prune",
		"delete-release", "prune", "remove",
	}, " "), strings.Join(ops, " "))
}

// A version that never was live goes two hours after it was made, but not under
// the call that asks for it.
func TestAnOldCandidateThatIsAskedFor(t *testing.T) {
	setup := func(t *testing.T, keep uint32, unsettled bool) (*node, *agentv1.DeploySiteRequest) {
		n := keepNode(t, keep)
		n.deploy(releaseOne, site(t, "one"))
		req := n.request(releaseThree, site(t, "three"))
		n.worker.set(nil, failOp(sitefs.OpExtract))
		_, err := n.client.Deploy(ctxOf(t), req)
		require.Error(t, err)
		n.worker.set(nil, nil)
		if unsettled {
			n.worker.set(failOp(sitefs.OpSettle), nil)
		}
		n.deploy(releaseTwo, site(t, "two"))
		n.worker.set(nil, nil)
		old := time.Now().Add(-150 * time.Minute)
		require.NoError(t, os.Chtimes(n.path("example.com", "releases", releaseThree), old, old))
		n.restart()
		return n, req
	}
	check := func(t *testing.T, n *node, keep uint32) {
		t.Helper()
		assert.Equal(t, "three", n.live())
		want := map[string]string{releaseThree: "live"}
		if keep > 0 {
			want[releaseTwo] = "previous"
		}
		if keep > 1 {
			want[releaseOne] = "kept"
		}
		assertList(t, n, want)
		checkSite(t, n, "example.com")
	}
	for _, keep := range []uint32{0, 1, 5} {
		for _, unsettled := range []bool{false, true} {
			t.Run(fmt.Sprint("activate/", keep, "/", unsettled), func(t *testing.T) {
				n, _ := setup(t, keep, unsettled)
				resp := n.activate("example.com", releaseThree, false)
				require.Nil(t, resp.GetError(), "%v", resp.GetError())
				check(t, n, keep)
			})
			t.Run(fmt.Sprint("deploy/", keep, "/", unsettled), func(t *testing.T) {
				n, req := setup(t, keep, unsettled)
				extracted := len(n.worker.requests(sitefs.OpExtract))
				resp, err := n.client.Deploy(ctxOf(t), req)
				require.NoError(t, err)
				require.Nil(t, resp.GetError(), "%v", resp.GetError())
				assert.Len(t, n.worker.requests(sitefs.OpExtract), extracted, "it goes on from the version made")
				check(t, n, keep)
			})
			t.Run(fmt.Sprint("pass/", keep, "/", unsettled), func(t *testing.T) {
				n, _ := setup(t, keep, unsettled)
				require.NoError(t, os.Remove(n.path("example.com", "current")))
				unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
				require.NoError(t, err)
				defer unlock()
				got, err := livePass(n, releaseThree)
				require.NoError(t, err)
				require.NotNil(t, got)
				assert.Equal(t, "three", n.live())
			})
		}
	}
	t.Run("not asked for", func(t *testing.T) {
		n, _ := setup(t, 5, true)
		require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
		assert.False(t, n.kept(releaseThree))
	})
}

// Moving a site off the volume takes only the live version and the one before.
// One that is only there and asked for goes live there first.
func TestACandidateOnTheVolumeThatIsAskedFor(t *testing.T) {
	setup := func(t *testing.T) (*node, *agentv1.DeploySiteRequest) {
		n := managedNode(t, 1<<20)
		n.deploy(releaseOne, site(t, "one"))
		n.deploy(releaseTwo, site(t, "two"))
		req := n.request(releaseThree, site(t, "three"))
		n.worker.set(nil, failOp(sitefs.OpExtract))
		_, err := n.client.Deploy(ctxOf(t), req)
		require.Error(t, err)
		n.worker.set(nil, nil)
		require.DirExists(t, n.onVolume("example.com", releaseThree))
		n.keep(5)
		n.restart()
		return n, req
	}
	check := func(t *testing.T, n *node) {
		t.Helper()
		assert.Equal(t, "three", n.live())
		assert.True(t, n.apply().GetSettled(), "the next call moves the site")
		assertList(t, n, map[string]string{releaseThree: "live", releaseTwo: "previous"})
		assert.NoDirExists(t, filepath.Join(n.managedRoot, alice, "sites", "example.com"))
		checkSite(t, n, "example.com")
	}
	t.Run("activate", func(t *testing.T) {
		n, _ := setup(t)
		resp := n.activate("example.com", releaseThree, false)
		require.Nil(t, resp.GetError(), "%v", resp.GetError())
		check(t, n)
	})
	t.Run("deploy", func(t *testing.T) {
		n, req := setup(t)
		extracted := len(n.worker.requests(sitefs.OpExtract))
		resp, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Nil(t, resp.GetError(), "%v", resp.GetError())
		assert.Len(t, n.worker.requests(sitefs.OpExtract), extracted)
		check(t, n)
	})
}

// The worker sees only the home, so the agent tells it when the account has
// nothing on the volume, and only when it knows.
func TestWorkerKnowsThatNothingIsOnTheVolume(t *testing.T) {
	noFolder := func(t *testing.T, n *node) {
		require.NoError(t, os.RemoveAll(filepath.Join(n.managedRoot, alice)))
	}
	unread := func(which func(n *node) string) func(t *testing.T, n *node) {
		return func(t *testing.T, n *node) {
			noFolder(t, n)
			other := n.device
			n.device = func(dir string) (uint64, error) {
				if dir == which(n) {
					return 0, errors.New("no device here")
				}
				return other(dir)
			}
		}
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, n *node)
		want   bool
	}{
		"no release root": {func(_ *testing.T, n *node) { n.managedRoot = "" }, true},
		"no folder there": {noFolder, true},
		"not mounted": {func(t *testing.T, n *node) {
			noFolder(t, n)
			n.device = nil // all of the test is on one
		}, false},
		"not mounted and the homes on their own": {func(t *testing.T, n *node) {
			noFolder(t, n)
			n.device = func(dir string) (uint64, error) {
				if strings.HasPrefix(dir, filepath.Dir(n.home("alice"))) {
					return 3, nil
				}
				return 1, nil
			}
		}, false},
		"no device above the root": {unread(func(n *node) string { return filepath.Dir(n.managedRoot) }), false},
		"no device of the root":    {unread(func(n *node) string { return n.managedRoot }), false},
		"no device of the home":    {unread(func(n *node) string { return n.home("alice") }), false},
		"a folder there":           {func(*testing.T, *node) {}, false},
		"the volume is gone": {func(t *testing.T, n *node) {
			require.NoError(t, os.RemoveAll(n.managedRoot))
		}, false},
		"the volume cannot be read": {func(t *testing.T, n *node) {
			if os.Geteuid() == 0 {
				t.Skip("root may read anything")
			}
			require.NoError(t, os.Chmod(n.managedRoot, 0))
			t.Cleanup(func() { _ = os.Chmod(n.managedRoot, 0o755) })
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			n := managedNode(t, 1<<30)
			n.keep(5)
			n.device = ownDevice(n)
			tc.change(t, n)
			n.restart()
			n.deploy(releaseOne, site(t, "one"))
			n.deploy(releaseTwo, site(t, "two"))
			for _, op := range []string{sitefs.OpExtract, sitefs.OpActivate, sitefs.OpSettle} {
				reqs := n.worker.requests(op)
				require.NotEmpty(t, reqs, op)
				assert.Equal(t, tc.want, reqs[len(reqs)-1].NoVolume, op)
			}
		})
	}
	n := newNode(t)
	n.deploy(releaseOne, site(t, "one"))
	for _, r := range n.worker.reqs {
		assert.False(t, r.NoVolume, "without the setting")
	}
}

// ownDevice has the release volume on a device of its own.
func ownDevice(n *node) func(string) (uint64, error) {
	return func(dir string) (uint64, error) {
		if _, err := deviceOf(dir); err != nil {
			return 0, err
		}
		if dir == n.managedRoot {
			return 2, nil
		}
		return 1, nil
	}
}

// A volume that is not mounted looks like one without the account. Then the
// link counts, and the history of its site makes no room.
func TestFreeingBesideALeftoverLink(t *testing.T) {
	for _, mounted := range []bool{false, true} {
		t.Run(fmt.Sprint("mounted ", mounted), func(t *testing.T) {
			n := managedNode(t, 1<<30)
			require.NoError(t, os.Remove(filepath.Join(n.managedRoot, alice)))
			n.keep(5)
			for i, id := range []string{releaseTwo, releaseThree, releaseFour} {
				n.deployTo(second, id, large(t, string(rune('b'+i)), 1))
			}
			require.NoError(t, os.Symlink(n.onVolume(second, ""), n.path(second, "managed")))
			if mounted {
				n.device = ownDevice(n)
			}
			n.quotaFree = func(context.Context, string) (uint64, bool, error) { return 0, true, nil }
			n.restart()
			before := tree(t, n.path(second))
			resp, err := n.client.Deploy(ctxOf(t), n.request(releaseOne, site(t, "one")))
			require.NoError(t, err)
			if mounted {
				require.Nil(t, resp.GetError(), "%v", resp.GetError())
				assert.Less(t, len(n.list(second)), 3)
				return
			}
			assert.Equal(t, string(sitefs.CodeQuotaExceeded), resp.GetError().GetCode())
			assert.Equal(t, before, tree(t, n.path(second)))
		})
	}
}

func TestDeviceOf(t *testing.T) {
	dir := t.TempDir()
	link, file := filepath.Join(dir, "link"), filepath.Join(dir, "file")
	require.NoError(t, os.Symlink(dir, link))
	require.NoError(t, os.WriteFile(file, nil, 0o644))
	_, err := deviceOf(dir)
	require.NoError(t, err)
	for _, name := range []string{link, file, filepath.Join(dir, "gone")} {
		_, err := deviceOf(name)
		require.Error(t, err, name)
	}
}
