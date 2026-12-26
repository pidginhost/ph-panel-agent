package sites

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

const second = "second.example"

// keep stores the setting of alice, as a panel that sends it does.
func (n *node) keep(revisions uint32) {
	n.t.Helper()
	n.change(alice, func(a *agentv1.Tenant) { a.StaticRevisions = &agentv1.StaticRevisions{Keep: revisions} })
}

func keepNode(t *testing.T, revisions uint32) *node {
	t.Helper()
	n := newNode(t)
	n.keep(revisions)
	return n
}

// site is a version with a file that all have, one of its own and a hashed
// asset, which open pages of it still ask for once it was replaced.
func site(t *testing.T, name string) []byte {
	return zipOf(t, map[string]string{
		"index.html": name, "about.html": "about", "same.css": "same", name + ".css": name,
		"assets/" + name + "-3f9a1c2b.js": name,
	})
}

func (n *node) deployTo(domain, releaseID string, archive []byte) *agentv1.DeploySiteResponse {
	n.t.Helper()
	req := n.request(releaseID, archive)
	req.Domain = domain
	resp, err := n.client.Deploy(ctxOf(n.t), req)
	require.NoError(n.t, err)
	require.Nil(n.t, resp.GetError(), "%v", resp.GetError())
	return resp
}

func (n *node) activate(domain, releaseID string, accept bool) *agentv1.ActivateSiteResponse {
	n.t.Helper()
	resp, err := n.client.Activate(ctxOf(n.t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: domain, ReleaseId: releaseID, AcceptIncomplete: accept})
	require.NoError(n.t, err)
	return resp
}

func (n *node) list(domain string) []*agentv1.SiteRelease {
	n.t.Helper()
	resp, err := n.client.ListReleases(ctxOf(n.t), &agentv1.ListSiteReleasesRequest{TenantId: alice, Domain: domain})
	require.NoError(n.t, err)
	return resp.GetReleases()
}

func (n *node) path(domain string, name ...string) string {
	return filepath.Join(append([]string{n.home("alice"), "sites", domain}, name...)...)
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return ""
	}
	require.NoError(t, err)
	return string(b)
}

// tree is every name of a folder with what it holds or leads to.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	got := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case e.IsDir():
			got[rel] = "/"
		case e.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			got[rel] = "-> " + target
			return err
		default:
			b, err := os.ReadFile(p)
			got[rel] = string(b)
			return err
		}
		return nil
	}))
	return got
}

// checkSite checks what must hold when no operation runs: no name of a
// stopped run is left, nothing waits to be settled, and an edit of a live file
// touches the live site alone.
func checkSite(t *testing.T, n *node, domain string) {
	t.Helper()
	live, err := os.Readlink(n.path(domain, "current"))
	require.NoError(t, err)
	previous, err := os.Readlink(n.path(domain, "previous"))
	if err == nil {
		assert.True(t, strings.HasPrefix(previous, "assets/"), "%s: previous leads to %s", domain, previous)
	}
	require.NoError(t, filepath.WalkDir(n.path(domain), func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		assert.NotContains(t, e.Name(), ".tmp-", p)
		if e.Type().IsRegular() && strings.HasPrefix(p, n.path(domain, live)+"/") {
			info, err := e.Info()
			if err != nil {
				return err
			}
			assert.EqualValues(t, 1, info.Sys().(*syscall.Stat_t).Nlink, "%s has another name", p)
		}
		return nil
	}))
}

func TestDeployKeepsRevisions(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	n.deploy(releaseThree, site(t, "three"))
	assert.Equal(t, "three", n.live())
	assertList(t, n, map[string]string{releaseThree: "live", releaseTwo: "previous", releaseOne: "kept"})
	for _, r := range n.list("example.com") {
		if r.GetLive() {
			assert.Zero(t, r.GetStoredBytes())
			continue
		}
		name := map[string]string{releaseOne: "one", releaseTwo: "two"}[r.GetId()]
		assert.EqualValues(t, 3*len(name), r.GetStoredBytes(), "only what changed: the page, its style and the asset")
		assert.False(t, r.GetIncomplete())
		assert.EqualValues(t, 5, r.GetFiles())
	}
	assert.Equal(t, "two", read(t, n.path("example.com", "previous", "assets", "two-3f9a1c2b.js")), "for pages still open")
	assert.Empty(t, n.worker.requests(sitefs.OpPrune))
	for _, r := range n.worker.requests(sitefs.OpExtract) {
		assert.Equal(t, 5, *r.Keep)
	}
	checkSite(t, n, "example.com")
}

func TestDeployWithoutRevisions(t *testing.T) {
	n := keepNode(t, 0)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	assertList(t, n, map[string]string{releaseTwo: "live"})
	assert.Equal(t, "one", read(t, n.path("example.com", "previous", "assets", "one-3f9a1c2b.js")))
	resp := n.activate("example.com", releaseOne, true)
	assert.Equal(t, "release_missing", resp.GetError().GetCode())
	assert.Equal(t, "two", n.live())
	checkSite(t, n, "example.com")
}

// An account whose panel never sent the setting is served as ever: the same
// operations in the same order, and the same files.
func TestDeployWithoutTheField(t *testing.T) {
	n := newNode(t)
	n.quotaFree = func(context.Context, string) (uint64, bool, error) {
		t.Error("nobody needs the quota")
		return 0, true, nil
	}
	n.restart()
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	assert.Nil(t, n.activate("example.com", releaseOne, true).GetError())
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "") })
	n.svc.pruneAll(ctxOf(t))
	var ops []string
	for _, r := range n.worker.reqs {
		assert.Nil(t, r.Keep)
		assert.Nil(t, r.QuotaFree)
		assert.False(t, r.Accept)
		ops = append(ops, r.Op)
	}
	assert.Equal(t, []string{
		"inspect", "extract", "inspect", "list", "activate", "prune",
		"inspect", "extract", "inspect", "list", "activate", "prune",
		"inspect", "list", "activate", "prune",
		"prune",
	}, ops)
	assert.Equal(t, "-> releases/"+releaseTwo, tree(t, n.siteDir())["previous"])
	for _, name := range []string{"revisions", "assets", ".history"} {
		assert.NoFileExists(t, n.path("example.com", name))
		assert.NoDirExists(t, n.path("example.com", name))
	}

	// Its calls do not wait for a provisioning pass either.
	unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err)
	defer unlock()
	n.deploy(releaseThree, site(t, "three"))

	state, err := n.client.ApplyRevisions(ctxOf(t), &agentv1.ApplyRevisionsRequest{TenantId: alice})
	require.NoError(t, err)
	assert.Equal(t, (&agentv1.RevisionsState{}).String(), state.String())
	state, err = n.client.GetRevisions(ctxOf(t), &agentv1.GetRevisionsRequest{TenantId: alice})
	require.NoError(t, err)
	assert.Equal(t, (&agentv1.RevisionsState{}).String(), state.String())
	assert.Empty(t, n.worker.requests(sitefs.OpSettle))
}

// With the setting, a call waits for whoever has the account, even when the
// setting came while the call waited for the site.
func TestAccountLockWithRevisions(t *testing.T) {
	n := newNode(t)
	unlockSite, err := n.svc.sites.Lock(ctxOf(t), "example.com")
	require.NoError(t, err)
	unlockAccount, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err)
	locked := make(chan func(), 1)
	go func() {
		_, unlock, err := n.svc.lockSite(ctxOf(t), alice, "example.com")
		if assert.NoError(t, err) {
			locked <- unlock
		}
	}()
	time.Sleep(20 * time.Millisecond) // it waits for the site
	n.keep(5)
	unlockSite()
	select {
	case <-locked:
		t.Fatal("the account's lock was not taken")
	case <-time.After(50 * time.Millisecond):
	}
	unlockAccount()
	unlock := <-locked
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_, err = n.store.TenantLocks().Lock(ctx, alice)
	require.Error(t, err, "the call holds it")
	unlock()
	again, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err)
	again()
}

func TestRepeatedDeployAfterRestart(t *testing.T) {
	for _, keep := range []uint32{0, 5} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprint(keep, restart), func(t *testing.T) {
				n := keepNode(t, keep)
				first := n.request(releaseOne, site(t, "one"))
				_, err := n.client.Deploy(ctxOf(t), first)
				require.NoError(t, err)
				n.deploy(releaseTwo, site(t, "two"))
				if restart {
					n.restart()
				}
				extracted, switched := len(n.worker.requests(sitefs.OpExtract)), len(n.web.calls)
				again, err := n.client.Deploy(ctxOf(t), first)
				require.NoError(t, err)
				require.Nil(t, again.GetError())
				assert.Equal(t, releaseOne, again.GetRelease().GetId())
				assert.False(t, again.GetRelease().GetLive())
				assert.Equal(t, "two", n.live())
				assert.Len(t, n.worker.requests(sitefs.OpExtract), extracted)
				assert.Len(t, n.web.calls, switched, "nginx keeps the rules of the live version")
				checkSite(t, n, "example.com")
			})
		}
	}
}

// The deploy of two failed for all its caller knows, but its version was live
// until three came.
func TestRepeatedDeployOfAnUnsureOne(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.web.on(nil, func(nginx.StaticActivation) error { return nginx.ErrRulesRejected })
	n.worker.set(failOp(sitefs.OpSetLinks), nil)
	req := n.request(releaseTwo, site(t, "two"))
	_, err := n.client.Deploy(ctxOf(t), req)
	require.Error(t, err)
	n.web.on(nil, nil)
	n.worker.set(nil, nil)
	n.deploy(releaseThree, site(t, "three"))
	resp, err := n.client.Deploy(ctxOf(t), req)
	require.NoError(t, err)
	require.Nil(t, resp.GetError())
	assert.Equal(t, releaseTwo, resp.GetRelease().GetId())
	assert.Equal(t, "three", n.live())
	checkSite(t, n, "example.com")
}

func TestActivateRevision(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, zipOf(t, map[string]string{"index.html": "one", "one.css": "1", "pidgin.toml": "not_found = \"index.html\"\n"}))
	n.deploy(releaseTwo, site(t, "two"))
	n.deploy(releaseThree, site(t, "three"))
	resp := n.activate("example.com", releaseOne, false)
	require.Nil(t, resp.GetError())
	assert.Equal(t, []string{spaNotice}, resp.GetNotices(), "of its one HTML file")
	got := resp.GetRelease()
	assert.Equal(t, releaseOne, got.GetId())
	assert.True(t, got.GetLive())
	assert.False(t, got.GetPrevious())
	assert.Zero(t, got.GetStoredBytes())
	assert.EqualValues(t, 2, got.GetFiles())
	assert.Equal(t, "one", n.live())
	assert.Equal(t, "1", read(t, n.path("example.com", "current", "one.css")))
	assert.Empty(t, read(t, n.path("example.com", "current", "same.css")))
	last := n.web.calls[len(n.web.calls)-1]
	assert.Equal(t, "index.html", last.Live.Config.NotFound)
	assert.Equal(t, 1, last.Live.HTMLFiles)
	assertList(t, n, map[string]string{releaseOne: "live", releaseThree: "previous", releaseTwo: "kept"})
	checkSite(t, n, "example.com")

	// Forward again, and a repeat changes nothing.
	for range 2 {
		require.Nil(t, n.activate("example.com", releaseThree, false).GetError())
		assert.Equal(t, "three", n.live())
		assertList(t, n, map[string]string{releaseThree: "live", releaseOne: "previous", releaseTwo: "kept"})
	}
	checkSite(t, n, "example.com")
}

func TestActivateIncomplete(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, zipOf(t, map[string]string{"index.html": "one", "about.html": "about", "same.css": "same"}))
	n.deploy(releaseTwo, zipOf(t, map[string]string{"index.html": "two", "about.html": "about", "same.css": "same"}))
	require.NoError(t, os.Remove(n.path("example.com", "current", "about.html")))
	require.NoError(t, os.WriteFile(n.path("example.com", "current", "same.css"), []byte("mine"), 0o644))
	n.apply() // settling marks the revision
	assert.True(t, n.list("example.com")[1].GetIncomplete())
	before := tree(t, n.siteDir())
	resp := n.activate("example.com", releaseOne, false)
	assert.Equal(t, "revision_incomplete", resp.GetError().GetCode())
	assert.EqualValues(t, 2, resp.GetError().GetCount())
	assert.ElementsMatch(t, []string{"about.html", "same.css"}, resp.GetError().GetPaths())
	assert.Equal(t, before, tree(t, n.siteDir()))

	resp = n.activate("example.com", releaseOne, true)
	require.Nil(t, resp.GetError())
	assert.Equal(t, "one", n.live())
	assert.Equal(t, "mine", read(t, n.path("example.com", "current", "same.css")))
	assert.NoFileExists(t, n.path("example.com", "current", "about.html"))
	assert.EqualValues(t, 2, resp.GetRelease().GetFiles())
	assert.False(t, resp.GetRelease().GetIncomplete())
	assert.Equal(t, 1, n.web.calls[len(n.web.calls)-1].Live.HTMLFiles, "as it came back, not as it was")
	assert.Equal(t, []string{spaNotice}, resp.GetNotices())
	checkSite(t, n, "example.com")
}

// Whatever ends a switch to a revision, the site is as before and the revision
// is still there.
func TestActivateRefusedByNginxKeepsRevision(t *testing.T) {
	killed := func(op string) func(context.Context, sitefs.Request) error {
		return func(_ context.Context, r sitefs.Request) error {
			if r.Op == op && r.ReleaseID == releaseOne {
				return errors.New("the worker was killed")
			}
			return nil
		}
	}
	for name, tc := range map[string]struct {
		reload        error
		before, after func(context.Context, sitefs.Request) error
		code          string
	}{
		"rules refused":           {reload: nginx.ErrRulesRejected, code: "rules_rejected"},
		"reload failed":           {reload: errors.New("nginx is down")},
		"switch killed before":    {before: killed(sitefs.OpActivate)},
		"switch killed after":     {after: killed(sitefs.OpActivate)},
		"restore killed at first": {before: killed(sitefs.OpRestore)},
		"restore killed at last":  {after: killed(sitefs.OpRestore)},
	} {
		t.Run(name, func(t *testing.T) {
			n := keepNode(t, 5)
			n.deploy(releaseOne, site(t, "one"))
			n.deploy(releaseTwo, site(t, "two"))
			before := tree(t, n.siteDir())
			n.worker.set(tc.before, tc.after)
			n.web.on(nil, func(nginx.StaticActivation) error { return tc.reload })
			resp, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
			if tc.code != "" {
				require.NoError(t, err)
				assert.Equal(t, tc.code, resp.GetError().GetCode())
			} else {
				assert.Equal(t, codes.Internal, status.Code(err))
			}
			assert.Equal(t, before, tree(t, n.siteDir()), "links, files and revisions")
			n.worker.set(nil, nil)
			n.web.on(nil, nil)
			require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
			assert.Equal(t, "one", n.live())
			checkSite(t, n, "example.com")
		})
	}
}

// The undo cannot say how the site is, so nothing is taken away.
func TestActivateRevisionWhoseUndoFails(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	n.web.on(nil, func(nginx.StaticActivation) error { return nginx.ErrRulesRejected })
	n.worker.set(failOp(sitefs.OpSetLinks), nil)
	_, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	require.Error(t, err)
	assert.Empty(t, n.worker.requests(sitefs.OpDiscard))
	assert.Equal(t, "one", n.live())
	assert.Equal(t, []string{alice}, n.asked())
	n.worker.set(nil, nil)
	n.web.on(nil, nil)
	require.Nil(t, n.activate("example.com", releaseTwo, false).GetError())
	assertList(t, n, map[string]string{releaseTwo: "live", releaseOne: "previous"})
	checkSite(t, n, "example.com")
}

func TestDeployRefusedByNginxKeepsRevisions(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	before := tree(t, n.siteDir())
	n.web.on(nil, func(nginx.StaticActivation) error { return nginx.ErrRulesRejected })
	resp, err := n.client.Deploy(ctxOf(t), n.request(releaseThree, site(t, "three")))
	require.NoError(t, err)
	assert.Equal(t, "rules_rejected", resp.GetError().GetCode())
	assert.Equal(t, before, tree(t, n.siteDir()))
	assert.Empty(t, n.worker.requests(sitefs.OpDeleteRelease))
}

// Settling is for later: neither before nor after the switch does it stop a
// publish, and the next operation does it.
func TestDeploySucceedsWhenSettlingFails(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.worker.set(failOp(sitefs.OpSettle), nil)
	n.deploy(releaseTwo, site(t, "two"))
	n.deploy(releaseThree, site(t, "three"))
	assert.Equal(t, "three", n.live())
	require.Nil(t, n.activate("example.com", releaseOne, false).GetError(), "the restore settles by itself")
	assert.Equal(t, "one", n.live())
	n.worker.set(nil, nil)
	n.apply()
	require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
	assertList(t, n, map[string]string{releaseOne: "live", releaseThree: "previous", releaseTwo: "kept"})
	checkSite(t, n, "example.com")
}

func TestFreeQuotaReachesTheWorker(t *testing.T) {
	for name, tc := range map[string]struct {
		free    uint64
		limited bool
		err     error
		want    *uint64
	}{
		"limit":    {free: 7 << 20, limited: true, want: func() *uint64 { v := uint64(7 << 20); return &v }()},
		"too much": {free: 1<<64 - 1, limited: true, want: func() *uint64 { v := sitefs.MaxUsageBytes; return &v }()},
		"no limit": {free: 0},
		"unknown":  {limited: true, err: errors.New("no quota here")},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.keep(5)
			n.quotaFree = func(_ context.Context, user string) (uint64, bool, error) {
				assert.Equal(t, "alice", user)
				return tc.free, tc.limited, tc.err
			}
			n.restart()
			n.deploy(releaseOne, site(t, "one"))
			n.deploy(releaseTwo, site(t, "two"))
			require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
			for _, r := range n.worker.reqs {
				if r.Op == sitefs.OpExtract || r.Op == sitefs.OpRestore {
					assert.Equal(t, tc.want, r.QuotaFree, r.Op)
				} else {
					assert.Nil(t, r.QuotaFree, r.Op)
				}
			}
		})
	}
}

func (n *node) apply() *agentv1.RevisionsState {
	n.t.Helper()
	state, err := n.client.ApplyRevisions(ctxOf(n.t), &agentv1.ApplyRevisionsRequest{TenantId: alice})
	require.NoError(n.t, err)
	return state
}

func TestApplyRevisionsOff(t *testing.T) {
	setup := func(t *testing.T) *node {
		n := keepNode(t, 5)
		for _, domain := range []string{"example.com", second} {
			n.deployTo(domain, releaseOne, site(t, "one"))
			n.deployTo(domain, releaseTwo, site(t, "two"))
			n.deployTo(domain, releaseThree, site(t, "three"))
		}
		state, err := n.client.GetRevisions(ctxOf(t), &agentv1.GetRevisionsRequest{TenantId: alice})
		require.NoError(t, err)
		assert.True(t, state.GetSet())
		assert.EqualValues(t, 5, state.GetKeep())
		assert.EqualValues(t, 4, state.GetRevisions())
		assert.NotZero(t, state.GetBytes())
		assert.True(t, n.apply().GetSettled(), "nothing is left to do")
		n.keep(0)
		return n
	}
	off := func(t *testing.T, n *node) {
		t.Helper()
		state := n.apply()
		assert.True(t, state.GetSet())
		assert.Zero(t, state.GetKeep())
		assert.Zero(t, state.GetRevisions())
		assert.True(t, state.GetSettled())
		for _, domain := range []string{"example.com", second} {
			assert.Equal(t, "three", read(t, n.path(domain, "current", "index.html")))
			assert.NoDirExists(t, n.path(domain, "revisions"))
			checkSite(t, n, domain)
		}
	}
	t.Run("both", func(t *testing.T) { off(t, setup(t)) })
	t.Run("one fails", func(t *testing.T) {
		n := setup(t)
		n.worker.set(func(_ context.Context, r sitefs.Request) error {
			if r.Op == sitefs.OpSettle && r.Domain == "example.com" {
				return errors.New("the worker was killed")
			}
			return nil
		}, nil)
		state := n.apply()
		assert.False(t, state.GetSettled())
		assert.Zero(t, state.GetRevisions(), "the last step does not need the settling")
		n.worker.set(nil, nil)
		off(t, n)
	})
	t.Run("one is busy", func(t *testing.T) {
		n := setup(t)
		n.svc.linkWait = 20 * time.Millisecond
		unlock, err := n.svc.sites.Lock(ctxOf(t), "example.com")
		require.NoError(t, err)
		state := n.apply()
		assert.False(t, state.GetSettled())
		assert.EqualValues(t, 2, state.GetRevisions())
		assert.Empty(t, n.worker.requests(sitefs.OpPurge), "a deploy from before the setting may be at work")
		unlock()
		off(t, n)
	})
	t.Run("parked and suspended", func(t *testing.T) {
		n := setup(t)
		n.change(alice, func(a *agentv1.Tenant) {
			a.Status = "suspended"
			a.Domains = []*agentv1.Domain{static("example.com", "example.com", ""), static(second, "example.com", "")}
		})
		off(t, n)
	})
	// Its complete versions are all such a site has, its revisions are not.
	t.Run("no live version", func(t *testing.T) {
		n := setup(t)
		require.NoError(t, os.Remove(n.path(second, "current")))
		state := n.apply()
		assert.True(t, state.GetSettled())
		assert.Zero(t, state.GetRevisions())
		assert.EqualValues(t, len("two"), state.GetBytes(), "for open pages of the other site")
		assert.Equal(t, "three", read(t, n.path(second, "releases", releaseThree, "index.html")))
		assert.FileExists(t, n.path(second, ".history"))
		for _, name := range []string{"revisions", "assets", "previous"} {
			_, err := os.Lstat(n.path(second, name))
			assert.ErrorIs(t, err, fs.ErrNotExist, name)
		}
	})
	t.Run("unknown account", func(t *testing.T) {
		n := newNode(t)
		for id, code := range map[string]codes.Code{"": codes.InvalidArgument, "nobody": codes.NotFound} {
			_, err := n.client.ApplyRevisions(ctxOf(t), &agentv1.ApplyRevisionsRequest{TenantId: id})
			assert.Equal(t, code, status.Code(err))
			_, err = n.client.GetRevisions(ctxOf(t), &agentv1.GetRevisionsRequest{TenantId: id})
			assert.Equal(t, code, status.Code(err))
		}
	})
}

// GetRevisions must answer while a deploy or a pass has the account.
func TestGetRevisionsTakesNoLock(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err)
	defer unlock()
	before := tree(t, n.siteDir())
	state, err := n.client.GetRevisions(ctxOf(t), &agentv1.GetRevisionsRequest{TenantId: alice})
	require.NoError(t, err)
	assert.EqualValues(t, 1, state.GetRevisions())
	assert.False(t, state.GetSettled())
	assert.Equal(t, before, tree(t, n.siteDir()))
}

// mixedNode has two sites with a rollback on the release volume and the
// setting since then. Moving second.example fails for want of room.
func mixedNode(t *testing.T) *node {
	t.Helper()
	n := managedNode(t, 1<<20)
	for _, domain := range []string{"example.com", second} {
		n.deployTo(domain, releaseOne, site(t, "one"))
		n.deployTo(domain, releaseTwo, site(t, "two"))
		require.Equal(t, "one", read(t, n.path(domain, "previous", "index.html")))
	}
	n.keep(5)
	// The worker asks for its manifest folder first.
	require.NoError(t, os.WriteFile(n.path(second, "revisions"), nil, 0o644))
	return n
}

func (n *node) onVolume(domain, releaseID string) string {
	return filepath.Join(n.managedRoot, alice, "sites", domain, "releases", releaseID)
}

func TestMixedManagedAccount(t *testing.T) {
	n := mixedNode(t)
	// Reading moves nothing and finds each site where it is.
	assertList(t, n, map[string]string{releaseTwo: "live", releaseOne: "previous"})
	got, err := n.client.GetSite(ctxOf(t), &agentv1.GetSiteRequest{TenantId: alice, Domain: second})
	require.NoError(t, err)
	assert.Equal(t, releaseTwo, got.GetLive().GetId())
	assert.Empty(t, n.worker.requests(sitefs.OpAdopt))

	for _, domain := range []string{"example.com", second} {
		n.deployTo(domain, releaseThree, site(t, "three"))
		assert.Equal(t, "three", read(t, n.path(domain, "current", "index.html")))
		require.Nil(t, n.activate(domain, releaseTwo, false).GetError(), domain)
		assert.Equal(t, "two", read(t, n.path(domain, "current", "index.html")))
	}
	assertList(t, n, map[string]string{releaseTwo: "live", releaseThree: "previous", releaseOne: "kept"})
	assert.NoDirExists(t, filepath.Join(n.managedRoot, alice, "sites", "example.com"))
	checkSite(t, n, "example.com")
	assert.DirExists(t, n.onVolume(second, releaseThree), "it still has its rollback there")
	assert.NoDirExists(t, n.onVolume(second, releaseOne), "pruned as ever")
	for _, r := range n.worker.reqs {
		if r.Op == sitefs.OpExtract && r.Domain == second && r.ReleaseID == releaseThree {
			assert.EqualValues(t, 1<<20, r.LiveLimit, "the limit of the volume still counts")
		}
	}
	state := n.apply()
	assert.False(t, state.GetSettled(), "one site is still on the volume")
	assert.EqualValues(t, 2, state.GetRevisions())

	require.NoError(t, os.Remove(n.path(second, "revisions")))
	assert.True(t, n.apply().GetSettled())
	checkSite(t, n, second)
	require.Nil(t, n.activate(second, releaseThree, false).GetError())
	assert.Equal(t, "three", read(t, n.path(second, "current", "index.html")))
	assert.NoDirExists(t, filepath.Join(n.managedRoot, alice, "sites", second))
}

// A move stopped halfway does not stop a publish, goes on the old way and
// prunes nothing; it does stop going back.
func TestAdoptFailure(t *testing.T) {
	n := mixedNode(t)
	n.worker.set(failOp(sitefs.OpAdopt), nil)
	pruned := len(n.worker.requests(sitefs.OpPrune))
	_, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	assert.Equal(t, codes.Internal, status.Code(err))
	n.deploy(releaseThree, site(t, "three"))
	assert.Equal(t, "three", n.live())
	assert.Len(t, n.worker.requests(sitefs.OpPrune), pruned)
	assert.DirExists(t, n.onVolume("example.com", releaseOne))
	assert.False(t, n.apply().GetSettled())
	n.worker.set(nil, nil)
	n.apply()
	assertList(t, n, map[string]string{releaseThree: "live", releaseTwo: "previous"})
	checkSite(t, n, "example.com")
}

// A site that has nothing on the volume works in the home when settling it
// fails, although the account has a folder there: a publish goes on, going back
// stops, and nothing is pruned.
func TestAdoptFailureOfASiteInTheHome(t *testing.T) {
	n := mixedNode(t)
	n.deploy(releaseThree, site(t, "three"))
	require.NoDirExists(t, filepath.Join(n.managedRoot, alice, "sites", "example.com"))
	pruned := len(n.worker.requests(sitefs.OpPrune))
	n.worker.set(failOp(sitefs.OpAdopt), nil)
	_, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	assert.Equal(t, codes.Internal, status.Code(err))
	n.deploy(releaseFour, site(t, "four"))
	assert.Equal(t, "four", n.live())
	n.worker.set(nil, nil)
	assert.Len(t, n.worker.requests(sitefs.OpPrune), pruned)
	assertList(t, n, map[string]string{releaseFour: "live", releaseThree: "previous", releaseTwo: "kept", releaseOne: "kept"})
	require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
	assert.Equal(t, "one", n.live())
	checkSite(t, n, "example.com")
}

// The repeat of a deploy whose version the home has as a revision, while the
// site is on the volume, changes nothing.
func TestRepeatedManagedDeployKeepsTheRevision(t *testing.T) {
	n := mixedNode(t)
	n.deploy(releaseThree, site(t, "three"))
	require.NoError(t, os.MkdirAll(filepath.Join(n.managedRoot, alice, "sites", "example.com", "releases"), 0o755))
	manifest := n.path("example.com", "revisions", releaseOne+".manifest")
	want := read(t, manifest)
	objects := tree(t, n.path("example.com", "revisions", "objects"))
	n.worker.set(failOp(sitefs.OpAdopt), nil)
	n.web.on(nil, func(nginx.StaticActivation) error { return nginx.ErrRulesRejected })
	// One that is refused takes back only what it made.
	resp, err := n.client.Deploy(ctxOf(t), n.request(releaseFour, site(t, "four")))
	require.NoError(t, err)
	assert.Equal(t, "rules_rejected", resp.GetError().GetCode())
	assert.NoDirExists(t, n.onVolume("example.com", releaseFour))
	assert.Empty(t, n.worker.requests(sitefs.OpDeleteRelease))
	assert.NotEmpty(t, n.worker.requests(sitefs.OpDiscard))
	n.restart()
	resp, err = n.client.Deploy(ctxOf(t), n.request(releaseOne, site(t, "one")))
	require.NoError(t, err)
	require.Nil(t, resp.GetError())
	assert.Equal(t, releaseOne, resp.GetRelease().GetId())
	assert.False(t, resp.GetRelease().GetLive())
	assert.Equal(t, "three", n.live())
	assert.NoDirExists(t, n.onVolume("example.com", releaseOne))
	assert.Equal(t, want, read(t, manifest))
	assert.Equal(t, objects, tree(t, n.path("example.com", "revisions", "objects")))
}

// An account that got the setting before it published anything has no folder
// on the volume, and the worker cannot open one.
func TestNoFolderOnTheVolume(t *testing.T) {
	n := managedNode(t, 1<<20)
	require.NoError(t, os.Remove(filepath.Join(n.managedRoot, alice)))
	n.keep(5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
	assert.Empty(t, n.worker.requests(sitefs.OpAdopt))
	assert.True(t, n.apply().GetSettled())
	_, err := n.client.RemoveSite(ctxOf(t), &agentv1.RemoveSiteRequest{TenantId: alice, Domain: "example.com"})
	require.NoError(t, err)
	assert.NoDirExists(t, n.siteDir())
}

func TestRemoveSiteOnTheVolume(t *testing.T) {
	n := mixedNode(t)
	_, err := n.client.RemoveSite(ctxOf(t), &agentv1.RemoveSiteRequest{TenantId: alice, Domain: "example.com"})
	require.NoError(t, err)
	assert.Equal(t, []string{".", "managed"}, slices.Sorted(maps.Keys(tree(t, n.siteDir()))), "that link stays, as ever")
	assert.NoDirExists(t, filepath.Join(n.managedRoot, alice, "sites", "example.com"))
	assert.Empty(t, n.worker.requests(sitefs.OpAdopt))
}

func livePass(n *node, wanted string) (*nginx.LiveRelease, error) {
	keep := 5
	return n.svc.Releases().Live(ctxOf(n.t), &provisioner.TenantInfo{
		ID: alice, Username: "alice", HomeDir: n.home("alice"), UID: 1001, GID: 1001, Revisions: &keep,
	}, "example.com", wanted)
}

func TestPassRestoresWantedRevision(t *testing.T) {
	setup := func(t *testing.T) *node {
		n := keepNode(t, 5)
		n.deploy(releaseOne, site(t, "one"))
		n.deploy(releaseTwo, site(t, "two"))
		require.NoError(t, os.Remove(n.path("example.com", "current")))
		unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
		require.NoError(t, err)
		t.Cleanup(unlock) // the pass has it all along
		return n
	}
	t.Run("restored", func(t *testing.T) {
		n := setup(t)
		// Alone the revision needs all its files.
		for name, body := range map[string]string{"about.html": "about", "same.css": "same"} {
			require.Equal(t, body, read(t, n.path("example.com", "releases", releaseTwo, name)))
		}
		require.NoError(t, os.Symlink("releases/"+releaseTwo, n.path("example.com", "current")))
		got, err := livePass(n, releaseOne)
		require.NoError(t, err)
		assert.Equal(t, releaseTwo, got.ID, "the live one, whatever is wanted")
	})
	t.Run("a revision with all its files", func(t *testing.T) {
		n := keepNode(t, 5)
		n.deploy(releaseOne, zipOf(t, map[string]string{"index.html": "one", "one.css": "1"}))
		n.deploy(releaseTwo, zipOf(t, map[string]string{"index.html": "two", "about.html": "a"}))
		require.NoError(t, os.Remove(n.path("example.com", "current")))
		unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
		require.NoError(t, err)
		defer unlock()
		got, err := livePass(n, releaseOne)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, releaseOne, got.ID)
		assert.Equal(t, 1, got.HTMLFiles)
		assert.Equal(t, "one", n.live())
		assert.Equal(t, "1", read(t, n.path("example.com", "current", "one.css")))
		checkSite(t, n, "example.com")
	})
	t.Run("one that lacks files", func(t *testing.T) {
		n := setup(t)
		got, err := livePass(n, releaseOne)
		require.NoError(t, err)
		assert.Nil(t, got, "nobody is there to accept it")
		assert.Empty(t, n.live())
	})
	t.Run("the version that was live", func(t *testing.T) {
		n := setup(t)
		got, err := livePass(n, releaseTwo)
		require.NoError(t, err)
		assert.Equal(t, releaseTwo, got.ID)
		checkSite(t, n, "example.com")
	})
	t.Run("one that is not kept", func(t *testing.T) {
		n := setup(t)
		got, err := livePass(n, releaseThree)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
}

// A site still on the volume is recovered there before the pass reads it.
func TestPassReadsTheVolume(t *testing.T) {
	n := mixedNode(t)
	got, err := livePass(n, "")
	require.NoError(t, err)
	assert.Equal(t, releaseTwo, got.ID)
	assert.Empty(t, n.worker.requests(sitefs.OpAdopt))
	recovered := n.worker.requests(sitefs.OpRecover)
	assert.NotEmpty(t, recovered[len(recovered)-1].Keep, "this read had the setting")
}

func TestHourlyRoundSettles(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.worker.set(failOp(sitefs.OpSettle), nil)
	n.deploy(releaseTwo, site(t, "two"))
	n.worker.set(nil, nil)
	n.change(alice, func(a *agentv1.Tenant) {
		a.Status = "suspended"
		a.Domains[0] = static("example.com", second, "")
	})

	// A pass or a deploy has the account: the next round comes.
	unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err)
	n.svc.pruneAll(ctxOf(t))
	assert.DirExists(t, n.path("example.com", "releases", releaseOne))
	unlock()
	n.svc.pruneAll(ctxOf(t))
	checkSite(t, n, "example.com")
	assert.NoDirExists(t, n.path("example.com", "releases", releaseOne))
	assert.FileExists(t, n.path("example.com", "revisions", releaseOne+".manifest"))
	assert.Empty(t, n.worker.requests(sitefs.OpPrune))
}

// The round reads each setting when it gets there: an old one of 0 would cost
// the account its revisions.
func TestHourlyRoundTakesTheNewestSetting(t *testing.T) {
	n := keepNode(t, 5)
	n.deployTo(second, releaseOne, site(t, "one"))
	n.deployTo(second, releaseTwo, site(t, "two"))
	n.keep(0)
	n.change(alice, func(a *agentv1.Tenant) {
		a.Domains = []*agentv1.Domain{static("example.com", "example.com", ""), static(second, second, "")}
	})
	var once sync.Once
	n.worker.set(func(_ context.Context, r sitefs.Request) error {
		if r.Domain == "example.com" {
			once.Do(func() { n.keep(5) })
		}
		return nil
	}, nil)
	n.svc.pruneAll(ctxOf(t))
	assert.FileExists(t, n.path(second, "revisions", releaseOne+".manifest"))
}

func TestDeleteRevision(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	n.deploy(releaseThree, site(t, "three"))
	remove := func(id string) *agentv1.DeleteSiteReleaseResponse {
		resp, err := n.client.DeleteRelease(ctxOf(t), &agentv1.DeleteSiteReleaseRequest{TenantId: alice, Domain: "example.com", ReleaseId: id})
		require.NoError(t, err)
		return resp
	}
	assert.Equal(t, "release_live", remove(releaseThree).GetError().GetCode())
	require.Nil(t, remove(releaseTwo).GetError())
	assertList(t, n, map[string]string{releaseThree: "live", releaseOne: "previous"})
	require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
	assert.Equal(t, "one", read(t, n.path("example.com", "current", "one.css")))
	checkSite(t, n, "example.com")

	// What the customer has to repair is told, not hidden.
	require.NoError(t, os.RemoveAll(n.path("example.com", "assets")))
	require.NoError(t, os.WriteFile(n.path("example.com", "assets"), nil, 0o644))
	n.worker.set(failOp(sitefs.OpSettle), nil)
	n.deploy("7b1f0000-1b2c-4d3e-8f4a-5b6c7d8e9f00", site(t, "four"))
	n.worker.set(nil, nil)
	resp := remove(releaseOne)
	assert.Equal(t, "path_conflict", resp.GetError().GetCode())
	assert.Contains(t, resp.GetError().GetMessage(), "assets")
}

// What the worker went on without names files of the customer, so only the log
// has it.
func TestNotesGoToTheLog(t *testing.T) {
	out := logged(t, func(n *node) {
		n.keep(1)
		n.deploy(releaseOne, site(t, "one"))
		n.deploy(releaseTwo, site(t, "two"))
		n.deploy(releaseThree, site(t, "three"))
		require.NoError(t, os.RemoveAll(n.path("example.com", "assets")))
		require.NoError(t, os.WriteFile(n.path("example.com", "assets"), nil, 0o644))
		assertList(t, n, map[string]string{releaseThree: "live", releaseTwo: "previous"})
		list, err := n.client.ListReleases(ctxOf(t), &agentv1.ListSiteReleasesRequest{TenantId: alice, Domain: "example.com"})
		require.NoError(t, err)
		for _, answer := range []string{list.String(), n.deploy(releaseFour, site(t, "four")).String(), n.apply().String()} {
			assert.NotContains(t, answer, "assets")
			assert.NotContains(t, answer, "sites/")
		}
	})
	assert.Contains(t, out, "revisions removed")
	assert.Contains(t, out, "count=1")
	assert.Contains(t, out, "went on without")
	assert.Contains(t, out, "sites/example.com/assets")
}

// blocksUsed is what the quota counts of a folder.
func blocksUsed(t *testing.T, dir string) uint64 {
	t.Helper()
	seen := map[uint64]bool{}
	var used uint64
	require.NoError(t, filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		if st := info.Sys().(*syscall.Stat_t); !seen[st.Ino] {
			seen[st.Ino] = true
			used += uint64(st.Blocks) * 512
		}
		return nil
	}))
	return used
}

// Making room for one site takes revisions of the other, so their deploys take
// turns.
func TestSitesOfOneAccountDoNotRace(t *testing.T) {
	n := newNode(t)
	n.keep(5)
	n.quotaFree = func(context.Context, string) (uint64, bool, error) {
		// Room for both live sites, a new version and a few revisions.
		const limit = 8 << 20
		return limit - min(blocksUsed(t, n.home("alice")), limit), true, nil
	}
	n.restart()
	domains := []string{"example.com", second}
	var working sync.Mutex
	n.worker.set(func(_ context.Context, r sitefs.Request) error {
		if !working.TryLock() {
			return fmt.Errorf("%s of %s runs beside another operation of the account", r.Op, r.Domain)
		}
		return nil
	}, func(context.Context, sitefs.Request) error {
		working.Unlock()
		return nil
	})
	id := func(i int) string { return fmt.Sprintf("%08x-0000-4000-8000-00000000abcd", i+1) }
	var requests [2][]*agentv1.DeploySiteRequest
	for i := range 5 {
		for d, domain := range domains {
			archive := zipOf(t, map[string]string{
				"index.html": id(i), "about.html": "a", "same.css": strings.Repeat("s", 8192),
				"big.css": strings.Repeat(fmt.Sprint(i), 1<<20),
			})
			if i > 0 {
				// Only of an incremental upload is it known beforehand what it
				// takes, so there the free quota alone makes room.
				archive = append([]byte("PHD1"+id(10*d+i-1)), archive...)
			}
			req := n.request(id(10*d+i), archive)
			req.Domain = domain
			requests[d] = append(requests[d], req)
		}
	}
	var wg sync.WaitGroup
	for d := range domains {
		wg.Go(func() {
			for _, req := range requests[d] {
				resp, err := n.client.Deploy(ctxOf(t), req)
				if assert.NoError(t, err) {
					assert.Nil(t, resp.GetError())
				}
			}
		})
	}
	wg.Wait()
	n.worker.set(nil, nil)
	left := len(n.list("example.com")) + len(n.list(second))
	assert.Less(t, left, 10, "room was made")
	assert.Greater(t, left, 2, "but not more than needed")
	for d, domain := range domains {
		checkSite(t, n, domain)
		assert.Equal(t, id(4), read(t, n.path(domain, "current", "index.html")))
		list := n.list(domain)
		slices.SortFunc(list, func(a, b *agentv1.SiteRelease) int { return strings.Compare(a.GetId(), b.GetId()) })
		assert.Equal(t, id(10*d+4), list[len(list)-1].GetId())
		for _, r := range list {
			require.False(t, r.GetIncomplete())
			// Each one kept comes back whole.
			require.Nil(t, n.activate(domain, r.GetId(), false).GetError())
		}
		checkSite(t, n, domain)
	}
}

// The panel's routing choice is read at the switch, as without revisions.
func TestActivateRevisionTakesTheMode(t *testing.T) {
	n := keepNode(t, 5)
	n.deploy(releaseOne, site(t, "one"))
	n.deploy(releaseTwo, site(t, "two"))
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "on") })
	require.Nil(t, n.activate("example.com", releaseOne, false).GetError())
	assert.Equal(t, siteconfig.ModeOn, n.web.mode("example.com"))
}
