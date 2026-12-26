package sites

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

func TestDeployListAndGoBack(t *testing.T) {
	n := newNode(t)
	first := page(t, "one")

	// Two streams: the second continues the slot of the first.
	cut := len(first) / 2
	up, err := n.send(alice, "", 0, 0, first[:cut])
	require.NoError(t, err)
	require.NotEmpty(t, up.GetStagingId())
	st, err := n.client.GetUploadStatus(ctxOf(t), &agentv1.GetSiteUploadStatusRequest{TenantId: alice, StagingId: up.GetStagingId()})
	require.NoError(t, err)
	assert.True(t, st.GetFound())
	assert.Equal(t, uint64(cut), st.GetBytes())
	up, err = n.send(alice, up.GetStagingId(), uint64(cut), 0, first[cut:])
	require.NoError(t, err)
	assert.Equal(t, uint64(len(first)), up.GetBytesWritten())

	got, err := n.client.Deploy(ctxOf(t), &agentv1.DeploySiteRequest{
		TenantId: alice, Domain: "example.com", ReleaseId: releaseOne, StagingId: up.GetStagingId(), Sha256: sum(first),
	})
	require.NoError(t, err)
	require.Nil(t, got.GetError())
	assert.Equal(t, releaseOne, got.GetRelease().GetId())
	assert.Equal(t, uint32(2), got.GetRelease().GetFiles())
	assert.Equal(t, uint64(len("one")+len("about")), got.GetRelease().GetBytes())
	assert.True(t, got.GetRelease().GetLive())
	assert.WithinDuration(t, time.Now(), got.GetRelease().GetCreatedAt().AsTime(), time.Minute)
	assert.Equal(t, "one", n.live())
	assert.False(t, n.slotFound(alice, up.GetStagingId()), "a finished deploy gives its slot back")

	n.deploy(releaseTwo, page(t, "two"))
	assert.Equal(t, "two", n.live())
	assertList(t, n, map[string]string{releaseTwo: "live", releaseOne: "previous"})

	back, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	require.NoError(t, err)
	require.Nil(t, back.GetError())
	assert.Equal(t, releaseOne, back.GetRelease().GetId())
	assert.True(t, back.GetRelease().GetLive())
	assert.False(t, back.GetRelease().GetPrevious())
	assert.Equal(t, "one", n.live())
	assertList(t, n, map[string]string{releaseOne: "live", releaseTwo: "previous"})
}

func assertList(t *testing.T, n *node, want map[string]string) {
	t.Helper()
	resp, err := n.client.ListReleases(ctxOf(t), &agentv1.ListSiteReleasesRequest{TenantId: alice, Domain: "example.com"})
	require.NoError(t, err)
	got := map[string]string{}
	for _, r := range resp.GetReleases() {
		mark := "kept"
		switch {
		case r.GetLive():
			mark = "live"
		case r.GetPrevious():
			mark = "previous"
		}
		got[r.GetId()] = mark
	}
	assert.Equal(t, want, got)
}

func TestDeployNotices(t *testing.T) {
	archive := zipOf(t, map[string]string{"index.html": "app", "_redirects": "/a /b", ".env": "x"})
	n := newNode(t)
	resp := n.deploy(releaseOne, archive)
	assert.Equal(t, uint32(2), resp.GetSkipped())
	require.Len(t, resp.GetNotices(), 2)
	assert.Contains(t, resp.GetNotices()[0], "_redirects")
	assert.Contains(t, resp.GetNotices()[1], "index.html")

	back, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	require.NoError(t, err)
	require.Len(t, back.GetNotices(), 1, "going back to a version says it too")

	t.Run("not when the choice is made", func(t *testing.T) {
		for name, tt := range map[string]struct {
			mode    string
			content map[string]string
		}{
			"panel on":   {mode: "on", content: map[string]string{"index.html": "app"}},
			"panel off":  {mode: "off", content: map[string]string{"index.html": "app"}},
			"file":       {mode: "auto", content: map[string]string{"index.html": "app", "pidgin.toml": "spa = true\n"}},
			"more pages": {mode: "auto", content: map[string]string{"index.html": "app", "b.html": "b"}},
		} {
			t.Run(name, func(t *testing.T) {
				n := newNode(t)
				n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", tt.mode) })
				assert.Empty(t, n.deploy(releaseOne, zipOf(t, tt.content)).GetNotices())
			})
		}
	})
}

func TestDeployTakesTheModeFromTheDesiredState(t *testing.T) {
	for _, tt := range []struct {
		name   string
		domain *agentv1.Domain
		want   siteconfig.Mode
	}{
		{"not static yet", domain("example.com"), siteconfig.ModeAuto},
		{"empty", static("example.com", "example.com", ""), siteconfig.ModeAuto},
		{"auto", static("example.com", "example.com", "auto"), siteconfig.ModeAuto},
		{"on", static("example.com", "example.com", "on"), siteconfig.ModeOn},
		{"off", static("example.com", "example.com", "off"), siteconfig.ModeOff},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newNode(t)
			n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = tt.domain })
			n.deploy(releaseOne, page(t, "one"))
			require.Len(t, n.web.calls, 1)
			call := n.web.calls[0]
			assert.Equal(t, tt.want, call.Mode)
			assert.Equal(t, "alice", call.Tenant)
			assert.Equal(t, "example.com", call.Site)
			assert.Equal(t, releaseOne, call.Live.ID)
			assert.Equal(t, 2, call.Live.HTMLFiles)
		})
	}
}

// A pass records the choice it brings before the desired state that holds it
// is stored. A deploy in between reads the old one, and its activation
// outranks the pass.
func TestDeployDuringAPassWithANewerMode(t *testing.T) {
	n := newNode(t)
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "auto") })
	n.mu.Lock()
	n.onPass = func(tenantID string) {
		ds, err := orchestrator.LoadDesiredState(n.store)
		if err == nil {
			n.web.setMode("example.com", siteconfig.Mode(ds.GetTenants()[0].GetDomains()[0].GetStaticSite().GetSpaMode()))
		}
	}
	n.mu.Unlock()

	unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err)
	n.web.setMode("example.com", siteconfig.ModeOn)

	n.deploy(releaseOne, page(t, "one"))
	assert.Equal(t, siteconfig.ModeAuto, n.web.mode("example.com"), "the deploy does not wait for the pass")
	assert.Empty(t, n.asked())

	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "on") })
	unlock()
	require.Eventually(t, func() bool { return n.web.mode("example.com") == siteconfig.ModeOn }, 10*time.Second, 5*time.Millisecond)
	assert.Equal(t, []string{alice}, n.asked())
}

func TestDeployAgain(t *testing.T) {
	archive := zipOf(t, map[string]string{"index.html": "one", ".hidden": "x"})

	t.Run("the same answer once the slot is gone", func(t *testing.T) {
		n := newNode(t)
		req := n.request(releaseOne, archive)
		first, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Len(t, first.GetNotices(), 1)
		again, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		assert.Equal(t, first.String(), again.String())
		assert.Len(t, n.worker.requests(sitefs.OpExtract), 1)
		assert.Len(t, n.web.calls, 1)
	})

	t.Run("after a restart the counts come from disk", func(t *testing.T) {
		n := newNode(t)
		req := n.request(releaseOne, archive)
		first, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		n.restart()
		again, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Nil(t, again.GetError())
		assert.Equal(t, first.GetRelease().String(), again.GetRelease().String())
		assert.Zero(t, again.GetSkipped())
		assert.Empty(t, again.GetNotices())
	})

	t.Run("a version put live since stays live", func(t *testing.T) {
		for _, restart := range []bool{false, true} {
			n := newNode(t)
			req := n.request(releaseOne, archive)
			_, err := n.client.Deploy(ctxOf(t), req)
			require.NoError(t, err)
			n.deploy(releaseTwo, page(t, "two"))
			if restart {
				n.restart()
			}
			again, err := n.client.Deploy(ctxOf(t), req)
			require.NoError(t, err)
			require.Nil(t, again.GetError())
			assert.Equal(t, releaseOne, again.GetRelease().GetId())
			assert.False(t, again.GetRelease().GetLive())
			assert.Equal(t, "two", n.live(), "restart: %v", restart)
		}
	})

	// Two deploys since: it is not previous any more either.
	t.Run("a version two deploys old does not come back", func(t *testing.T) {
		n := newNode(t)
		req := n.request(releaseOne, archive)
		_, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		n.deploy(releaseTwo, page(t, "two"))
		n.deploy(releaseThree, page(t, "three"))
		n.restart()
		again, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		assert.Equal(t, "upload_lost", again.GetError().GetCode())
		assert.False(t, n.kept(releaseOne))
		assert.Equal(t, "three", n.live())
		assertLinks(t, n, releaseThree, releaseTwo)
	})

	// The customer went back to an older version since.
	t.Run("a version that was left does not come back", func(t *testing.T) {
		n := newNode(t)
		n.deploy(releaseTwo, page(t, "two"))
		req := n.request(releaseOne, archive)
		_, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		_, err = n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseTwo})
		require.NoError(t, err)
		n.restart()
		again, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Nil(t, again.GetError())
		assert.False(t, again.GetRelease().GetLive())
		assertLinks(t, n, releaseTwo, releaseOne)
	})

	t.Run("an agent killed before the switch", func(t *testing.T) {
		n := newNode(t)
		n.deploy(releaseTwo, page(t, "two"))
		req := n.request(releaseOne, archive)
		n.extracted(releaseOne, archive)
		n.restart()

		got, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Nil(t, got.GetError())
		assert.True(t, got.GetRelease().GetLive())
		assert.Empty(t, got.GetNotices())
		assert.Equal(t, "one", n.live())
	})

	t.Run("a version deleted since is not reported as deployed", func(t *testing.T) {
		n := newNode(t)
		req := n.request(releaseOne, archive)
		_, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		n.deploy(releaseTwo, page(t, "two"))
		_, err = n.client.DeleteRelease(ctxOf(t), &agentv1.DeleteSiteReleaseRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
		require.NoError(t, err)
		again, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		assert.Equal(t, "upload_lost", again.GetError().GetCode())
	})

	t.Run("nor one removed over SFTP", func(t *testing.T) {
		n := newNode(t)
		req := n.request(releaseOne, archive)
		_, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		n.deploy(releaseTwo, page(t, "two"))
		require.NoError(t, os.RemoveAll(filepath.Join(n.siteDir(), "releases", releaseOne)))
		again, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		assert.Equal(t, "upload_lost", again.GetError().GetCode())
	})

	t.Run("results are kept for two hours", func(t *testing.T) {
		n := newNode(t)
		req := n.request(releaseOne, zipOf(t, map[string]string{"readme.txt": "x"}))
		now := time.Now()
		n.svc.results.now = func() time.Time { return now }
		got, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Equal(t, "missing_index", got.GetError().GetCode())
		now = now.Add(2*time.Hour - time.Second)
		got, err = n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Equal(t, "missing_index", got.GetError().GetCode())
		now = now.Add(2 * time.Second)
		got, err = n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Equal(t, "upload_lost", got.GetError().GetCode())
	})
}

func writeTemp(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "archive")
	require.NoError(t, os.WriteFile(p, b, 0o600))
	return p
}

func TestDeployMistakesEndTheDeploy(t *testing.T) {
	rejected := func(context.Context, nginx.StaticActivation) error {
		return fmt.Errorf("%w: nginx: [emerg] in /etc/nginx/secret.conf:3", nginx.ErrRulesRejected)
	}
	for _, tt := range []struct {
		name    string
		archive []byte
		edit    func(*agentv1.DeploySiteRequest)
		arrange func(*testing.T, *node)
		code    string
		line    uint32
	}{
		{name: "no index", archive: zipOf(t, map[string]string{"a.txt": "a"}), code: "missing_index"},
		{name: "not an archive", archive: []byte("just some text, long enough"), code: "bad_archive"},
		{name: "other bytes", archive: page(t, "one"), edit: func(r *agentv1.DeploySiteRequest) { r.Sha256 = sum([]byte("other")) }, code: "checksum_mismatch"},
		{name: "too many entries", archive: page(t, "one"), edit: func(r *agentv1.DeploySiteRequest) { r.MaxEntries = 1 }, code: "limit_exceeded"},
		{name: "too large", archive: page(t, "one"), edit: func(r *agentv1.DeploySiteRequest) { r.MaxExtractedBytes = 2 }, code: "limit_exceeded"},
		{name: "bad settings", archive: zipOf(t, map[string]string{"index.html": "x", "pidgin.toml": "spa = true\nnope = 1\n"}), code: "config_invalid", line: 2},
		{name: "rules nginx refuses", archive: page(t, "one"), arrange: func(_ *testing.T, n *node) { n.web.on(rejected, nil) }, code: "rules_rejected"},
		{name: "settings the renderer refuses", archive: page(t, "one"), arrange: func(_ *testing.T, n *node) {
			n.web.on(func(context.Context, nginx.StaticActivation) error {
				return fmt.Errorf("invalid settings: %w", &siteconfig.Error{Line: 7, Message: "to is too long."})
			}, nil)
		}, code: "config_invalid", line: 7},
		{name: "a site of another account", archive: page(t, "one"), arrange: func(_ *testing.T, n *node) {
			n.web.on(func(context.Context, nginx.StaticActivation) error { return nginx.ErrSiteOfOtherAccount }, nil)
		}, code: "path_conflict"},
		{name: "a file in place of the folder", archive: page(t, "one"), arrange: func(t *testing.T, n *node) {
			require.NoError(t, os.WriteFile(filepath.Join(n.home("alice"), "sites"), nil, 0o600))
		}, code: "path_conflict"},
		{name: "a folder in place of the link", archive: page(t, "one"), arrange: func(t *testing.T, n *node) {
			require.NoError(t, os.MkdirAll(filepath.Join(n.siteDir(), "current"), 0o755))
		}, code: "path_conflict"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newNode(t)
			req := n.request(releaseOne, tt.archive)
			if tt.edit != nil {
				tt.edit(req)
			}
			if tt.arrange != nil {
				tt.arrange(t, n)
			}
			got, err := n.client.Deploy(ctxOf(t), req)
			require.NoError(t, err)
			require.NotNil(t, got.GetError())
			assert.Equal(t, tt.code, got.GetError().GetCode())
			assert.Equal(t, tt.line, got.GetError().GetLine())
			assert.NotEmpty(t, got.GetError().GetMessage())
			assert.NotContains(t, got.GetError().GetMessage(), "secret.conf")
			assert.Nil(t, got.GetRelease())
			assert.False(t, n.slotFound(alice, req.GetStagingId()), "the slot is given back")
			if tt.code != "path_conflict" || tt.name == "a site of another account" {
				assert.False(t, n.kept(releaseOne), "nothing of the version stays")
			}

			again, err := n.client.Deploy(ctxOf(t), req)
			require.NoError(t, err)
			assert.Equal(t, got.String(), again.String(), "a repeated call gets the same mistake")
		})
	}
}

func TestDeployWithoutItsUpload(t *testing.T) {
	n := newNode(t)
	for _, id := range []string{"", "0123456789abcdef0123456789abcdef", "../../etc"} {
		got, err := n.client.Deploy(ctxOf(t), &agentv1.DeploySiteRequest{
			TenantId: alice, Domain: "example.com", ReleaseId: releaseOne, StagingId: id, Sha256: sum(nil),
		})
		require.NoError(t, err)
		assert.Equal(t, "upload_lost", got.GetError().GetCode())
	}
}

func TestDeployFailuresKeepTheUpload(t *testing.T) {
	boom := errors.New("nginx reload: exit 1: /etc/nginx/secret.conf")
	for _, tt := range []struct {
		name          string
		before, after func(context.Context, sitefs.Request) error
		activate      func(context.Context, nginx.StaticActivation) error
		reload        func(nginx.StaticActivation) error
		code          codes.Code
	}{
		{name: "extraction", before: failOp(sitefs.OpExtract), code: codes.Internal},
		{name: "extraction whose answer is lost", after: failOp(sitefs.OpExtract), code: codes.Internal},
		{name: "extraction that did not finish", after: func(_ context.Context, r sitefs.Request) error {
			if r.Op == sitefs.OpExtract {
				return errUnfinished
			}
			return nil
		}, code: codes.Internal},
		{name: "inspection", before: func(_ context.Context, r sitefs.Request) error {
			if r.Op == sitefs.OpList {
				return errors.New("killed")
			}
			return nil
		}, code: codes.Internal},
		{name: "switch", before: failOp(sitefs.OpActivate), code: codes.Internal},
		{name: "switch whose answer is lost", after: failOp(sitefs.OpActivate), code: codes.Internal},
		{name: "reload", reload: func(nginx.StaticActivation) error { return boom }, code: codes.Internal},
		{name: "superseded", activate: func(context.Context, nginx.StaticActivation) error { return nginx.ErrActivationSuperseded }, code: codes.Aborted},
		{name: "paused", activate: func(context.Context, nginx.StaticActivation) error { return nginx.ErrSwitchesPaused }, code: codes.Unavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newNode(t)
			n.deploy(releaseThree, page(t, "three"))
			n.deploy(releaseTwo, page(t, "two"))
			req := n.request(releaseOne, page(t, "one"))
			n.worker.set(tt.before, tt.after)
			n.web.on(tt.activate, tt.reload)

			_, err := n.client.Deploy(ctxOf(t), req)
			require.Equal(t, tt.code, status.Code(err), "%v", err)
			assert.NotContains(t, err.Error(), "secret.conf")
			if tt.name == "paused" {
				assert.Contains(t, err.Error(), "try again later")
				assert.Empty(t, n.asked(), "nothing was tried, so nothing is to settle")
			}
			assert.True(t, n.slotFound(alice, req.GetStagingId()))
			assert.Equal(t, "two", n.live())
			n.worker.set(nil, nil)
			// Without the answer nobody knows that the version is this call's.
			unknown := tt.name == "extraction whose answer is lost" || tt.name == "extraction that did not finish"
			// Nothing was wrong with the version of a paused account.
			assert.Equal(t, unknown || tt.name == "paused", n.kept(releaseOne))

			n.web.on(nil, nil)
			assertLinks(t, n, releaseTwo, releaseThree)
			got, err := n.client.Deploy(ctxOf(t), req)
			require.NoError(t, err)
			require.Nil(t, got.GetError())
			assert.Equal(t, "one", n.live())
			assert.False(t, n.slotFound(alice, req.GetStagingId()))
		})
	}
}

// While an account's switches are paused, every call again would write and
// delete a whole version, right before the switch that has to be quick.
func TestDeployOfAPausedAccountUnpacksOnce(t *testing.T) {
	paused := func(context.Context, nginx.StaticActivation) error { return nginx.ErrSwitchesPaused }
	setup := func(t *testing.T) (*node, *agentv1.DeploySiteRequest) {
		t.Helper()
		n := newNode(t)
		n.deploy(releaseTwo, page(t, "two"))
		extractions := len(n.worker.requests(sitefs.OpExtract))
		req := n.request(releaseOne, page(t, "one"))
		n.web.on(paused, nil)
		for range 3 {
			_, err := n.client.Deploy(ctxOf(t), req)
			require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		}
		assert.Len(t, n.worker.requests(sitefs.OpExtract), extractions+1)
		assert.Empty(t, n.worker.requests(sitefs.OpDeleteRelease))
		assert.Equal(t, "two", n.live())
		return n, req
	}

	versions := func(t *testing.T, n *node) int {
		t.Helper()
		entries, err := os.ReadDir(filepath.Join(n.siteDir(), "releases"))
		require.NoError(t, err)
		return len(slices.DeleteFunc(entries, func(e os.DirEntry) bool { return !e.IsDir() }))
	}

	t.Run("and goes on from that version", func(t *testing.T) {
		n, req := setup(t)
		extractions := len(n.worker.requests(sitefs.OpExtract))
		n.web.on(nil, nil)
		got, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Nil(t, got.GetError())
		assert.True(t, got.GetRelease().GetLive())
		assert.Equal(t, "one", n.live())
		assert.Len(t, n.worker.requests(sitefs.OpExtract), extractions)
		assert.False(t, n.slotFound(alice, req.GetStagingId()))
	})

	t.Run("and the hourly prune counts such versions", func(t *testing.T) {
		n, _ := setup(t)
		n.change(alice, func(a *agentv1.Tenant) { a.Domains = []*agentv1.Domain{static("example.com", "example.com", "")} })
		for i := range sitefs.KeepOthers + 2 {
			req := n.request(fmt.Sprintf("%08x-0000-4000-8000-000000000000", i+1), page(t, "never live"))
			_, err := n.client.Deploy(ctxOf(t), req)
			require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		}
		n.svc.pruneAll(ctxOf(t))
		assert.Equal(t, sitefs.KeepOthers+1, versions(t, n))
		assert.Equal(t, "two", n.live())
		assert.False(t, n.kept(releaseOne), "the oldest goes first")
	})

	t.Run("and the version goes like any other when nobody calls again", func(t *testing.T) {
		n, _ := setup(t)
		n.web.on(nil, nil)
		require.True(t, n.kept(releaseOne))
		for i := range sitefs.KeepOthers + 1 {
			n.deploy(fmt.Sprintf("%08x-0000-4000-8000-000000000000", i+1), page(t, "later"))
			assert.LessOrEqual(t, versions(t, n), sitefs.KeepOthers+1, "it counts among the kept versions")
		}
		assert.False(t, n.kept(releaseOne))
	})
}

func assertLinks(t *testing.T, n *node, current, previous string) {
	t.Helper()
	for name, id := range map[string]string{"current": current, "previous": previous} {
		target, err := os.Readlink(filepath.Join(n.siteDir(), name))
		if id == "" {
			require.ErrorIs(t, err, os.ErrNotExist)
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, "releases/"+id, target, name)
	}
}

// When the links cannot be put back, current leads to the new version, so
// its folder must stay, and a pass is asked to settle the site.
func TestDeployWhoseUndoFails(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseTwo, page(t, "two"))
	req := n.request(releaseOne, page(t, "one"))
	n.worker.set(failOp(sitefs.OpSetLinks), nil)
	n.web.on(nil, func(nginx.StaticActivation) error { return errors.New("nginx reload failed") })

	_, err := n.client.Deploy(ctxOf(t), req)
	require.Equal(t, codes.Internal, status.Code(err))
	assert.Equal(t, "one", n.live())
	assert.Empty(t, n.worker.requests(sitefs.OpDeleteRelease))
	assert.Equal(t, []string{alice}, n.asked())

	n.worker.set(nil, nil)
	n.web.on(nil, nil)
	got, err := n.client.Deploy(ctxOf(t), req)
	require.NoError(t, err)
	require.Nil(t, got.GetError())
	assert.True(t, got.GetRelease().GetLive())
	assert.Len(t, n.web.calls, 3, "the rules are settled too, not only the links")
}

// Refused rules end a deploy, but not while current leads to the version.
func TestDeployWhoseRulesAreRefusedAndUndoFails(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseTwo, page(t, "two"))
	req := n.request(releaseOne, page(t, "one"))
	n.worker.set(failOp(sitefs.OpSetLinks), nil)
	n.web.on(nil, func(nginx.StaticActivation) error { return nginx.ErrRulesRejected })

	_, err := n.client.Deploy(ctxOf(t), req)
	require.Equal(t, codes.Internal, status.Code(err))
	assert.True(t, n.kept(releaseOne))
	assert.True(t, n.slotFound(alice, req.GetStagingId()))
	assert.Equal(t, []string{alice}, n.asked())
}

// An undo refused by what stands in the home is the node's failure, not a
// mistake that ends the deploy.
func TestDeployWhoseUndoIsRefused(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseTwo, page(t, "two"))
	req := n.request(releaseOne, page(t, "one"))
	n.web.on(nil, func(nginx.StaticActivation) error {
		require.NoError(t, os.RemoveAll(filepath.Join(n.siteDir(), "releases", releaseTwo)))
		return errors.New("nginx reload failed")
	})
	_, err := n.client.Deploy(ctxOf(t), req)
	require.Equal(t, codes.Internal, status.Code(err))
	assert.True(t, n.kept(releaseOne))
}

// A version that was there before the call is not the call's to remove.
func TestDeployKeepsAVersionItFound(t *testing.T) {
	n := newNode(t)
	archive := page(t, "one")
	n.deploy(releaseTwo, page(t, "two"))
	n.extracted(releaseOne, archive)
	n.restart()
	n.web.on(func(context.Context, nginx.StaticActivation) error { return nginx.ErrRulesRejected }, nil)
	got, err := n.client.Deploy(ctxOf(t), &agentv1.DeploySiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne, Sha256: sum(archive)})
	require.NoError(t, err)
	assert.Equal(t, "rules_rejected", got.GetError().GetCode())
	assert.True(t, n.kept(releaseOne))
}

func TestUploadsOfAnotherAccount(t *testing.T) {
	n := newNode(t)
	archive := page(t, "bob's")
	id := n.upload(bob, archive)

	_, err := n.client.Deploy(ctxOf(t), &agentv1.DeploySiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne, StagingId: id, Sha256: sum(archive)})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = n.client.GetUploadStatus(ctxOf(t), &agentv1.GetSiteUploadStatusRequest{TenantId: alice, StagingId: id})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = n.send(alice, id, 0, 0, archive)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// Nor does a deploy that needs no upload touch it.
	n.deploy(releaseOne, page(t, "one"))
	_, err = n.client.Deploy(ctxOf(t), &agentv1.DeploySiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne, StagingId: id, Sha256: sum(archive)})
	require.NoError(t, err)
	assert.True(t, n.slotFound(bob, id))
}

func TestUploadStatusOfAnUnknownSlot(t *testing.T) {
	n := newNode(t)
	assert.False(t, n.slotFound(alice, "0123456789abcdef0123456789abcdef"))
	id := n.upload(alice, page(t, "one"))
	n.restart()
	assert.False(t, n.slotFound(alice, id), "an agent restart drops the slots")
	_, err := n.client.GetUploadStatus(ctxOf(t), &agentv1.GetSiteUploadStatusRequest{StagingId: id})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestLimitsAreLoweredToTheBounds(t *testing.T) {
	n := newNode(t)
	for _, tt := range []struct {
		release string
		bytes   uint64
		entries uint32
		want    sitefs.Limits
	}{
		{releaseOne, 1 << 40, 1 << 31, sitefs.Limits{ExtractedBytes: 2 << 30, Entries: 50_000}},
		{releaseTwo, 0, 0, sitefs.Limits{ExtractedBytes: 2 << 30, Entries: 50_000}},
		{releaseThree, 1 << 20, 10, sitefs.Limits{ExtractedBytes: 1 << 20, Entries: 10}},
	} {
		req := n.request(tt.release, page(t, tt.release))
		req.MaxExtractedBytes, req.MaxEntries = tt.bytes, tt.entries
		_, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		reqs := n.worker.requests(sitefs.OpExtract)
		assert.Equal(t, tt.want, reqs[len(reqs)-1].Limits)
	}

}

// An archive past its limit never fits, and the panel must not repeat the
// upload as it does on a node without room.
// INTERNAL sends the reader to the agent's log, and a full disk needs an
// operator, who must see what did not fit.
func TestFailuresAreLogged(t *testing.T) {
	logged := func(t *testing.T, do func(n *node)) string {
		t.Helper()
		n := newNode(t)
		var out bytes.Buffer
		n.stop()
		n.logs = slog.NewTextHandler(&out, nil)
		n.start()
		do(n)
		n.stop() // nothing writes to the log any more
		return out.String()
	}

	out := logged(t, func(n *node) {
		// Staging's errors carry their code already.
		n.svc.staging.WithAvailable(func(string) (uint64, error) { return 0, status.Error(codes.Internal, "statfs: not a directory") })
		_, err := n.send(alice, "", 0, 0, []byte("x"))
		require.Equal(t, codes.Internal, status.Code(err), "%v", err)
	})
	assert.Contains(t, out, "level=ERROR")
	assert.Contains(t, out, "store the upload")
	assert.Contains(t, out, "not a directory")

	out = logged(t, func(n *node) {
		_, err := n.send(alice, "0123456789abcdef0123456789abcdef", 0, 0, []byte("x"))
		require.Equal(t, codes.NotFound, status.Code(err), "%v", err)
	})
	assert.Empty(t, out, "an answer to the caller's own mistake is not a failure of the node")

	out = logged(t, func(n *node) {
		n.worker.set(func(_ context.Context, r sitefs.Request) error {
			if r.Op == sitefs.OpActivate {
				return errNodeFull
			}
			return nil
		}, nil)
		_, err := n.client.Deploy(ctxOf(t), n.request(releaseOne, page(t, "one")))
		require.Equal(t, codes.ResourceExhausted, status.Code(err), "%v", err)
	})
	assert.Contains(t, out, "no disk space left")
	assert.Contains(t, out, "site operation activate")

	// The customer reads what is wrong, the log why.
	out = logged(t, func(n *node) {
		keep := 5
		home := n.home("alice")
		revisions := filepath.Join(home, "sites", "alice.example", "revisions")
		require.NoError(t, os.MkdirAll(revisions, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(revisions, releaseOne+".manifest"), []byte("junk"), 0o644))
		_, err := n.svc.run(t.Context(), &files.TenantInfo{TenantID: alice, HomeDir: home},
			sitefs.Request{Op: sitefs.OpRestore, Domain: "alice.example", ReleaseID: releaseOne, Keep: &keep}, nil)
		var mistake *sitefs.Error
		require.ErrorAs(t, err, &mistake)
		assert.NotContains(t, err.Error(), "revision manifest")
	})
	assert.Contains(t, out, "damaged revision manifest")
	assert.Contains(t, out, releaseOne)

	out = logged(t, func(n *node) {
		n.svc.worker = answeringWorker{sitefs.Response{NodeFull: true, Unfinished: "settling stopped", Removed: []string{releaseTwo}}}
		_, err := n.svc.run(t.Context(), &files.TenantInfo{TenantID: alice}, sitefs.Request{Op: sitefs.OpExtract, Domain: "alice.example"}, nil)
		require.ErrorIs(t, err, errNodeFull)
	})
	assert.Contains(t, out, "settling stopped")
	assert.Contains(t, out, releaseTwo)
}

type answeringWorker struct{ resp sitefs.Response }

func (w answeringWorker) Site(context.Context, *files.TenantInfo, sitefs.Request, *os.File) (*sitefs.Response, error) {
	return &w.resp, nil
}

func TestUploadLimits(t *testing.T) {
	n := newNode(t)
	room := uint64(1 << 40)
	n.svc.staging.WithAvailable(func(string) (uint64, error) { return room, nil })
	for _, tt := range []struct {
		name          string
		offset, limit uint64
		data          string
	}{
		{"past the bound, no limit given", 512 << 20, 0, "xx"},
		{"past the bound, more allowed", 512 << 20, 1 << 40, "xx"},
		{"past the limit in the second message", 0, 4, "more!"},
		{"past the limit", 0, 4, "more than four"},
		{"an offset past every limit", math.MaxUint64 - 1, 4, "xxxx"},
	} {
		_, err := n.send(alice, "", tt.offset, tt.limit, []byte(tt.data))
		assert.Equal(t, codes.OutOfRange, status.Code(err), "%s: %v", tt.name, err)
	}
	got, err := n.send(alice, "", 0, 4, []byte("four"))
	require.NoError(t, err, "exactly the limit")
	assert.Equal(t, uint64(4), got.GetBytesWritten())
	_, err = n.send(alice, got.GetStagingId(), 4, 4, []byte("xx"))
	assert.Equal(t, codes.OutOfRange, status.Code(err), "%v", err)
	assert.True(t, n.slotFound(alice, got.GetStagingId()))

	room = 100
	_, err = n.send(alice, "", 0, 100, []byte("fits"))
	require.NoError(t, err)
	_, err = n.send(alice, "", 0, 101, []byte("does not"))
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "%v", err)
	_, err = n.send(alice, "", 0, 0, []byte("small, but the node has to expect the bound"))
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "%v", err)
}

func TestDeploysOfOneSiteTakeTurns(t *testing.T) {
	n := newNode(t)
	n.svc.extractions = make(chan struct{}, 2)
	var running, most atomic.Int32
	entered := make(chan string, 8)
	release := make(chan struct{})
	n.worker.set(func(_ context.Context, req sitefs.Request) error {
		if req.Op != sitefs.OpExtract {
			return nil
		}
		if req.Domain == "example.com" {
			most.Store(max(most.Load(), running.Add(1)))
			defer running.Add(-1)
		}
		entered <- req.Domain
		<-release
		return nil
	}, nil)

	type result struct {
		resp *agentv1.DeploySiteResponse
		err  error
	}
	results := make(chan result, 3)
	run := func(req *agentv1.DeploySiteRequest) {
		ctx := ctxOf(t)
		go func() {
			resp, err := n.client.Deploy(ctx, req)
			results <- result{resp, err}
		}()
	}
	first, second := n.request(releaseOne, page(t, "one")), n.request(releaseTwo, page(t, "two"))
	// Of another account: one account unpacks one archive at a time.
	third := page(t, "three")
	up, err := n.send(bob, "", 0, 0, third)
	require.NoError(t, err)
	other := &agentv1.DeploySiteRequest{TenantId: bob, Domain: "bob.example", ReleaseId: releaseThree, StagingId: up.GetStagingId(), Sha256: sum(third)}
	run(first)
	require.Equal(t, "example.com", <-entered)
	run(second)
	run(other)
	require.Equal(t, "bob.example", <-entered, "another account's site does not wait")
	select {
	case d := <-entered:
		t.Fatalf("a second deploy of %s started", d)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	for range 3 {
		r := <-results
		require.NoError(t, r.err)
		require.Nil(t, r.resp.GetError())
	}
	assert.Equal(t, int32(1), most.Load())
}

func TestDeploySucceedsWhenThePruneFails(t *testing.T) {
	n := newNode(t)
	n.worker.set(failOp(sitefs.OpPrune), nil)
	assert.True(t, n.deploy(releaseOne, page(t, "one")).GetRelease().GetLive())
	assert.Len(t, n.worker.requests(sitefs.OpPrune), 1)
}

func TestDeployKeepsOneRollback(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseOne, page(t, "one"))
	n.deploy(releaseTwo, page(t, "two"))
	n.deploy(releaseThree, page(t, "three"))
	assertList(t, n, map[string]string{releaseThree: "live", releaseTwo: "previous"})
	assert.False(t, n.kept(releaseOne))
	back, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseTwo})
	require.NoError(t, err)
	require.Nil(t, back.GetError())
	assertList(t, n, map[string]string{releaseTwo: "live", releaseThree: "previous"})
	id := "3f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b04"
	n.deploy(id, page(t, "four"))
	assertList(t, n, map[string]string{id: "live", releaseTwo: "previous"})
	assertLinks(t, n, id, releaseTwo)
	assert.False(t, n.kept(releaseThree))
}

// A full account is told so, and gets its links and its space back.
func TestDeployWithoutRoomForTheSwitch(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseTwo, page(t, "two"))
	req := n.request(releaseOne, page(t, "one"))
	n.worker.set(func(_ context.Context, r sitefs.Request) error {
		if r.Op != sitefs.OpActivate {
			return nil
		}
		require.NoError(t, os.Symlink("releases/"+releaseTwo, filepath.Join(n.siteDir(), "previous")))
		return &sitefs.Error{Code: sitefs.CodeQuotaExceeded, Message: "The account is full."}
	}, nil)
	got, err := n.client.Deploy(ctxOf(t), req)
	require.NoError(t, err)
	assert.Equal(t, "quota_exceeded", got.GetError().GetCode())
	assertLinks(t, n, releaseTwo, "")
	assert.False(t, n.kept(releaseOne))
	assert.False(t, n.slotFound(alice, req.GetStagingId()))
	assert.Empty(t, n.asked(), "the links are as they were")
}

// A full disk of the node is not the customer's mistake: the same call goes
// through once there is room, with the same upload.
func TestDeployOnAFullNode(t *testing.T) {
	for _, op := range []string{sitefs.OpExtract, sitefs.OpActivate} {
		t.Run(op, func(t *testing.T) {
			n := newNode(t)
			n.deploy(releaseTwo, page(t, "two"))
			req := n.request(releaseOne, page(t, "one"))
			n.worker.set(func(_ context.Context, r sitefs.Request) error {
				if r.Op == op {
					return errNodeFull
				}
				return nil
			}, nil)
			_, err := n.client.Deploy(ctxOf(t), req)
			require.Equal(t, codes.ResourceExhausted, status.Code(err), "%v", err)
			assertLinks(t, n, releaseTwo, "")
			assert.True(t, n.slotFound(alice, req.GetStagingId()), "the upload stays")

			n.worker.set(nil, nil)
			got, err := n.client.Deploy(ctxOf(t), req)
			require.NoError(t, err)
			require.Nil(t, got.GetError())
			assert.True(t, got.GetRelease().GetLive())
			assertLinks(t, n, releaseOne, releaseTwo)
		})
	}
}

// The room is checked before anything is written, with the reserve uploads
// keep free, and on the folder of the homes: a home may report the account's
// share.
func TestDeployWithoutRoomOnTheNode(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseTwo, page(t, "two"))
	var asked []string
	spare := uint64(1)
	n.svc.spare = func(dir string) (uint64, error) {
		asked = append(asked, dir)
		return spare, nil
	}
	n.worker.set(nil, nil)
	req := n.request(releaseOne, page(t, "one"))
	_, err := n.client.Deploy(ctxOf(t), req)
	require.Equal(t, codes.ResourceExhausted, status.Code(err), "%v", err)
	assert.Equal(t, []string{filepath.Join(n.root, "home")}, asked)
	assert.Equal(t, "two", n.live())
	assert.False(t, n.kept(releaseOne))
	assert.True(t, n.slotFound(alice, req.GetStagingId()), "the upload stays")

	spare = 1 << 30
	got, err := n.client.Deploy(ctxOf(t), req)
	require.NoError(t, err)
	assert.True(t, got.GetRelease().GetLive())
}

// holdExtractions makes every extraction wait for release, and reports each
// that starts by its site.
func holdExtractions(n *node) (started chan string, release func()) {
	started = make(chan string, 64)
	gate := make(chan struct{})
	n.worker.set(func(ctx context.Context, r sitefs.Request) error {
		if r.Op != sitefs.OpExtract {
			return nil
		}
		started <- r.Domain
		select {
		case <-gate:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, nil)
	return started, sync.OnceFunc(func() { close(gate) })
}

// Each extraction reads a whole archive and writes up to 2 GiB, so a node
// runs a few at a time, and one account one.
func TestExtractionsTakeTurns(t *testing.T) {
	n := newNode(t)
	n.save(
		&agentv1.Tenant{Id: alice, Username: "alice", Status: "active", Domains: []*agentv1.Domain{domain("example.com"), domain("second.example")}},
		&agentv1.Tenant{Id: bob, Username: "bob", Status: "active", Domains: []*agentv1.Domain{domain("bob.example")}},
		&agentv1.Tenant{Id: "tenant-carol", Username: "carol", Status: "active", Domains: []*agentv1.Domain{domain("carol.example")}},
	)
	require.NoError(t, os.MkdirAll(n.home("carol"), 0o755))
	n.svc.extractions = make(chan struct{}, 2)
	started, release := holdExtractions(n)
	defer release()
	archive := page(t, "x")
	type call struct {
		tenantID, domain string
		req              *agentv1.DeploySiteRequest
		done             chan error
	}
	deploy := func(ctx context.Context, tenantID, domain string) *call {
		up, err := n.send(tenantID, "", 0, 0, archive)
		require.NoError(t, err)
		c := &call{tenantID, domain, &agentv1.DeploySiteRequest{TenantId: tenantID, Domain: domain, ReleaseId: releaseOne, StagingId: up.GetStagingId(), Sha256: sum(archive)}, make(chan error, 1)}
		go func() {
			_, err := n.client.Deploy(ctx, c.req)
			c.done <- err
		}()
		return c
	}
	quiet := func() {
		t.Helper()
		select {
		case site := <-started:
			t.Fatalf("%s started", site)
		case <-time.After(100 * time.Millisecond):
		}
	}

	first := deploy(ctxOf(t), alice, "example.com")
	assert.Equal(t, "example.com", <-started)
	second := deploy(ctxOf(t), alice, "second.example")
	quiet()
	third := deploy(ctxOf(t), bob, "bob.example")
	assert.Equal(t, "bob.example", <-started, "another account does not wait for alice")

	// One that gives up while it waits leaves its upload, and no place taken.
	ctx, cancel := context.WithTimeout(ctxOf(t), 200*time.Millisecond)
	defer cancel()
	fourth := deploy(ctx, "tenant-carol", "carol.example")
	require.Equal(t, codes.DeadlineExceeded, status.Code(<-fourth.done))
	quiet()
	require.Eventually(t, func() bool { return n.slotFound(fourth.tenantID, fourth.req.GetStagingId()) }, 10*time.Second, 5*time.Millisecond)

	// A wait has an end of its own as well, and an answer worth a repeat.
	n.svc.extractWait = 50 * time.Millisecond
	fifth := deploy(ctxOf(t), "tenant-carol", "carol.example")
	err := <-fifth.done
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)

	release()
	for _, c := range []*call{first, second, third} {
		require.NoError(t, <-c.done, c.domain)
	}
	_, err = n.client.Deploy(ctxOf(t), fifth.req)
	require.NoError(t, err)
	assert.Empty(t, n.svc.extractions)
}

// A tenant can stop its own worker, which must not keep a place for ever.
func TestExtractionIsBounded(t *testing.T) {
	n := newNode(t)
	n.svc.extractLimit = 50 * time.Millisecond
	_, release := holdExtractions(n)
	defer release()
	req := n.request(releaseOne, page(t, "one"))
	_, err := n.client.Deploy(ctxOf(t), req)
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	assert.Empty(t, n.svc.extractions)
	n.worker.set(nil, nil)
	n.svc.extractLimit = time.Minute
	_, err = n.client.Deploy(ctxOf(t), req)
	require.NoError(t, err)
}

func TestCallerThatGivesUp(t *testing.T) {
	t.Run("and whose switch fails all the same", func(t *testing.T) {
		n := newNode(t)
		n.deploy(releaseTwo, page(t, "two"))
		req := n.request(releaseOne, page(t, "one"))
		ctx, cancel := context.WithCancel(ctxOf(t))
		n.web.on(nil, func(nginx.StaticActivation) error {
			cancel()
			return errors.New("nginx reload failed")
		})
		_, err := n.client.Deploy(ctx, req)
		require.Equal(t, codes.Canceled, status.Code(err))
		require.Eventually(t, func() bool { return slices.Equal(n.asked(), []string{alice}) }, 10*time.Second, 5*time.Millisecond,
			"a pass settles what the failed reload left")
		assertLinks(t, n, releaseTwo, "")
	})

	t.Run("while its activation waits", func(t *testing.T) {
		n := newNode(t)
		req := n.request(releaseOne, zipOf(t, map[string]string{"index.html": "one", ".hidden": "x"}))
		waiting := make(chan struct{})
		n.web.on(func(ctx context.Context, _ nginx.StaticActivation) error {
			close(waiting)
			<-ctx.Done()
			return ctx.Err()
		}, nil)
		ctx, cancel := context.WithCancel(ctxOf(t))
		done := make(chan error, 1)
		go func() {
			_, err := n.client.Deploy(ctx, req)
			done <- err
		}()
		<-waiting
		cancel()
		require.Equal(t, codes.Canceled, status.Code(<-done))
		n.web.on(nil, nil)

		// The version is unpacked already, so the next call goes on from it.
		got, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Nil(t, got.GetError())
		assert.Len(t, n.worker.requests(sitefs.OpExtract), 1)
		assert.Equal(t, uint32(1), got.GetSkipped())
		assert.Len(t, got.GetNotices(), 1)
		assert.False(t, n.slotFound(alice, req.GetStagingId()))
	})

	t.Run("and whose rules are refused on the next call", func(t *testing.T) {
		n := newNode(t)
		req := n.request(releaseOne, page(t, "one"))
		waiting := make(chan struct{})
		n.web.on(func(ctx context.Context, _ nginx.StaticActivation) error {
			close(waiting)
			<-ctx.Done()
			return ctx.Err()
		}, nil)
		ctx, cancel := context.WithCancel(ctxOf(t))
		done := make(chan error, 1)
		go func() {
			_, err := n.client.Deploy(ctx, req)
			done <- err
		}()
		<-waiting
		cancel()
		require.Equal(t, codes.Canceled, status.Code(<-done))
		n.web.on(func(context.Context, nginx.StaticActivation) error { return nginx.ErrRulesRejected }, nil)
		got, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		assert.Equal(t, "rules_rejected", got.GetError().GetCode())
		assert.False(t, n.kept(releaseOne), "the version is still this deploy's own")
	})

	t.Run("after the switch", func(t *testing.T) {
		n := newNode(t)
		req := n.request(releaseOne, page(t, "one"))
		ctx, cancel := context.WithCancel(ctxOf(t))
		switched := make(chan struct{})
		n.web.on(nil, func(nginx.StaticActivation) error {
			cancel()
			close(switched)
			return nil
		})
		_, err := n.client.Deploy(ctx, req)
		require.Equal(t, codes.Canceled, status.Code(err))
		<-switched
		n.web.on(nil, nil)
		got, err := n.client.Deploy(ctxOf(t), req)
		require.NoError(t, err)
		require.Nil(t, got.GetError())
		assert.True(t, got.GetRelease().GetLive())
		assert.False(t, n.slotFound(alice, req.GetStagingId()))
	})
}

func TestAccountChangesDuringADeploy(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*agentv1.Tenant)
		code codes.Code
	}{
		{"suspended", func(a *agentv1.Tenant) { a.Status = "suspended" }, codes.FailedPrecondition},
		{"domain removed", func(a *agentv1.Tenant) { a.Domains = a.Domains[1:] }, codes.NotFound},
		{"account removed", func(a *agentv1.Tenant) { a.Id = "someone-else" }, codes.NotFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := newNode(t)
			req := n.request(releaseOne, page(t, "one"))
			n.worker.set(nil, func(_ context.Context, r sitefs.Request) error {
				if r.Op == sitefs.OpExtract {
					n.change(alice, tt.edit)
				}
				return nil
			})
			_, err := n.client.Deploy(ctxOf(t), req)
			require.Equal(t, tt.code, status.Code(err), "%v", err)
			assert.Empty(t, n.web.calls)
			assert.Empty(t, n.live())
			assert.False(t, n.kept(releaseOne))
		})
	}
}

// A deploy can wait for minutes, and the account can go meanwhile.
func TestAccountRemovedWhileADeployWaits(t *testing.T) {
	n := newNode(t)
	req := n.request(releaseOne, page(t, "one"))
	unlock, err := n.svc.sites.Lock(ctxOf(t), "example.com")
	require.NoError(t, err)
	ctx, done := ctxOf(t), make(chan error, 1)
	go func() {
		_, err := n.client.Deploy(ctx, req)
		done <- err
	}()
	// The call looks the domain up and then waits; nothing tells when.
	time.Sleep(100 * time.Millisecond)
	n.change(alice, func(a *agentv1.Tenant) { a.Domains = a.Domains[1:] })
	unlock()
	require.Equal(t, codes.NotFound, status.Code(<-done))
	assert.Empty(t, n.worker.requests(sitefs.OpExtract))
}

// calls runs each method that names a domain.
func calls(n *node, tenantID, name string) map[string]func() error {
	ctx := ctxOf(n.t)
	return map[string]func() error{
		"Deploy": func() error {
			_, err := n.client.Deploy(ctx, &agentv1.DeploySiteRequest{TenantId: tenantID, Domain: name, ReleaseId: releaseOne, Sha256: sum(nil)})
			return err
		},
		"GetSite": func() error {
			_, err := n.client.GetSite(ctx, &agentv1.GetSiteRequest{TenantId: tenantID, Domain: name})
			return err
		},
		"ListReleases": func() error {
			_, err := n.client.ListReleases(ctx, &agentv1.ListSiteReleasesRequest{TenantId: tenantID, Domain: name})
			return err
		},
		"Activate": func() error {
			_, err := n.client.Activate(ctx, &agentv1.ActivateSiteRequest{TenantId: tenantID, Domain: name, ReleaseId: releaseOne})
			return err
		},
		"DeleteRelease": func() error {
			_, err := n.client.DeleteRelease(ctx, &agentv1.DeleteSiteReleaseRequest{TenantId: tenantID, Domain: name, ReleaseId: releaseOne})
			return err
		},
		"RemoveSite": func() error {
			_, err := n.client.RemoveSite(ctx, &agentv1.RemoveSiteRequest{TenantId: tenantID, Domain: name})
			return err
		},
	}
}

func TestDomainsOutsideTheAccount(t *testing.T) {
	n := newNode(t)
	for _, tt := range []struct {
		name, tenant, domain string
		code                 codes.Code
	}{
		{"unknown domain", alice, "other.example", codes.NotFound},
		{"domain of another account", alice, "bob.example", codes.NotFound},
		{"unknown account", "nobody", "example.com", codes.NotFound},
		{"no account", "", "example.com", codes.InvalidArgument},
		{"a path", alice, "../bob/sites/bob.example", codes.NotFound},
	} {
		for method, call := range calls(n, tt.tenant, tt.domain) {
			assert.Equal(t, tt.code, status.Code(call()), "%s: %s", tt.name, method)
		}
	}
	assert.Empty(t, n.worker.reqs)
}

func TestMalformedRequests(t *testing.T) {
	n := newNode(t)
	ctx := ctxOf(t)
	for _, id := range []string{"", "../x", strings.ToUpper(releaseOne)} {
		_, err := n.client.Deploy(ctx, &agentv1.DeploySiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: id, Sha256: sum(nil)})
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		_, err = n.client.Activate(ctx, &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: id})
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		_, err = n.client.DeleteRelease(ctx, &agentv1.DeleteSiteReleaseRequest{TenantId: alice, Domain: "example.com", ReleaseId: id})
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	_, err := n.client.Deploy(ctx, &agentv1.DeploySiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne, Sha256: []byte("short")})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestPathsUseTheProvisionedName(t *testing.T) {
	n := newNode(t)
	req := n.request(releaseOne, page(t, "one"))
	req.Domain = "EXAMPLE.com"
	got, err := n.client.Deploy(ctxOf(t), req)
	require.NoError(t, err)
	require.Nil(t, got.GetError())
	for _, r := range n.worker.reqs {
		assert.Equal(t, "example.com", r.Domain)
	}
	assert.Equal(t, "example.com", n.web.calls[0].Site)
}

// The site is the folder, in lower case however the domain is written.
func TestProvisionedNameInUpperCase(t *testing.T) {
	n := newNode(t)
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("Example.com", "example.com", "auto") })
	n.deploy(releaseOne, page(t, "one"))
	assert.Equal(t, "one", n.live())
	before := len(n.worker.requests(sitefs.OpPrune))
	n.svc.pruneAll(ctxOf(t))
	assert.Len(t, n.worker.requests(sitefs.OpPrune), before+1)
	_, err := n.client.RemoveSite(ctxOf(t), &agentv1.RemoveSiteRequest{TenantId: alice, Domain: "example.com"})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestSuspendedAccount(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseOne, page(t, "one"))
	n.deploy(releaseTwo, page(t, "two"))
	n.change(alice, func(a *agentv1.Tenant) { a.Status = "suspended" })
	req := n.request(releaseThree, page(t, "three"))
	_, err := n.client.Deploy(ctxOf(t), req)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.True(t, n.slotFound(alice, req.GetStagingId()))
	_, err = n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assertList(t, n, map[string]string{releaseTwo: "live", releaseOne: "previous"})
}

func TestParkedDomain(t *testing.T) {
	n := newNode(t)
	n.change(alice, func(a *agentv1.Tenant) {
		a.Domains = []*agentv1.Domain{static("example.com", "example.com", "auto"), static("parked.example", "example.com", "auto")}
	})
	n.deploy(releaseOne, page(t, "one"))
	n.web.setStatus("parked.example", nginx.StaticStatus{Configured: true, Loaded: true, Effective: siteconfig.Effective{SPASource: siteconfig.SourceAuto}})

	c := calls(n, alice, "parked.example")
	assert.Equal(t, codes.FailedPrecondition, status.Code(c["Deploy"]()))
	assert.Equal(t, codes.FailedPrecondition, status.Code(c["Activate"]()))
	assert.Equal(t, codes.FailedPrecondition, status.Code(c["DeleteRelease"]()), "its versions are another site's")
	site, err := n.client.GetSite(ctxOf(t), &agentv1.GetSiteRequest{TenantId: alice, Domain: "parked.example"})
	require.NoError(t, err)
	assert.True(t, site.GetVhostLoaded())
	assert.Equal(t, releaseOne, site.GetLive().GetId())
}

func TestActivateMistakes(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseOne, page(t, "one"))
	n.deploy(releaseTwo, page(t, "two"))
	activate := func(id string) *agentv1.SiteError {
		t.Helper()
		resp, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: id})
		require.NoError(t, err)
		return resp.GetError()
	}
	assert.Equal(t, "release_missing", activate(releaseThree).GetCode())

	require.NoError(t, os.WriteFile(filepath.Join(n.siteDir(), "releases", releaseOne+".toml"), []byte("spa = true\n\nbad = 1\n"), 0o600))
	mistake := activate(releaseOne)
	assert.Equal(t, "config_invalid", mistake.GetCode())
	assert.Equal(t, uint32(3), mistake.GetLine())
	require.NoError(t, os.Remove(filepath.Join(n.siteDir(), "releases", releaseOne+".toml")))

	n.web.on(func(context.Context, nginx.StaticActivation) error { return nginx.ErrRulesRejected }, nil)
	assert.Equal(t, "rules_rejected", activate(releaseOne).GetCode())
	assert.True(t, n.kept(releaseOne))
	assert.Equal(t, "two", n.live())

	n.web.on(nil, func(nginx.StaticActivation) error { return errors.New("reload failed") })
	_, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	assert.Equal(t, codes.Internal, status.Code(err))
	assertLinks(t, n, releaseTwo, releaseOne)
	assert.True(t, n.kept(releaseOne))
}

func TestDeleteRelease(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseOne, page(t, "one"))
	n.deploy(releaseTwo, page(t, "two"))
	del := func(id string) (*agentv1.DeleteSiteReleaseResponse, error) {
		return n.client.DeleteRelease(ctxOf(t), &agentv1.DeleteSiteReleaseRequest{TenantId: alice, Domain: "example.com", ReleaseId: id})
	}
	resp, err := del(releaseTwo)
	require.NoError(t, err)
	assert.Equal(t, "release_live", resp.GetError().GetCode())
	for range 2 {
		resp, err = del(releaseOne)
		require.NoError(t, err)
		assert.Nil(t, resp.GetError())
	}
	assert.False(t, n.kept(releaseOne))
	n.worker.set(failOp(sitefs.OpDeleteRelease), nil)
	_, err = del(releaseOne)
	assert.Equal(t, codes.Internal, status.Code(err))
}

func TestGetSite(t *testing.T) {
	n := newNode(t)
	get := func() *agentv1.GetSiteResponse {
		t.Helper()
		resp, err := n.client.GetSite(ctxOf(t), &agentv1.GetSiteRequest{TenantId: alice, Domain: "example.com"})
		require.NoError(t, err)
		return resp
	}
	empty := get()
	assert.Nil(t, empty.GetLive())
	assert.Nil(t, empty.GetSettings())
	assert.False(t, empty.GetVhostLoaded())

	n.deploy(releaseOne, zipOf(t, map[string]string{"index.html": "x", "404.html": "gone", "pidgin.toml": `not_found = "404.html"

[[redirects]]
from = "/a"
to = "/b"
`}))
	got := get()
	assert.Equal(t, releaseOne, got.GetLive().GetId())
	assert.False(t, got.GetVhostLoaded())
	assert.Equal(t, "404.html", got.GetSettings().GetNotFound())
	assert.Equal(t, uint32(1), got.GetSettings().GetRedirects())
	assert.Equal(t, "auto", got.GetSettings().GetSpaSource())
	assert.True(t, got.GetSettings().GetHasFile())

	// Once a vhost serves the site, what nginx runs counts.
	n.web.setStatus("example.com", nginx.StaticStatus{Configured: true, Loaded: true, Warning: "kept",
		Effective: siteconfig.Effective{SPA: true, SPASource: siteconfig.SourcePanel, Headers: make([]siteconfig.HeaderRule, 3)}})
	got = get()
	assert.True(t, got.GetVhostLoaded())
	assert.Equal(t, "kept", got.GetWarning())
	assert.True(t, got.GetSettings().GetSpa())
	assert.Equal(t, "panel", got.GetSettings().GetSpaSource())
	assert.Equal(t, uint32(3), got.GetSettings().GetHeaderRules())
	assert.Zero(t, got.GetSettings().GetRedirects())
	assert.True(t, got.GetSettings().GetHasFile())
}

// No live version would make the panel put another document root back, so a
// site that cannot be read must not look like one.
func TestUnreadableSiteIsAnError(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseOne, page(t, "one"))
	require.NoError(t, os.Remove(filepath.Join(n.siteDir(), "current")))
	require.NoError(t, os.Mkdir(filepath.Join(n.siteDir(), "current"), 0o755))
	c := calls(n, alice, "example.com")
	assert.Equal(t, codes.FailedPrecondition, status.Code(c["GetSite"]()))
	assert.Equal(t, codes.FailedPrecondition, status.Code(c["ListReleases"]()))
}

func TestRemoveSite(t *testing.T) {
	n := newNode(t)
	remove := func() error {
		_, err := n.client.RemoveSite(ctxOf(t), &agentv1.RemoveSiteRequest{TenantId: alice, Domain: "example.com"})
		return err
	}
	req := n.request(releaseOne, page(t, "one"))
	_, err := n.client.Deploy(ctxOf(t), req)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(n.siteDir(), "releases", ".tmp-"+releaseTwo), nil, 0o600))

	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "auto") })
	assert.Equal(t, codes.FailedPrecondition, status.Code(remove()))
	n.change(alice, func(a *agentv1.Tenant) {
		a.Domains = []*agentv1.Domain{domain("example.com"), static("parked.example", "example.com", "auto")}
	})
	assert.Equal(t, codes.FailedPrecondition, status.Code(remove()), "a parked domain still serves it")
	n.change(alice, func(a *agentv1.Tenant) { a.Domains = []*agentv1.Domain{domain("example.com")} })
	n.web.setInUse(func(site string) (bool, error) { return site == "example.com", nil })
	assert.Equal(t, codes.FailedPrecondition, status.Code(remove()), "a vhost still serves it")
	n.web.setInUse(func(string) (bool, error) { return false, errors.New("read secret.conf: input/output error") })
	err = remove()
	require.Equal(t, codes.Internal, status.Code(err), "nobody knows whether a vhost serves it")
	assert.NotContains(t, err.Error(), "secret.conf")
	assert.Empty(t, n.asked())
	n.web.setInUse(func(string) (bool, error) { return false, nginx.ErrSiteUseUnknown })
	assert.Equal(t, codes.Unavailable, status.Code(remove()), "nginx was not reloaded since the agent started")
	assert.Equal(t, []string{alice}, n.asked(), "the pass that settles it")
	n.web.setInUse(nil)
	assert.Equal(t, "one", n.live())

	require.NoError(t, remove())
	assert.NoDirExists(t, n.siteDir())
	require.NoError(t, remove(), "a site that is gone is removed already")

	again, err := n.client.Deploy(ctxOf(t), req)
	require.NoError(t, err)
	assert.Equal(t, "upload_lost", again.GetError().GetCode(), "an earlier result went with the site")
}

// The tenant decides how much there is to remove, and the removal holds the
// account's lock: it ends in time also for a client that sets no deadline,
// and the next call goes on.
func TestRemoveSiteIsBounded(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseOne, page(t, "one"))
	n.deploy(releaseTwo, page(t, "two"))
	var left time.Duration
	n.worker.set(func(ctx context.Context, r sitefs.Request) error {
		if r.Op == sitefs.OpRemove {
			if deadline, ok := ctx.Deadline(); ok {
				left = time.Until(deadline)
			}
			return errors.New("the worker was killed")
		}
		return nil
	}, nil)
	remove := func() error {
		// No deadline of the client's.
		_, err := n.client.RemoveSite(context.Background(), &agentv1.RemoveSiteRequest{TenantId: alice, Domain: "example.com"})
		return err
	}
	require.Equal(t, codes.Internal, status.Code(remove()))
	require.Positive(t, left, "the worker has a deadline")
	assert.LessOrEqual(t, left, 2*time.Minute)

	n.svc.removeLimit = 50 * time.Millisecond
	n.worker.set(func(ctx context.Context, r sitefs.Request) error {
		if r.Op != sitefs.OpRemove {
			return nil
		}
		// Cut off with one version gone.
		require.NoError(t, os.RemoveAll(filepath.Join(n.siteDir(), "releases", releaseOne)))
		select {
		case <-ctx.Done():
			return fmt.Errorf("site worker: signal: killed: %w", ctx.Err())
		case <-time.After(5 * time.Second):
			return errors.New("nothing cut the worker off")
		}
	}, nil)
	err := remove()
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	assert.DirExists(t, n.siteDir())
	unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err, "the account is free")
	unlock()
	unlock, err = n.svc.sites.Lock(ctxOf(t), "example.com")
	require.NoError(t, err, "the site is free")
	unlock()

	n.worker.set(nil, nil)
	require.NoError(t, remove())
	assert.NoDirExists(t, n.siteDir())
}

// The removal holds the account's lock, so it must not wait out a deploy.
func TestRemoveSiteDuringADeploy(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseOne, page(t, "one"))
	unlock, err := n.svc.sites.Lock(ctxOf(t), "example.com")
	require.NoError(t, err)
	defer unlock()
	n.svc.linkWait = 20 * time.Millisecond
	_, err = n.client.RemoveSite(ctxOf(t), &agentv1.RemoveSiteRequest{TenantId: alice, Domain: "example.com"})
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Equal(t, "one", n.live())
}

// A pass holds the account's lock while it decides what to serve. A removal
// in the middle would take the files of a site about to be served again.
func TestRemoveSiteWaitsForAPass(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseOne, page(t, "one"))
	unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err)
	done := make(chan error, 1)
	ctx := ctxOf(t)
	go func() {
		_, err := n.client.RemoveSite(ctx, &agentv1.RemoveSiteRequest{TenantId: alice, Domain: "example.com"})
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the removal did not wait: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", "auto") })
	unlock()
	assert.Equal(t, codes.FailedPrecondition, status.Code(<-done))
	assert.Equal(t, "one", n.live())
}

func TestHourlyPrune(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseOne, page(t, "one"))
	leftover := filepath.Join(n.siteDir(), "releases", ".tmp-"+releaseTwo)
	require.NoError(t, os.Mkdir(leftover, 0o755))
	old := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(leftover, old, old))
	before := len(n.worker.requests(sitefs.OpPrune))

	n.svc.pruneAll(ctxOf(t))
	assert.Len(t, n.worker.requests(sitefs.OpPrune), before, "no site of the desired state is static")

	n.change(alice, func(a *agentv1.Tenant) {
		a.Domains = []*agentv1.Domain{static("example.com", "example.com", ""), static("parked.example", "example.com", ""), domain("second.example")}
	})
	n.svc.pruneAll(ctxOf(t))
	assert.NoDirExists(t, leftover)
	assert.Equal(t, "one", n.live())
	reqs := n.worker.requests(sitefs.OpPrune)[before:]
	require.Len(t, reqs, 1)
	assert.Equal(t, "example.com", reqs[0].Domain)

	// A site at work is left to its own deploy.
	unlock, err := n.svc.sites.Lock(ctxOf(t), "example.com")
	require.NoError(t, err)
	defer unlock()
	n.svc.pruneAll(ctxOf(t))
	assert.Len(t, n.worker.requests(sitefs.OpPrune), before+1)
}

// The round reads the desired state of the node once, not once per site.
func TestHourlyPruneReadsTheStateOnce(t *testing.T) {
	n := newNode(t)
	n.change(alice, func(a *agentv1.Tenant) {
		a.Domains = []*agentv1.Domain{static("example.com", "example.com", ""), static("second.example", "second.example", "")}
	})
	n.change(bob, func(b *agentv1.Tenant) { b.Domains = []*agentv1.Domain{static("bob.example", "bob.example", "")} })
	n.worker.set(func(context.Context, sitefs.Request) error { return n.store.Close() }, nil)
	n.svc.pruneAll(ctxOf(t))
	var sites []string
	for _, r := range n.worker.requests(sitefs.OpPrune) {
		sites = append(sites, r.Domain)
	}
	assert.Equal(t, []string{"example.com", "second.example", "bob.example"}, sites)
}

func TestRunStopsWithItsContext(t *testing.T) {
	n := newNode(t)
	n.stop()
	unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err)
	defer unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.svc.Run(ctx)
	}()
	// A check that waits for the account must not hold up the shutdown.
	n.svc.checkMode(alice, "example.com", siteconfig.ModeOn)
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	assert.True(t, slices.Equal(n.asked(), nil))
}

func TestLiveInventoryIsSiteScoped(t *testing.T) {
	n := newNode(t)
	req := &agentv1.ListSiteReleasesRequest{TenantId: alice, Domain: "example.com", InventoryOnly: true}
	resp, err := n.client.ListReleases(ctxOf(t), req)
	require.NoError(t, err)
	require.Equal(t, "phd1", resp.GetInventoryFormat())
	require.Empty(t, resp.GetInventoryBase())
	n.deploy(releaseOne, page(t, "one"))
	resp, err = n.client.ListReleases(ctxOf(t), req)
	require.NoError(t, err)
	require.Equal(t, releaseOne, resp.GetInventoryBase())
	require.Len(t, resp.GetInventoryHashes(), 2*32)
	require.True(t, resp.GetInventoryComplete())
	require.Empty(t, resp.GetReleases())
	req.TenantId = "someone-else"
	_, err = n.client.ListReleases(ctxOf(t), req)
	require.Error(t, err)
}

func TestArchiveCeiling(t *testing.T) {
	for asked, want := range map[uint64]uint64{0: 512 << 20, 100: 100, 1 << 30: 1 << 30, 1100 << 20: 1100 << 20, (1100 << 20) + 1: 512 << 20} {
		require.Equal(t, want, archiveCeiling(asked))
	}
}

func TestRollbackRetiresOlderUnlinkedVersions(t *testing.T) {
	n := newNode(t)
	n.deploy(releaseOne, page(t, "one"))
	n.deploy(releaseTwo, page(t, "two"))
	// Simulate an interrupted prune leaving a third folder beside the pair.
	n.extracted(releaseThree, page(t, "three"))
	back, err := n.client.Activate(ctxOf(t), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	require.NoError(t, err)
	require.Nil(t, back.GetError())
	assertList(t, n, map[string]string{releaseOne: "live", releaseTwo: "previous"})
	assert.False(t, n.kept(releaseThree))
}
