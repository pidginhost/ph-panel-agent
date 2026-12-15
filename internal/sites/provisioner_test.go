package sites

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// webNode is a node whose service works with the real web provisioner; only
// nginx itself is faked. It refuses rules that hold refuseMark.
type webNode struct {
	*node
	p       *nginx.Provisioner
	rules   string // folder of the rules files
	gid     int
	reloads atomic.Int32
}

const refuseMark = "/refuse-me"

func newWebNode(t *testing.T) *webNode {
	t.Helper()
	n := &webNode{node: newNode(t), gid: 1001}
	if os.Geteuid() != 0 {
		n.gid = os.Getegid()
	}
	if platform.CheckTenantIDs(1001, n.gid) != nil {
		t.Skipf("this user's group %d cannot be an account's", n.gid)
	}
	n.rules = filepath.Join(n.root, "static")
	for _, dir := range []string{"nginx", "logrotate"} {
		require.NoError(t, os.MkdirAll(filepath.Join(n.root, dir), 0o755))
	}
	exec := platform.NewMockExecutor()
	exec.Register("usermod", platform.CmdResult{}, nil)
	exec.Register("getent", platform.CmdResult{Stdout: "alice:x:1001:"}, nil)
	exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
		rules := filepath.Join(n.rules, "example.com.conf")
		if b, err := os.ReadFile(rules); err == nil && bytes.Contains(b, []byte(refuseMark)) {
			return platform.CmdResult{ExitCode: 1, Stderr: "nginx: [emerg] invalid rule in " + rules + ":3"}, nil
		}
		return platform.CmdResult{}, nil
	})
	exec.RegisterFunc("systemctl", func([]string) (platform.CmdResult, error) {
		n.reloads.Add(1)
		return platform.CmdResult{}, nil
	})
	n.p = nginx.NewProvisioner(filepath.Join(n.root, "nginx"), "/run/phpanel", filepath.Join(n.root, "certs"),
		platform.NewDebianProvider("debian", "12", exec)).
		WithLogrotateDir(filepath.Join(n.root, "logrotate")).
		WithDomlogsDir(filepath.Join(n.root, "domlogs")).
		WithStaticDir(n.rules)
	n.nginx = n.p
	n.restart()
	n.p.WithStaticReleases(n.svc.Releases())
	return n
}

// pass provisions alice's example.com as a static site with the given
// choice, as a pass that holds the account's lock does.
func (n *webNode) pass(mode string) error {
	_, err := n.p.Provision(context.Background(), &provisioner.TenantInfo{
		ID: alice, Username: "alice", HomeDir: n.home("alice"), UID: 1001, GID: n.gid,
		Domains: []provisioner.DomainInfo{{
			Name: "example.com", DocumentRoot: provisioner.StaticDocumentRoot("example.com"),
			StaticSite: &provisioner.StaticSiteInfo{Site: "example.com", SPAMode: mode},
		}},
	})
	return err
}

func (n *webNode) site() *agentv1.GetSiteResponse {
	n.t.Helper()
	resp, err := n.client.GetSite(ctxOf(n.t), &agentv1.GetSiteRequest{TenantId: alice, Domain: "example.com"})
	require.NoError(n.t, err)
	return resp
}

// serve makes example.com static in the stored desired state and on the node.
func (n *webNode) serve(mode string) {
	n.t.Helper()
	require.NoError(n.t, n.pass(mode))
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0] = static("example.com", "example.com", mode) })
}

func TestDeployWithTheWebProvisioner(t *testing.T) {
	n := newWebNode(t)
	n.deploy(releaseOne, page(t, "one"))
	assert.Zero(t, n.reloads.Load(), "no vhost serves the site before the panel switches it")
	assert.False(t, n.site().GetVhostLoaded())

	n.serve("auto")
	got := n.site()
	assert.True(t, got.GetVhostLoaded())
	assert.Empty(t, got.GetWarning())
	assert.Equal(t, releaseOne, got.GetLive().GetId())
	assert.Equal(t, "auto", got.GetSettings().GetSpaSource())
	assert.False(t, got.GetSettings().GetHasFile())

	reloads := n.reloads.Load()
	n.deploy(releaseTwo, page(t, "two"))
	assert.Equal(t, reloads, n.reloads.Load(), "the same rules need no reload")

	withRedirect := func(to string) []byte {
		return zipOf(t, map[string]string{"index.html": "three", "b.html": "b", "pidgin.toml": "[[redirects]]\nfrom = \"/old\"\nto = \"" + to + "\"\n"})
	}
	n.deploy(releaseThree, withRedirect("/new"))
	assert.Equal(t, reloads+1, n.reloads.Load())
	assert.Equal(t, uint32(1), n.site().GetSettings().GetRedirects())
	assert.Equal(t, "three", n.live())

	const refused = "0f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b44"
	before, err := os.ReadFile(filepath.Join(n.rules, "example.com.conf"))
	require.NoError(t, err)
	resp, err := n.client.Deploy(ctxOf(t), n.request(refused, withRedirect(refuseMark)))
	require.NoError(t, err)
	assert.Equal(t, "rules_rejected", resp.GetError().GetCode())
	assert.NotContains(t, resp.GetError().GetMessage(), n.rules)
	assert.Equal(t, "three", n.live())
	assert.False(t, n.kept(refused))
	after, err := os.ReadFile(filepath.Join(n.rules, "example.com.conf"))
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after))
}

// A pass brings the panel's new choice to nginx and stores it at its end. A
// deploy in between reads the old one and, as the later of the two, wins with
// it, until the pass the service asks for brings the new one back.
func TestNewerModeWinsWithTheWebProvisioner(t *testing.T) {
	n := newWebNode(t)
	n.deploy(releaseOne, page(t, "one"))
	n.serve("auto")
	// The reconciler, which takes its work from a queue.
	asked := make(chan struct{}, 8)
	n.mu.Lock()
	n.onPass = func(string) { asked <- struct{}{} }
	n.mu.Unlock()

	unlock, err := n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err)
	require.NoError(t, n.pass("on"))
	require.Equal(t, "panel", n.site().GetSettings().GetSpaSource())
	n.deploy(releaseTwo, page(t, "two"))
	assert.Equal(t, "auto", n.site().GetSettings().GetSpaSource(), "the deploy does not wait for the pass")
	n.change(alice, func(a *agentv1.Tenant) { a.Domains[0].StaticSite.SpaMode = "on" })
	unlock()

	select {
	case <-asked:
	case <-time.After(20 * time.Second):
		t.Fatal("no pass was asked for")
	}
	unlock, err = n.store.TenantLocks().Lock(ctxOf(t), alice)
	require.NoError(t, err)
	defer unlock()
	ds, err := orchestrator.LoadDesiredState(n.store)
	require.NoError(t, err)
	require.NoError(t, n.pass(ds.GetTenants()[0].GetDomains()[0].GetStaticSite().GetSpaMode()))
	settings := n.site().GetSettings()
	assert.True(t, settings.GetSpa())
	assert.Equal(t, "panel", settings.GetSpaSource())
	assert.Equal(t, "two", n.live())
}
