package main

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// homeWorker runs site operations in this process instead of a subprocess.
type homeWorker struct{}

func (homeWorker) Site(_ context.Context, t *files.TenantInfo, req sitefs.Request, archive *os.File) (*sitefs.Response, error) {
	home, err := os.OpenRoot(t.HomeDir)
	if err != nil {
		return nil, err
	}
	defer home.Close() //nolint:errcheck // a test's read handle
	return sitefs.Run(home, req, archive, time.Now())
}

func TestQuotaFree(t *testing.T) {
	exec := platform.NewMockExecutor()
	assert.NotNil(t, quotaFree(quota.NewVFSQuota(exec, "/home")))
	assert.Nil(t, quotaFree(quota.NewZFSQuota(exec, "tank/home")), "it cannot tell")
}

func TestStartStaticSites(t *testing.T) {
	const release = "3f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b11"
	root := t.TempDir()
	store, err := state.Open(filepath.Join(root, "state.db"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck // a test's store
	cfg := &config.Config{Tenants: config.TenantsConfig{
		HomeBase: filepath.Join(root, "home"), StaticStagingRoot: filepath.Join(root, "uploads"),
	}}
	abandoned := filepath.Join(cfg.Tenants.StaticStagingRoot, strings.Repeat("ab", 16))
	require.NoError(t, os.MkdirAll(abandoned, 0o700))
	home := filepath.Join(cfg.Tenants.HomeBase, "alice")
	require.NoError(t, os.MkdirAll(home, 0o755))

	// A version that is kept and not linked, as after a restore.
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	w, err := zw.Create("index.html")
	require.NoError(t, err)
	_, err = w.Write([]byte("home"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	staged := filepath.Join(root, "archive")
	require.NoError(t, os.WriteFile(staged, archive.Bytes(), 0o600))
	f, err := os.Open(staged)
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck // a test's read handle
	tenant := &files.TenantInfo{HomeDir: home, Username: "alice"}
	_, err = homeWorker{}.Site(t.Context(), tenant, sitefs.Request{Op: sitefs.OpExtract, Domain: "example.com", ReleaseID: release}, f)
	require.NoError(t, err)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t1", Username: "alice", Status: "active",
		Domains: []*agentv1.Domain{{Name: "example.com", StaticSite: &agentv1.StaticSite{Site: "example.com"}}},
	}}}))

	for _, dir := range []string{"nginx", "logrotate"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, dir), 0o755))
	}
	exec := platform.NewMockExecutor()
	exec.Register("nginx", platform.CmdResult{}, nil)
	exec.Register("systemctl", platform.CmdResult{}, nil)
	exec.Register("usermod", platform.CmdResult{}, nil)
	exec.Register("getent", platform.CmdResult{Stdout: "alice:x:1001:"}, nil)
	web := nginx.NewProvisioner(filepath.Join(root, "nginx"), "/run/phpanel", filepath.Join(root, "certs"),
		platform.NewDebianProvider("debian", "13", exec)).
		WithLogrotateDir(filepath.Join(root, "logrotate")).
		WithDomlogsDir(filepath.Join(root, "domlogs")).
		WithStaticDir(filepath.Join(root, "static"))

	queue := provisioner.NewIssueQueue(4)
	workers := startAgentWorkers(context.Background(), nil, "", 0)
	defer workers.Stop()
	svc := startStaticSites(workers, cfg, store, web, homeWorker{}, queue, quota.NewVFSQuota(exec, cfg.Tenants.HomeBase))
	require.NotNil(t, svc)

	require.Eventually(t, func() bool {
		_, err := os.Stat(abandoned)
		return os.IsNotExist(err)
	}, 10*time.Second, 5*time.Millisecond, "the sweeper runs")

	// A pass hands log folders to the account's group.
	gid := 1001
	if os.Geteuid() != 0 {
		gid = os.Getegid()
	}
	if platform.CheckTenantIDs(1001, gid) != nil {
		t.Skipf("this user's group %d cannot be an account's", gid)
	}

	// A pass reads the version through the service, which links it.
	_, err = web.Provision(t.Context(), &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: home, UID: 1001, GID: gid,
		Domains: []provisioner.DomainInfo{{
			Name: "example.com", DocumentRoot: provisioner.StaticDocumentRoot("example.com"),
			StaticSite: &provisioner.StaticSiteInfo{Site: "example.com", ReleaseID: release},
		}},
	})
	require.NoError(t, err)
	target, err := os.Readlink(filepath.Join(home, "sites", "example.com", "current"))
	require.NoError(t, err)
	assert.Equal(t, "releases/"+release, target)
	site, err := svc.GetSite(t.Context(), &agentv1.GetSiteRequest{TenantId: "t1", Domain: "example.com"})
	require.NoError(t, err)
	assert.Equal(t, release, site.GetLive().GetId())
	assert.True(t, site.GetVhostLoaded(), "the service asks the same provisioner")
	assert.Empty(t, site.GetWarning())

	// The panel's choice changed since the activation read it.
	stored, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	unlock, err := store.TenantLocks().Lock(t.Context(), "t1")
	require.NoError(t, err)
	activated, err := svc.Activate(t.Context(), &agentv1.ActivateSiteRequest{TenantId: "t1", Domain: "example.com", ReleaseId: release})
	require.NoError(t, err)
	require.Nil(t, activated.GetError())
	stored.Tenants[0].Domains[0].StaticSite.SpaMode = "on"
	require.NoError(t, orchestrator.SaveDesiredState(store, stored))
	unlock()
	select {
	case id := <-queue.C():
		assert.Equal(t, "t1", id)
	case <-time.After(10 * time.Second):
		t.Fatal("no pass was asked for")
	}
}
