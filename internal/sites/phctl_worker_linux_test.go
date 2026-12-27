//go:build phctl_integration

package sites

import (
	"context"
	"flag"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	agentserver "github.com/pidginhost/ph-panel-agent/internal/server"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// This file is also built into agents from before the setting for earlier
// versions, so it names nothing that only newer ones have.

const (
	cliHomes = "/home"
	cliStore = "/test-store"
	// cliState carries the stored state from one agent process to the next.
	cliState = "/tmp/node-state.db"
)

// init runs the file worker for calls of the file service, which have more
// arguments than TestMain takes for a site operation.
func init() {
	if len(os.Args) < 2 || os.Args[1] != "--file-op" || !strings.Contains(strings.Join(os.Args, " "), " --file-path") {
		return
	}
	flags := flag.NewFlagSet("file-worker", flag.ExitOnError)
	text := func(name string) *string { return flags.String(name, "", "") }
	op, base, path, source := text("file-op"), text("file-base-dir"), text("file-path"), text("file-source")
	destination, pattern, format := text("file-destination"), text("file-pattern"), text("file-format")
	mode := flags.Uint("file-mode", 0, "")
	offset, limit := flags.Int("file-offset", 0, ""), flags.Int("file-limit", 0, "")
	hidden := flags.Bool("file-hide-hidden", false, "")
	_ = flags.Parse(os.Args[1:])
	if err := files.RunWorker(os.Stdin, os.Stdout, *op, *base, *path, *source, *destination, os.FileMode(*mode), *pattern, *format, *offset, *limit, *hidden); err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(0)
}

// TestCLIWorker is the node of scripts/static-site-test in the panel: the
// agent's own ApplyChange, site and file services on a TCP port, the file
// worker and nginx. Run it in a private network namespace. Users,
// certificates and quotas are not its subject.
//
// The script talks to it through files in /tmp: node-prune asks for the hourly
// round, node-stop for an end that the next agent process can go on from, and
// done for the last checks.
func TestCLIWorker(t *testing.T) {
	users := map[string]string{} // tenant ids by username
	for pair := range strings.SplitSeq(os.Getenv("TEST_ACCOUNTS"), ",") {
		user, id, ok := strings.Cut(pair, "=")
		require.True(t, ok, "TEST_ACCOUNTS")
		require.Contains(t, liveIDs, user)
		users[user] = id
	}
	managed := os.Getenv("PHCTL_TEST_MANAGED") == "1"
	n := newLiveNode(t)
	n.homeBase = cliHomes
	// A hosting site that is off is served through PHP.
	require.NoError(t, os.Symlink("/etc/nginx/fastcgi_params", filepath.Join(n.root, "nginx", "fastcgi_params")))
	if managed {
		n.managedRoot = cliStore
	}
	for user, id := range users {
		dirs := []string{n.home(user)}
		if managed {
			dirs = append(dirs, filepath.Join(cliStore, id))
		}
		for _, dir := range dirs {
			require.NoError(t, os.MkdirAll(dir, 0o750))
			require.NoError(t, os.Chown(dir, liveIDs[user], liveIDs[user]))
			require.NoError(t, os.Chmod(dir, 0o750))
		}
	}
	n.stop()
	n.save(storedTenants(t)...)

	registry := provisioner.NewRegistry()
	registry.Register(web{n.p})
	registry.Register(noCertificates{})
	orch := orchestrator.New(registry, cliHomes, false, true, false)
	if os.Getenv("PHCTL_TEST_STATIC_NODE") == "1" {
		orch.WithStaticProfile()
	}
	var passes sync.WaitGroup
	defer passes.Wait()
	pass := func(id string) {
		unlock, err := n.store.TenantLocks().Lock(context.Background(), id)
		if !assert.NoError(t, err) {
			return
		}
		defer unlock()
		ds, err := orchestrator.LoadDesiredState(n.store)
		if !assert.NoError(t, err) {
			return
		}
		result, err := orch.ReconcileTenant(context.Background(), ds, id)
		assert.NoError(t, err)
		assert.True(t, result.GetSuccess(), "pass of %s: %v", id, result)
	}
	n.onPass = func(id string) { passes.Go(func() { pass(id) }) }
	n.start()
	n.p.WithStaticReleases(n.svc.Releases())
	for _, id := range users {
		pass(id) // as an agent does when it starts
	}

	listener, err := net.Listen("tcp", "127.0.0.1:19090")
	require.NoError(t, err)
	server := agentserver.NewInsecureWithProvisioning(agentserver.Info{Hostname: "node.example.test"}, orch, n.store, nil)
	agentv1.RegisterSiteServiceServer(server, n.svc)
	fileWorker, err := files.NewWorkerClient()
	require.NoError(t, err)
	agentv1.RegisterFileServiceServer(server, files.NewService(files.NewTenantResolver(n.store, cliHomes), fileWorker))
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	require.NoError(t, os.WriteFile("/tmp/node-ready", nil, 0o600))

	for deadline := time.Now().Add(12 * time.Minute); ; time.Sleep(50 * time.Millisecond) {
		require.True(t, time.Now().Before(deadline), "nobody ended the test")
		if taken(t, "/tmp/node-prune") {
			n.svc.pruneAll(context.Background())
			require.NoError(t, os.WriteFile("/tmp/node-pruned", nil, 0o600))
		}
		if taken(t, "/tmp/node-stop") {
			server.GracefulStop()
			n.stop()
			require.NoError(t, n.store.Close())
			data, err := os.ReadFile(filepath.Join(n.root, "state.db"))
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(cliState, data, 0o600))
			require.NoError(t, os.WriteFile("/tmp/node-stopped", nil, 0o600))
			return
		}
		if _, err := os.Stat("/tmp/done"); err == nil {
			break
		}
	}
	for user := range users {
		n.checkStorage(t, user)
	}
}

// taken reports whether the script asked for something, once.
func taken(t *testing.T, path string) bool {
	t.Helper()
	err := os.Remove(path)
	if !os.IsNotExist(err) {
		require.NoError(t, err)
	}
	return err == nil
}

// storedTenants are the accounts an earlier agent process left behind, in the
// file as that one wrote it.
func storedTenants(t *testing.T) []*agentv1.Tenant {
	t.Helper()
	if _, err := os.Stat(cliState); os.IsNotExist(err) {
		return nil
	}
	store, err := state.Open(cliState)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	ds, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.NotEmpty(t, ds.GetTenants())
	return ds.GetTenants()
}

// web gives the web stage the account's user, as the system stage does before
// it on a node.
type web struct{ *nginx.Provisioner }

func withUser(t *provisioner.TenantInfo) *provisioner.TenantInfo {
	t.UID, t.GID = liveIDs[t.Username], liveIDs[t.Username]
	return t
}

func (w web) Provision(ctx context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return w.Provisioner.Provision(ctx, withUser(t))
}

func (w web) Deprovision(ctx context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return w.Provisioner.Deprovision(ctx, withUser(t))
}

func (w web) Suspend(ctx context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return w.Provisioner.Suspend(ctx, withUser(t))
}

func (w web) Resume(ctx context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return w.Provisioner.Resume(ctx, withUser(t))
}

// noCertificates stands in for ACME.
type noCertificates struct{}

func (noCertificates) Name() string { return "ssl" }

func (noCertificates) Provision(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}

func (c noCertificates) Deprovision(ctx context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return c.Provision(ctx, t)
}

func (c noCertificates) Suspend(ctx context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return c.Provision(ctx, t)
}

func (c noCertificates) Resume(ctx context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return c.Provision(ctx, t)
}

func (noCertificates) Validate(context.Context) error { return nil }

// keeps returns how many earlier versions the stored account keeps, and false
// when the panel never sent the setting or this agent does not know it.
func (n *liveNode) keeps(t *testing.T, user string) (uint64, bool) {
	t.Helper()
	ds, err := orchestrator.LoadDesiredState(n.store)
	require.NoError(t, err)
	for _, a := range ds.GetTenants() {
		if a.GetUsername() != user {
			continue
		}
		m := a.ProtoReflect()
		setting := m.Descriptor().Fields().ByName("static_revisions")
		if setting == nil || !m.Has(setting) {
			return 0, false
		}
		inner := m.Get(setting).Message()
		return inner.Get(inner.Descriptor().Fields().ByName("keep")).Uint(), true
	}
	t.Fatalf("no account of %s", user)
	return 0, false
}

// checkStorage looks at what the test left of each site of an account.
func (n *liveNode) checkStorage(t *testing.T, user string) {
	t.Helper()
	slots, err := os.ReadDir(filepath.Join(n.root, "staging"))
	if !os.IsNotExist(err) { // before the first publish of this process
		require.NoError(t, err)
	}
	require.Empty(t, slots, "staging slots after success and rejection")
	sites, err := filepath.Glob(filepath.Join(n.home(user), "sites", "*", "current"))
	require.NoError(t, err)
	require.NotEmpty(t, sites)
	keep, set := n.keeps(t, user)
	for _, current := range sites {
		site := filepath.Dir(current)
		if !set {
			n.checkTwoReleases(t, site)
			continue
		}
		n.checkRevisions(t, site, keep)
	}
	if set && n.managedRoot != "" {
		var left []string
		require.NoError(t, filepath.WalkDir(cliStore, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				left = append(left, path)
			}
			return err
		}))
		require.Empty(t, left, "the release volume of an account with the setting")
		t.Log("The release volume holds no file.")
	}
}

// checkRevisions: the live version is whole and shares no file, and nothing
// is left of a stopped step.
func (n *liveNode) checkRevisions(t *testing.T, site string, keep uint64) {
	t.Helper()
	target, err := os.Readlink(filepath.Join(site, "current"))
	require.NoError(t, err)
	require.Equal(t, "releases", filepath.Dir(target))
	id := filepath.Base(target)
	entries, err := os.ReadDir(filepath.Join(site, "releases"))
	require.NoError(t, err)
	for _, entry := range entries {
		require.Contains(t, []string{id, id + ".toml", id + ".manifest"}, entry.Name(), "only the live version is complete")
	}
	live := 0
	require.NoError(t, filepath.WalkDir(filepath.Join(site, target), func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		live++
		require.EqualValues(t, 1, info.Sys().(*syscall.Stat_t).Nlink, "%s shares its inode", path)
		return nil
	}))
	require.Positive(t, live)
	manifests, err := filepath.Glob(filepath.Join(site, "revisions", "*.manifest"))
	require.NoError(t, err)
	require.LessOrEqual(t, uint64(len(manifests)), keep, "earlier versions kept")
	t.Logf("%s: one complete version of %d files, none shared, and %d earlier versions of at most %d", filepath.Base(site), live, len(manifests), keep)
}

// checkTwoReleases is the storage without the setting: the live version and
// the one before, each complete and with its settings.
func (n *liveNode) checkTwoReleases(t *testing.T, site string) {
	t.Helper()
	expected := map[string][]string{}
	for _, link := range []string{"current", "previous"} {
		target, err := os.Readlink(filepath.Join(site, link))
		require.NoError(t, err)
		id := filepath.Base(target)
		expected[filepath.Dir(target)] = append(expected[filepath.Dir(target)], id, id+".toml")
		_, err = os.Stat(filepath.Join(site, target, "blob"))
		require.NoError(t, err)
	}
	if n.managedRoot != "" {
		require.Len(t, expected, 2)
		var st syscall.Statfs_t
		require.NoError(t, syscall.Statfs(site, &st))
		require.Equal(t, uint64(1<<30), st.Blocks*uint64(st.Bsize))
		t.Logf("Home volume limited to 1024 MiB, %d MiB free. Rollback on separate volume.", st.Bavail*uint64(st.Bsize)>>20)
	}
	for folder, want := range expected {
		entries, err := os.ReadDir(filepath.Join(site, folder))
		require.NoError(t, err)
		var kept []string
		for _, entry := range entries {
			kept = append(kept, entry.Name())
		}
		require.ElementsMatch(t, want, kept, "only current and previous, each with its settings")
	}
	t.Logf("%s: two complete releases", filepath.Base(site))
}
