//go:build phctl_integration

package sites

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// Run in a private network namespace. A domain update from the panel
// stands in for the node control plane, not the archive or release RPCs.
func TestCLIWorker(t *testing.T) {
	id, host := os.Getenv("TEST_ACCOUNT"), os.Getenv("TEST_DOMAIN")
	require.NotEmpty(t, id)
	require.NotEmpty(t, host)
	n := newLiveNode(t)
	dedicated := os.Getenv("PHCTL_TEST_STATIC_NODE") == "1"
	users := map[string]string{"alice": id}
	if other := os.Getenv("TEST_SECOND_ACCOUNT"); other != "" {
		users["bob"] = other
	}
	if dedicated {
		if os.Getenv("PHCTL_TEST_MANAGED") == "1" {
			n.homeBase = "/test-homes"
			n.managedRoot = "/test-store"
			for user, account := range users {
				for _, dir := range []string{n.home(user), filepath.Join(n.managedRoot, account)} {
					require.NoError(t, os.Mkdir(dir, 0750))
					require.NoError(t, os.Chown(dir, liveIDs[user], liveIDs[user]))
				}
			}
			n.restart()
			n.p.WithStaticReleases(n.svc.Releases())
		}
		provisionStatic(t, n, users, "/tmp/initial-", true)
	} else {
		n.save(&agentv1.Tenant{Id: id, Username: "alice", Status: "active", Domains: []*agentv1.Domain{domain(host)}})
	}
	listener, err := net.Listen("tcp", "127.0.0.1:19090")
	require.NoError(t, err)
	server := grpc.NewServer()
	agentv1.RegisterSiteServiceServer(server, n.svc)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	require.NoError(t, os.WriteFile("/tmp/node-ready", nil, 0600))
	require.Eventually(t, func() bool {
		if dedicated {
			for user := range users {
				if _, err := os.Stat("/tmp/push-" + user); err != nil {
					return false
				}
			}
			return true
		}
		b, err := os.ReadFile("/tmp/push")
		return err == nil && string(b) == host
	}, 8*time.Minute, 50*time.Millisecond)
	if dedicated {
		provisionStatic(t, n, users, "/tmp/push-", false)
	} else {
		n.serve(id, "alice", host)
	}
	require.Eventually(t, func() bool {
		_, err := os.Stat("/tmp/done")
		return err == nil
	}, 4*time.Minute, 100*time.Millisecond)
	checkReleaseStorage(t, n, "alice", host)
	if len(users) > 1 {
		checkReleaseStorage(t, n, "bob", "other.example.test")
	}
}

func checkReleaseStorage(t *testing.T, n *liveNode, user, host string) {
	t.Helper()
	site := filepath.Join(n.home(user), "sites", host)
	expected := map[string][]string{}
	var blocks int64
	for _, link := range []string{"current", "previous"} {
		target, err := os.Readlink(filepath.Join(site, link))
		require.NoError(t, err)
		id := filepath.Base(target)
		expected[filepath.Dir(target)] = append(expected[filepath.Dir(target)], id, id+".toml")
		asset, err := os.Stat(filepath.Join(site, target, "blob"))
		require.NoError(t, err)
		blocks += asset.Sys().(*syscall.Stat_t).Blocks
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
	slots, err := os.ReadDir(filepath.Join(n.root, "staging"))
	require.NoError(t, err)
	require.Empty(t, slots, "staging slots after success and rejection")
	t.Logf("Two releases, no staging slots. Asset blocks reported across both files: %d bytes (shared extents may count twice)", blocks*512)
}

func provisionStatic(t *testing.T, n *liveNode, users map[string]string, prefix string, placeholder bool) {
	t.Helper()
	var tenants []*agentv1.Tenant
	for user, id := range users {
		path := prefix + user
		wire, err := os.ReadFile(path)
		require.NoError(t, err)
		tenant := new(agentv1.Tenant)
		require.NoError(t, proto.Unmarshal(wire, tenant))
		require.Equal(t, id, tenant.Id)
		require.Equal(t, user, tenant.Username)
		if n.managedRoot != "" {
			require.Equal(t, uint64(1<<30), tenant.GetLimits().GetDiskQuotaBytes())
		}
		require.NoError(t, new(orchestrator.Orchestrator).WithStaticProfile().CheckTenant(tenant))
		require.Len(t, tenant.Domains, 1)
		d := tenant.Domains[0]
		s := d.GetStaticSite()
		require.NotNil(t, s)
		require.Equal(t, placeholder, s.Placeholder)
		require.Equal(t, placeholder, s.ReleaseId == "")
		require.Equal(t, d.Name, d.CanonicalName)
		require.Equal(t, []string{"www." + d.Name}, d.Aliases)
		uid, ok := liveIDs[tenant.Username]
		require.True(t, ok, "unknown test tenant")
		info := &provisioner.TenantInfo{ID: tenant.Id, Username: tenant.Username, HomeDir: n.home(tenant.Username), UID: uid, GID: uid,
			Runtime: provisioner.RuntimeInfo{Runtime: tenant.GetRuntime().GetRuntime()},
			Domains: []provisioner.DomainInfo{{Name: d.Name, Aliases: d.Aliases, DocumentRoot: d.DocumentRoot,
				CanonicalName: d.CanonicalName, StaticSite: &provisioner.StaticSiteInfo{Site: s.Site, SPAMode: s.SpaMode, ReleaseID: s.ReleaseId, Placeholder: s.Placeholder}}}}
		_, err = n.p.Provision(context.Background(), info)
		require.NoError(t, err)
		tenants = append(tenants, tenant)
	}
	n.save(tenants...)
	require.Eventually(t, n.settled, 5*time.Second, 30*time.Millisecond)
}
