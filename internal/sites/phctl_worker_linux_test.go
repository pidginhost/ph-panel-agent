//go:build phctl_integration

package sites

import (
	"context"
	"net"
	"os"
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
	if dedicated {
		provisionStatic(t, n, "/tmp/initial", true)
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
		b, err := os.ReadFile("/tmp/push")
		return err == nil && (dedicated || string(b) == host)
	}, time.Minute, 50*time.Millisecond)
	if dedicated {
		provisionStatic(t, n, "/tmp/push", false)
	} else {
		n.serve(id, "alice", host)
	}
	require.Eventually(t, func() bool {
		_, err := os.Stat("/tmp/done")
		return err == nil
	}, 2*time.Minute, 100*time.Millisecond)
}

func provisionStatic(t *testing.T, n *liveNode, path string, placeholder bool) {
	t.Helper()
	wire, err := os.ReadFile(path)
	require.NoError(t, err)
	tenant := new(agentv1.Tenant)
	require.NoError(t, proto.Unmarshal(wire, tenant))
	require.Equal(t, os.Getenv("TEST_ACCOUNT"), tenant.Id)
	require.NoError(t, new(orchestrator.Orchestrator).WithStaticProfile().CheckTenant(tenant))
	require.Len(t, tenant.Domains, 1)
	d := tenant.Domains[0]
	s := d.GetStaticSite()
	require.NotNil(t, s)
	require.Equal(t, placeholder, s.Placeholder)
	require.Equal(t, placeholder, s.ReleaseId == "")
	require.Equal(t, d.Name, s.CanonicalName)
	require.Equal(t, []string{"www." + d.Name}, d.Aliases)
	uid, ok := liveIDs[tenant.Username]
	require.True(t, ok, "unknown test tenant")
	info := &provisioner.TenantInfo{ID: tenant.Id, Username: tenant.Username, HomeDir: n.home(tenant.Username), UID: uid, GID: uid,
		Runtime: provisioner.RuntimeInfo{Runtime: tenant.GetRuntime().GetRuntime()},
		Domains: []provisioner.DomainInfo{{Name: d.Name, Aliases: d.Aliases, DocumentRoot: d.DocumentRoot,
			StaticSite: &provisioner.StaticSiteInfo{Site: s.Site, SPAMode: s.SpaMode, ReleaseID: s.ReleaseId, Placeholder: s.Placeholder, CanonicalName: s.CanonicalName}}}}
	_, err = n.p.Provision(context.Background(), info)
	require.NoError(t, err)
	n.save(tenant)
	require.Eventually(t, n.settled, 5*time.Second, 30*time.Millisecond)
}
