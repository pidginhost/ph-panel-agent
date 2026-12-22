package sites

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// TestRoutingWithLiveNginx uses the disposable Linux environment of newLiveNode.
func TestRoutingWithLiveNginx(t *testing.T) {
	if os.Getenv("PH_TEST_ROUTING_1000") != "1" {
		t.Skip("set PH_TEST_ROUTING_1000=1 in an isolated Linux test environment")
	}
	n := newLiveNode(t)
	var names []string
	n.change(alice, func(a *agentv1.Tenant) {
		a.Domains = nil
		for i := range 1000 {
			name := fmt.Sprintf("project-%04d.example.test", i)
			names = append(names, name)
			a.Domains = append(a.Domains, domain(name))
		}
	})
	ctx := t.Context()
	started := time.Now()
	for i, name := range names {
		require.NoError(t, n.publish(alice, name, releaseID(i+1), page(t, name))(ctx))
		if (i+1)%100 == 0 {
			t.Logf("%d deployed in %s", i+1, time.Since(started))
		}
	}
	started = time.Now()
	info := &provisioner.TenantInfo{ID: alice, Username: "alice", HomeDir: n.home("alice"), UID: liveIDs["alice"], GID: liveIDs["alice"], Runtime: provisioner.RuntimeInfo{Runtime: "static"}}
	n.change(alice, func(a *agentv1.Tenant) {
		a.Runtime = &agentv1.RuntimeConfig{Runtime: "static"}
		for i, d := range a.Domains {
			d.StaticSite = &agentv1.StaticSite{Site: d.Name, SpaMode: "auto", ReleaseId: releaseID(i + 1)}
			d.DocumentRoot = provisioner.StaticDocumentRoot(d.Name)
			d.Aliases = []string{"www." + d.Name}
			info.Domains = append(info.Domains, provisioner.DomainInfo{Name: d.Name, Aliases: d.Aliases, DocumentRoot: d.DocumentRoot, StaticSite: &provisioner.StaticSiteInfo{Site: d.Name, SPAMode: "auto", ReleaseID: releaseID(i + 1)}})
		}
		require.NoError(t, new(orchestrator.Orchestrator).WithStaticProfile().CheckTenant(a))
	})
	_, err := n.p.Provision(ctx, info)
	require.NoError(t, err)
	t.Logf("nginx provisioned in %s", time.Since(started))
	require.NoError(t, n.publish(bob, "bob.example", releaseTwo, page(t, "neighbour"))(ctx))
	n.serve(bob, "bob", "bob.example")
	require.Eventually(t, n.settled, 20*time.Second, 100*time.Millisecond)
	check := func(site, body string) {
		t.Helper()
		require.Eventually(t, func() bool {
			code, text, _, err := newVisitor(100, false).get(site, "/")
			return err == nil && code == 200 && body == text
		}, 5*time.Second, 100*time.Millisecond, "%s", site)
	}
	check("bob.example", "neighbour")
	started = time.Now()
	for _, name := range names {
		resp, readErr := n.client.GetSite(ctx, &agentv1.GetSiteRequest{TenantId: alice, Domain: name})
		require.NoError(t, readErr)
		require.NotEmpty(t, resp.GetSettings().GetSpaSource())
	}
	t.Logf("1000 individual reads in %s", time.Since(started))
	for _, size := range []int{40, 100, 250, 500, 1000} {
		var elapsed []time.Duration
		for range 20 {
			start := time.Now()
			read, cancel := context.WithTimeout(ctx, 5*time.Second)
			resp, err := n.client.ListSiteRouting(read, &agentv1.ListSiteRoutingRequest{TenantId: alice, Domains: names[:size]})
			cancel()
			elapsed = append(elapsed, time.Since(start))
			require.NoError(t, err)
			require.Len(t, resp.GetSites(), size)
			for i, r := range resp.GetSites() {
				require.Equal(t, names[i], r.GetDomain())
				require.Equal(t, releaseID(i+1), r.GetReleaseId())
				require.Equal(t, "auto", r.GetSpaSource())
			}
		}
		slices.Sort(elapsed)
		t.Logf("%d sites, 20 reads, median %s p95 %s max %s", size, elapsed[9], elapsed[18], elapsed[19])
	}
	other, err := n.client.ListSiteRouting(ctx, &agentv1.ListSiteRoutingRequest{TenantId: bob, Domains: names})
	require.NoError(t, err)
	require.Empty(t, other.GetSites())
	last := names[len(names)-1]
	require.NoError(t, n.publish(alice, last, releaseThree, page(t, "new"))(ctx))
	check(last, "new")
	updated, err := n.client.ListSiteRouting(ctx, &agentv1.ListSiteRoutingRequest{TenantId: alice, Domains: []string{last}})
	require.NoError(t, err)
	require.Len(t, updated.GetSites(), 1)
	require.Equal(t, releaseThree, updated.GetSites()[0].GetReleaseId())
	check("bob.example", "neighbour")
	back, err := n.client.Activate(ctx, &agentv1.ActivateSiteRequest{TenantId: alice, Domain: last, ReleaseId: releaseID(len(names))})
	require.NoError(t, err)
	require.Nil(t, back.GetError())
	check(last, last)
	restored, err := n.client.ListSiteRouting(ctx, &agentv1.ListSiteRoutingRequest{TenantId: alice, Domains: []string{last}})
	require.NoError(t, err)
	require.Len(t, restored.GetSites(), 1)
	require.Equal(t, releaseID(len(names)), restored.GetSites()[0].GetReleaseId())
	for i, name := range names {
		code, body, _, err := newVisitor(i%240+1, false).get(name, "/")
		require.NoError(t, err)
		require.Equal(t, 200, code, name)
		require.Equal(t, name, body)
	}
	t.Log("verified all 1000 HTTP responses after update and rollback")
}
