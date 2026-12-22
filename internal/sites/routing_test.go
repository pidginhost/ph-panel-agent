package sites

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

func (w *fakeWeb) StaticRouting(id, user string, names []string) []nginx.Routing {
	if id != alice || user != "alice" {
		return nil
	}
	var result []nginx.Routing
	for _, d := range names {
		result = append(result, nginx.Routing{Domain: d, Release: releaseOne, Source: "file"})
	}
	return result
}
func TestListSiteRouting(t *testing.T) {
	n := newNode(t)
	var names []string
	n.change(alice, func(a *agentv1.Tenant) {
		a.Domains = []*agentv1.Domain{static("alias.example", "target.example", "auto")}
		for i := range 1000 {
			name := fmt.Sprintf("s%d.example", i)
			names = append(names, name)
			a.Domains = append(a.Domains, static(name, name, "auto"))
		}
	})
	read := func(id string, ds []string, code codes.Code) []*agentv1.SiteRouting {
		t.Helper()
		resp, err := n.client.ListSiteRouting(ctxOf(t), &agentv1.ListSiteRoutingRequest{TenantId: id, Domains: ds})
		require.Equal(t, code, status.Code(err))
		return resp.GetSites()
	}
	got := read(alice, names, codes.OK)
	require.Len(t, got, 1000)
	require.Equal(t, names[999], got[999].GetDomain())
	require.Equal(t, releaseOne, got[999].GetReleaseId())
	require.Equal(t, "file", got[999].GetSpaSource())
	require.Empty(t, read(alice, []string{"bob.example", "alias.example"}, codes.OK))
	for _, ds := range [][]string{nil, {"bad/name"}, {""}, {"s1.example", "s1.example"}, append(names, "extra.example")} {
		read(alice, ds, codes.InvalidArgument)
	}
	read("", names, codes.InvalidArgument)
	read("absent", names, codes.NotFound)
	n.change(alice, func(a *agentv1.Tenant) { a.Status = orchestrator.Removing })
	read(alice, names, codes.FailedPrecondition)
	require.Empty(t, n.worker.reqs)
}
