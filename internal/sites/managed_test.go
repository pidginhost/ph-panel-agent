package sites

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

func managedNode(t *testing.T, limit uint64) *node {
	n := newNode(t)
	n.change(alice, func(a *agentv1.Tenant) { a.Limits = &agentv1.ResourceLimits{DiskQuotaBytes: limit} })
	n.managedRoot = filepath.Join(n.root, "provider")
	require.NoError(t, os.MkdirAll(filepath.Join(n.managedRoot, alice), 0750))
	n.device = ownDevice(n)
	n.restart()
	return n
}

func TestManagedQuotaCompetition(t *testing.T) {
	n := managedNode(t, 10)
	a, b := n.request(releaseOne, page(t, "a")), n.request(releaseTwo, page(t, "b"))
	b.Domain = "second.example"
	answers := make(chan string, 2)
	for _, req := range []*agentv1.DeploySiteRequest{a, b} {
		go func() {
			r, err := n.client.Deploy(t.Context(), req)
			if err != nil {
				answers <- err.Error()
				return
			}
			answers <- r.GetError().GetCode()
		}()
	}
	require.ElementsMatch(t, []string{"", "quota_exceeded"}, []string{<-answers, <-answers})
}

func TestManagedRejectedReload(t *testing.T) {
	n := managedNode(t, 10)
	n.deploy(releaseOne, page(t, "a"))
	n.deploy(releaseTwo, page(t, "bb"))
	n.web.on(nil, func(nginx.StaticActivation) error { return nginx.ErrRulesRejected })
	r, err := n.client.Deploy(t.Context(), n.request(releaseThree, page(t, "ccc")))
	require.NoError(t, err)
	require.Equal(t, "rules_rejected", r.GetError().GetCode())
	require.Equal(t, "bb", n.live())
	require.FileExists(t, filepath.Join(n.siteDir(), "previous", "index.html"))
	require.NoDirExists(t, filepath.Join(n.siteDir(), "releases", releaseOne))
	n.change(alice, func(a *agentv1.Tenant) { a.Limits.DiskQuotaBytes = 5 })
	back, err := n.client.Activate(t.Context(), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	require.NoError(t, err)
	require.Equal(t, "quota_exceeded", back.GetError().GetCode())
	require.Equal(t, "bb", n.live())
	n.worker.set(failOp(sitefs.OpPrepare), nil)
	_, err = n.client.Activate(t.Context(), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: "example.com", ReleaseId: releaseOne})
	require.Error(t, err)
	require.False(t, errors.Is(err, nginx.ErrRulesRejected))
}
