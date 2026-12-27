package sites

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

// A folder the customer closed must not hide the rest of the account, and what
// was not counted is not settled either.
func TestRevisionsGoPastAClosedFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	out := logged(t, func(n *node) {
		n.keep(5)
		for _, domain := range []string{"example.com", second} {
			n.deployTo(domain, releaseOne, site(t, "one"))
			n.deployTo(domain, releaseTwo, site(t, "two"))
		}
		require.True(t, n.apply().GetSettled())
		// Nobody has this domain, so no settling gets there.
		gone := n.path("gone.example", "revisions")
		require.NoError(t, os.MkdirAll(gone, 0o755))
		require.NoError(t, os.Chmod(gone, 0))
		defer func() { require.NoError(t, os.Chmod(gone, 0o755)) }()
		state, err := n.client.GetRevisions(ctxOf(t), &agentv1.GetRevisionsRequest{TenantId: alice})
		require.NoError(t, err)
		assert.EqualValues(t, 2, state.GetRevisions())
		state = n.apply()
		assert.EqualValues(t, 2, state.GetRevisions())
		assert.False(t, state.GetSettled())
	})
	assert.Equal(t, 2, strings.Count(out, "sites/gone.example/revisions"), "once for each call")
}

// The panel lists the versions each time somebody opens the page.
func TestReadCallsTellOnceAndShort(t *testing.T) {
	long := strings.Repeat("ș", 100)
	out := logged(t, func(n *node) {
		n.keep(5)
		for _, domain := range []string{"example.com", second} {
			n.deployTo(domain, releaseOne, site(t, "one"))
			n.deployTo(domain, releaseTwo, site(t, "two"))
			assets := n.path(domain, "assets")
			require.NoError(t, os.RemoveAll(assets))
			require.NoError(t, os.WriteFile(assets, nil, 0o644))
			// A damaged manifest is told by its name.
			require.NoError(t, os.WriteFile(n.path(domain, "revisions", releaseOne+".manifest"), []byte("junk"), 0o644))
		}
		for range 3 {
			for _, domain := range []string{"example.com", second} {
				_, err := n.client.ListReleases(ctxOf(t), &agentv1.ListSiteReleasesRequest{TenantId: alice, Domain: domain})
				require.NoError(t, err)
			}
		}
	})
	for _, domain := range []string{"example.com", second} {
		told := 0
		for line := range strings.Lines(out) {
			if strings.Contains(line, "went on without") && strings.Contains(line, "operation=list") && strings.Contains(line, "site="+domain) {
				told++
			}
		}
		assert.Equal(t, 1, told, domain)
	}
	assert.Equal(t, "short", shortNote("short"))
	got := shortNote("x" + strings.Repeat(long, 5))
	assert.LessOrEqual(t, len(got), maxReadNote+3)
	assert.True(t, strings.HasSuffix(got, "ș..."), got)
}

// The round reads the domains once at its start.
func TestHourlyRoundPassesARemovedDomain(t *testing.T) {
	out := logged(t, func(n *node) {
		n.keep(5)
		n.deploy(releaseOne, site(t, "one"))
		assert.False(t, n.svc.settleIdle(ctxOf(t), &agentv1.Tenant{Id: alice}, "gone.example", 1))
		assert.False(t, n.svc.settleIdle(ctxOf(t), &agentv1.Tenant{Id: "gone"}, "example.com", 1))
		n.worker.set(failOp("settle"), nil)
		n.svc.settleIdle(ctxOf(t), &agentv1.Tenant{Id: alice}, "example.com", 1)
	})
	assert.Equal(t, 1, strings.Count(out, "could not settle a site"), out)
}
