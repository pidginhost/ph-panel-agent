package orchestrator_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestIssuanceBackoffCleanupWithoutSSLDomains(t *testing.T) {
	for _, tc := range []struct {
		name         string
		domains      []*agentv1.Domain
		status       string
		deleteTenant bool
		webDisabled  bool
	}{
		{name: "last SSL disabled", domains: []*agentv1.Domain{{Name: "example.com"}}},
		{name: "last domain removed"},
		{name: "removed while suspended", status: "suspended"},
		{name: "tenant deleted", deleteTenant: true},
		{name: "web disabled", webDisabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			bundles := acme.NewBundleStore(store)
			require.NoError(t, bundles.PutIssueFailure(&acme.IssueFailure{
				TenantID: "t-1", Domain: "example.com", Failures: 2,
				NextAttempt: time.Now().Add(time.Hour), LastError: "validation failed",
			}))
			p := ssl.NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil)
			// Cleanup must also work when no ACME account is configured.
			p.SetBundleStore(bundles)
			reg := provisioner.NewRegistry()
			reg.Register(p)
			reg.Register(&recordingProvisioner{name: "web"})
			o := orchestrator.New(reg, t.TempDir(), false, !tc.webDisabled, false)
			desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
				Id: "t-1", Username: "alice", Status: tc.status, Domains: tc.domains,
			}}}
			var result *agentv1.SyncResult
			if tc.deleteTenant {
				result, err = o.Sync(context.Background(), desired, &agentv1.DesiredState{})
			} else {
				result, err = o.Reconcile(context.Background(), desired)
			}
			require.NoError(t, err)
			require.True(t, result.Success, "%v", result.Results)
			failure, err := bundles.GetIssueFailure("t-1", "example.com")
			require.NoError(t, err)
			if tc.webDisabled {
				assert.NotNil(t, failure, "web-disabled nodes must stay inert")
			} else {
				assert.Nil(t, failure, "re-enabling or re-adding must not inherit an obsolete cooldown")
			}
		})
	}
}
