package orchestrator_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// passRecorder records the lifecycle method each stage ran and the tenant
// it was handed.
type passRecorder struct {
	name   string
	passes map[string]string
	infos  map[string]*provisioner.TenantInfo
}

func (r *passRecorder) record(action string, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.passes[r.name] = action
	r.infos[r.name] = tenant
	return &provisioner.Result{}, nil
}

func (r *passRecorder) Name() string { return r.name }
func (r *passRecorder) Provision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return r.record("provision", t)
}
func (r *passRecorder) Deprovision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return r.record("deprovision", t)
}
func (r *passRecorder) Suspend(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return r.record("suspend", t)
}
func (r *passRecorder) Resume(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return r.record("resume", t)
}
func (r *passRecorder) Validate(context.Context) error { return nil }

// A removal in the same change as a status flip, or made while the tenant is
// suspended, must reach that pass: no later pass diffs it again, and the
// change is reported done. Every resource below leaves desired state, so each
// stage runs only because its removal is carried.
func TestSyncCarriesRemovalsWhateverTheTenantStatus(t *testing.T) {
	withResources := func(status string) *agentv1.Tenant {
		return &agentv1.Tenant{
			Id: "t1", Username: "alice", Status: status,
			Domains:       []*agentv1.Domain{{Name: "gone.test", SslEnabled: true}},
			Subdomains:    []*agentv1.Subdomain{{Name: "blog.gone.test"}},
			Databases:     []*agentv1.Database{{Name: "alice_shop", Engine: "mariadb", Username: "alice_shop_u"}},
			DatabaseUsers: []*agentv1.DatabaseUser{{Username: "alice_ro", Engine: "mariadb"}},
			Emails:        []*agentv1.EmailAccount{{Address: "a@gone.test"}},
			Forwarders:    []*agentv1.EmailForwarder{{Source: "f@gone.test", Destination: "x@example.net"}},
			CronJobs:      []*agentv1.CronJob{{Id: "c1", Schedule: "@daily", Command: "true", Enabled: true}},
		}
	}
	empty := func(status string) *agentv1.Tenant {
		return &agentv1.Tenant{Id: "t1", Username: "alice", Status: status}
	}

	for _, tc := range []struct {
		name     string
		from, to string
		pass     string
	}{
		{name: "suspend", from: "active", to: "suspended", pass: "suspend"},
		{name: "resume", from: "suspended", to: "active", pass: "resume"},
		{name: "while suspended", from: "suspended", to: "suspended", pass: "suspend"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			passes := map[string]string{}
			infos := map[string]*provisioner.TenantInfo{}
			reg := provisioner.NewRegistry()
			for _, name := range []string{"system", "cron", "web", "dns", "ssl", "db", "mail"} {
				reg.Register(&passRecorder{name: name, passes: passes, infos: infos})
			}
			orch := orchestrator.New(reg, "/home", true, true, true)

			current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{withResources(tc.from)}}
			desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{empty(tc.to)}}
			result, err := orch.Sync(context.Background(), current, desired)
			require.NoError(t, err)
			require.True(t, result.Success, "%v", result.Results)

			for _, name := range []string{"system", "cron", "web", "dns", "ssl", "db", "mail"} {
				assert.Equal(t, tc.pass, passes[name], "stage %s", name)
			}
			for _, name := range []string{"cron", "web", "dns", "ssl", "db", "mail"} {
				info := infos[name]
				require.NotNil(t, info, "stage %s", name)
				assert.Equal(t, []provisioner.DomainInfo{{Name: "gone.test", SSLEnabled: true}}, info.RemovedDomains, "stage %s", name)
				assert.Equal(t, []provisioner.SubdomainInfo{{Name: "blog.gone.test"}}, info.RemovedSubdomains, "stage %s", name)
				assert.Equal(t, []provisioner.DatabaseInfo{{Name: "alice_shop", Engine: "mariadb", Username: "alice_shop_u"}}, info.RemovedDatabases, "stage %s", name)
				assert.Equal(t, []provisioner.DatabaseUserInfo{{Username: "alice_ro", Engine: "mariadb"}}, info.RemovedDatabaseUsers, "stage %s", name)
				assert.Equal(t, []provisioner.EmailInfo{{Address: "a@gone.test"}}, info.RemovedEmails, "stage %s", name)
				assert.Equal(t, []provisioner.EmailForwarderInfo{{Source: "f@gone.test", Destination: "x@example.net"}}, info.RemovedForwarders, "stage %s", name)
				assert.Equal(t, []provisioner.CronJobInfo{{ID: "c1", Schedule: "@daily", Command: "true", Enabled: true}}, info.RemovedCronJobs, "stage %s", name)
				assert.Equal(t, []provisioner.DatabaseInfo{{Name: "alice_shop", Engine: "mariadb", Username: "alice_shop_u"}}, info.PreviousDatabases, "stage %s", name)
			}
		})
	}
}
