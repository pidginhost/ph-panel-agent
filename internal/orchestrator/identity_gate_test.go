package orchestrator_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

var errNotManagedAccount = errors.New("existing user mallory is not a managed tenant account")

// systemRefusingProvisioner is a system stage that refuses one tenant, the way
// the real one refuses a username that resolves to an account it does not
// manage (a host service or an operator login).
type systemRefusingProvisioner struct {
	recordingProvisioner
	refuse string
}

func (s *systemRefusingProvisioner) refuseOr(action string, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	s.actions = append(s.actions, action+":"+tenant.Username)
	if tenant.Username == s.refuse {
		return nil, errNotManagedAccount
	}
	return &provisioner.Result{Changed: 1}, nil
}

func (s *systemRefusingProvisioner) Provision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return s.refuseOr("provision", tenant)
}

func (s *systemRefusingProvisioner) Resume(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return s.refuseOr("resume", tenant)
}

func (s *systemRefusingProvisioner) Suspend(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return s.refuseOr("suspend", tenant)
}

type identityGateHarness struct {
	orch   *orchestrator.Orchestrator
	system *systemRefusingProvisioner
	stages map[string]*recordingProvisioner
}

func newIdentityGateHarness() *identityGateHarness {
	h := &identityGateHarness{
		system: &systemRefusingProvisioner{recordingProvisioner: recordingProvisioner{name: "system"}, refuse: "mallory"},
		stages: map[string]*recordingProvisioner{},
	}
	reg := provisioner.NewRegistry()
	reg.Register(h.system)
	for _, name := range []string{"cron", "runtime", "web", "dns", "ssl", "db", "mail"} {
		h.stages[name] = &recordingProvisioner{name: name}
		reg.Register(h.stages[name])
	}
	h.orch = orchestrator.New(reg, "/home", true, true, true)
	return h
}

// fullTenant carries a resource for every stage so each one is required.
func fullTenant(id, username, status string) *agentv1.Tenant {
	return &agentv1.Tenant{
		Id: id, Username: username, Status: status,
		Runtime:   &agentv1.RuntimeConfig{Runtime: "php", Version: "8.4"},
		Domains:   []*agentv1.Domain{{Name: username + ".example", SslEnabled: true}},
		CronJobs:  []*agentv1.CronJob{{Id: "j1", Schedule: "@hourly", Command: "true", Enabled: true}},
		Databases: []*agentv1.Database{{Name: username + "_db", Engine: "mariadb", Username: username + "_u"}},
		Emails:    []*agentv1.EmailAccount{{Address: "info@" + username + ".example"}},
	}
}

// identityStages are the stages that act as, or hand resources to, the
// tenant's Linux account.
var identityStages = []string{"cron", "runtime", "web", "ssl", "mail"}

// independentStages converge without the Linux account.
var independentStages = []string{"dns", "db"}

func resultRows(result *agentv1.SyncResult) map[string][]*agentv1.ProvisionerResult {
	rows := map[string][]*agentv1.ProvisionerResult{}
	for _, r := range result.Results {
		rows[r.Name] = append(rows[r.Name], r)
	}
	return rows
}

func assertIdentityStagesSkipped(t *testing.T, h *identityGateHarness, result *agentv1.SyncResult, action string) {
	t.Helper()
	assert.False(t, result.Success, "a tenant whose system stage failed must not report success")

	for _, name := range identityStages {
		assert.NotContains(t, h.stages[name].actions, action+":mallory",
			"%s must not run for a tenant whose system account was not established", name)
		assert.Contains(t, h.stages[name].actions, action+":alice",
			"%s must still run for other tenants", name)
	}
	for _, name := range independentStages {
		assert.Contains(t, h.stages[name].actions, action+":mallory",
			"%s does not use the Linux account and must still converge", name)
		assert.Contains(t, h.stages[name].actions, action+":alice")
	}

	// Every skipped stage is surfaced as a failed row naming the cause, so
	// the panel sees the tenant unconverged rather than a missing row.
	rows := resultRows(result)
	for _, name := range identityStages {
		var skipped int
		for _, row := range rows[name] {
			if row.Success {
				continue
			}
			skipped++
			require.Len(t, row.Errors, 1)
			assert.True(t, strings.Contains(row.Errors[0], "skipped") &&
				strings.Contains(row.Errors[0], errNotManagedAccount.Error()),
				"skipped row must say why: %q", row.Errors[0])
		}
		assert.Equal(t, 1, skipped, "%s must report exactly one skipped row (mallory)", name)
	}
}

func TestSyncCreateSkipsIdentityStagesWhenSystemFails(t *testing.T) {
	h := newIdentityGateHarness()
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		fullTenant("t1", "mallory", "active"),
		fullTenant("t2", "alice", "active"),
	}}

	result, err := h.orch.Sync(context.Background(), nil, desired)
	require.NoError(t, err)
	assertIdentityStagesSkipped(t, h, result, "provision")
}

func TestSyncUpdateSkipsIdentityStagesWhenSystemFails(t *testing.T) {
	h := newIdentityGateHarness()
	current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		fullTenant("t1", "mallory", "active"),
		fullTenant("t2", "alice", "active"),
	}}
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		fullTenant("t1", "mallory", "active"),
		fullTenant("t2", "alice", "active"),
	}}
	for _, tenant := range desired.Tenants {
		tenant.Limits = &agentv1.ResourceLimits{MemoryMaxBytes: 1 << 30}
	}

	result, err := h.orch.Sync(context.Background(), current, desired)
	require.NoError(t, err)
	assertIdentityStagesSkipped(t, h, result, "provision")
}

func TestReconcileSkipsIdentityStagesWhenSystemFails(t *testing.T) {
	h := newIdentityGateHarness()
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		fullTenant("t1", "mallory", "active"),
		fullTenant("t2", "alice", "active"),
	}}

	result, err := h.orch.Reconcile(context.Background(), desired)
	require.NoError(t, err)
	assertIdentityStagesSkipped(t, h, result, "provision")
}

func TestSyncResumeSkipsIdentityStagesWhenSystemFails(t *testing.T) {
	h := newIdentityGateHarness()
	current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		fullTenant("t1", "mallory", "suspended"),
		fullTenant("t2", "alice", "suspended"),
	}}
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		fullTenant("t1", "mallory", "active"),
		fullTenant("t2", "alice", "active"),
	}}

	result, err := h.orch.Sync(context.Background(), current, desired)
	require.NoError(t, err)
	assertIdentityStagesSkipped(t, h, result, "resume")
}

// Suspension withdraws service: stopping processes, removing the cron file,
// and serving the suspension page need no Linux account, and skipping them
// would leave a tenant running that the panel meant to take offline.
func TestSyncSuspendRunsEveryStageWhenSystemFails(t *testing.T) {
	h := newIdentityGateHarness()
	current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{fullTenant("t1", "mallory", "active")}}
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{fullTenant("t1", "mallory", "suspended")}}

	result, err := h.orch.Sync(context.Background(), current, desired)
	require.NoError(t, err)
	assert.False(t, result.Success)
	for name, stage := range h.stages {
		assert.Contains(t, stage.actions, "suspend:mallory", "%s must still suspend", name)
	}
}

func TestReconcileSuspendedRunsEveryStageWhenSystemFails(t *testing.T) {
	h := newIdentityGateHarness()
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{fullTenant("t1", "mallory", "suspended")}}

	result, err := h.orch.Reconcile(context.Background(), desired)
	require.NoError(t, err)
	assert.False(t, result.Success)
	for name, stage := range h.stages {
		assert.Contains(t, stage.actions, "suspend:mallory", "%s must still suspend", name)
	}
}

// With provisioners.system disabled there is no system stage to gate on; the
// operator chose a node without tenant accounts and the remaining stages run
// as before.
func TestSyncWithoutSystemStageRunsRemainingStages(t *testing.T) {
	web := &recordingProvisioner{name: "web"}
	dns := &recordingProvisioner{name: "dns"}
	reg := provisioner.NewRegistry()
	reg.Register(web)
	reg.Register(dns)
	orch := orchestrator.New(reg, "/home", false, true, true)

	result, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "t1", Username: "alice", Status: "active", Domains: []*agentv1.Domain{{Name: "alice.example"}}},
	}})
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Contains(t, web.actions, "provision:alice")
	assert.Contains(t, dns.actions, "provision:alice")
}

func TestApplyReservedNameWithoutSystemStillSkipsAccountStages(t *testing.T) {
	h := newIdentityGateHarness()
	reg := provisioner.NewRegistry()
	for _, stage := range h.stages {
		reg.Register(stage)
	}
	h.orch = orchestrator.New(reg, "/home", false, true, true)
	result, err := h.orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{fullTenant("t1", "nobody", "active")},
	})
	require.NoError(t, err)
	assert.False(t, result.Success)
	for _, name := range identityStages {
		assert.Empty(t, h.stages[name].actions, name)
	}
	for _, name := range independentStages {
		assert.Contains(t, h.stages[name].actions, "provision:nobody")
	}
}

func (s *systemRefusingProvisioner) VerifyDeprovision(_ context.Context, tenant *provisioner.TenantInfo) error {
	if tenant.Username == s.refuse {
		return errNotManagedAccount
	}
	return nil
}

func TestDeleteChecksIdentityBeforeMailCanRemoveHomeFiles(t *testing.T) {
	h := newIdentityGateHarness()
	current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		fullTenant("t1", "mallory", "active"), fullTenant("t2", "alice", "active"),
	}}
	result, err := h.orch.Sync(context.Background(), current, &agentv1.DesiredState{})
	require.NoError(t, err)
	assert.False(t, result.Success)
	assert.NotContains(t, h.stages["mail"].actions, "deprovision:mallory")
	assert.Contains(t, h.stages["mail"].actions, "deprovision:alice")
	for _, name := range []string{"cron", "runtime", "web", "ssl", "dns", "db"} {
		assert.Contains(t, h.stages[name].actions, "deprovision:mallory", name)
	}
}

type systemIdentityPlatform struct{ platform.Platform }

func (systemIdentityPlatform) LookupUserIDs(context.Context, string) (int, int, error) {
	return 1, 1, nil
}

func TestWebIdentityFailureSkipsLaterAccountStages(t *testing.T) {
	for _, mode := range []string{"create", "resume", "reconcile"} {
		t.Run(mode, func(t *testing.T) {
			h := newIdentityGateHarness()
			reg := provisioner.NewRegistry()
			for _, p := range h.stages {
				reg.Register(p)
			}
			reg.Register(nginx.NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), systemIdentityPlatform{}).
				WithDomlogsDir(t.TempDir()).WithLogrotateDir(t.TempDir()))
			orch := orchestrator.New(reg, "/home", false, true, true)
			desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{fullTenant("t1", "customservice", "active")}}
			var result *agentv1.SyncResult
			var err error
			action := "provision:customservice"
			switch mode {
			case "resume":
				current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{fullTenant("t1", "customservice", "suspended")}}
				result, err = orch.Sync(context.Background(), current, desired)
				action = "resume:customservice"
			case "reconcile":
				result, err = orch.Reconcile(context.Background(), desired)
			default:
				result, err = orch.Sync(context.Background(), nil, desired)
			}
			require.NoError(t, err)
			assert.False(t, result.Success)
			for _, name := range []string{"ssl", "mail"} {
				assert.Empty(t, h.stages[name].actions, name)
				rows := resultRows(result)[name]
				require.Len(t, rows, 1)
				assert.False(t, rows[0].Success)
				assert.Contains(t, strings.Join(rows[0].Errors, " "), "skipped")
			}
			for _, name := range independentStages {
				assert.Contains(t, h.stages[name].actions, action)
			}
		})
	}
}
