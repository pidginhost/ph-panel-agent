package orchestrator_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// staticStages are the provisioners a static node registers.
var staticStages = []string{"system", "web", "ssl"}

func staticTenant(id, username string) *agentv1.Tenant {
	return &agentv1.Tenant{
		Id: id, Username: username, Status: "active",
		Runtime: &agentv1.RuntimeConfig{Runtime: "static"},
		Domains: []*agentv1.Domain{{
			Name: username + ".example.com", SslEnabled: true,
			StaticSite: &agentv1.StaticSite{Site: username + ".example.com"},
		}},
	}
}

// staticOrchestrator returns the orchestrator of a static node with one
// recorder per stage.
func staticOrchestrator() (*orchestrator.Orchestrator, map[string]*recordingProvisioner) {
	reg := provisioner.NewRegistry()
	stages := map[string]*recordingProvisioner{}
	for _, name := range staticStages {
		stages[name] = &recordingProvisioner{name: name}
		reg.Register(stages[name])
	}
	return orchestrator.New(reg, "/home", true, true, false).WithStaticProfile(), stages
}

// staticMisfits are accounts a static node cannot serve, each with what the
// refusal names.
var staticMisfits = []struct {
	name   string
	change func(*agentv1.Tenant)
	want   string
}{
	{"runtime php", func(t *agentv1.Tenant) { t.Runtime.Runtime = "php" }, `static node: alice: runtime "php"`},
	{"runtime empty", func(t *agentv1.Tenant) { t.Runtime.Runtime = "" }, "static node: alice: no runtime"},
	{"runtime missing", func(t *agentv1.Tenant) { t.Runtime = nil }, "static node: alice: no runtime"},
	{"mailbox", func(t *agentv1.Tenant) {
		t.Emails = []*agentv1.EmailAccount{{Address: "private@alice.example.com"}}
	}, "static node: alice: mailboxes"},
	{"forwarder", func(t *agentv1.Tenant) {
		t.Forwarders = []*agentv1.EmailForwarder{{Source: "private@alice.example.com", Destination: "private@example.net"}}
	}, "static node: alice: forwarders"},
	{"database", func(t *agentv1.Tenant) {
		t.Databases = []*agentv1.Database{{Name: "alice_private", Engine: "mariadb", Username: "alice_private"}}
	}, "static node: alice: databases"},
	{"database user", func(t *agentv1.Tenant) {
		t.DatabaseUsers = []*agentv1.DatabaseUser{{Username: "alice_private", Engine: "mariadb"}}
	}, "static node: alice: database users"},
	{"cron job", func(t *agentv1.Tenant) {
		t.CronJobs = []*agentv1.CronJob{{Id: "c1", Schedule: "* * * * *", Command: "private"}}
	}, "static node: alice: cron jobs"},
	{"subdomain", func(t *agentv1.Tenant) {
		t.Subdomains = []*agentv1.Subdomain{{Name: "private.alice.example.com"}}
	}, "static node: alice: subdomains"},
	{"domain without a static site", func(t *agentv1.Tenant) {
		t.Domains = append(t.Domains, &agentv1.Domain{Name: "private.example.org"})
	}, "static node: alice: a domain without a static site"},
	{"several", func(t *agentv1.Tenant) {
		t.Runtime.Runtime = "php"
		t.CronJobs = []*agentv1.CronJob{{Id: "c1"}}
	}, `static node: alice: runtime "php", cron jobs`},
}

// refusals returns the errors of every failed row of result.
func refusals(result *agentv1.SyncResult) []string {
	var errs []string
	for _, r := range result.GetResults() {
		if !r.GetSuccess() {
			errs = append(errs, r.GetErrors()...)
		}
	}
	return errs
}

func TestStaticProfileRefuses(t *testing.T) {
	for _, tc := range staticMisfits {
		t.Run(tc.name, func(t *testing.T) {
			bad, good := staticTenant("t1", "alice"), staticTenant("t2", "bob")
			tc.change(bad)
			desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{bad, good}}

			t.Run("sync", func(t *testing.T) {
				// New to the node, changed and suspended: every branch of the diff.
				suspended := proto.Clone(bad).(*agentv1.Tenant)
				suspended.Status = "suspended"
				for name, state := range map[string][2]*agentv1.DesiredState{
					"create":  {nil, desired},
					"update":  {{Tenants: []*agentv1.Tenant{staticTenant("t1", "alice")}}, desired},
					"suspend": {{Tenants: []*agentv1.Tenant{staticTenant("t1", "alice")}}, {Tenants: []*agentv1.Tenant{suspended, good}}},
					"resume":  {{Tenants: []*agentv1.Tenant{suspended}}, desired},
				} {
					t.Run(name, func(t *testing.T) {
						o, stages := staticOrchestrator()
						result, err := o.Sync(t.Context(), state[0], state[1])
						require.NoError(t, err)
						assert.False(t, result.GetSuccess())
						assert.Equal(t, []string{tc.want}, refusals(result))
						for _, stage := range staticStages {
							assert.Equal(t, []string{"provision:bob"}, stages[stage].actions, stage)
						}
					})
				}
			})
			t.Run("reconcile", func(t *testing.T) {
				o, stages := staticOrchestrator()
				result, err := o.Reconcile(t.Context(), desired)
				require.NoError(t, err)
				assert.False(t, result.GetSuccess())
				assert.Equal(t, []string{tc.want}, refusals(result))
				assert.Equal(t, []string{"provision:bob"}, stages["web"].actions)
			})
			t.Run("reconcile one", func(t *testing.T) {
				o, stages := staticOrchestrator()
				_, err := o.ReconcileTenant(t.Context(), desired, "t1")
				require.ErrorIs(t, err, orchestrator.ErrStaticProfile)
				require.EqualError(t, err, tc.want)
				result, err := o.ReconcileTenant(t.Context(), desired, "t2")
				require.NoError(t, err)
				assert.True(t, result.GetSuccess())
				assert.Equal(t, []string{"provision:bob"}, stages["system"].actions)
			})
			t.Run("other nodes", func(t *testing.T) {
				reg := provisioner.NewRegistry()
				require.NoError(t, orchestrator.New(reg, "/home", true, true, true).CheckTenant(bad))
			})
		})
	}
}

func TestStaticProfileNamesAnAccountWithoutUsername(t *testing.T) {
	o, _ := staticOrchestrator()
	require.EqualError(t, o.CheckTenant(&agentv1.Tenant{Id: "t1"}), "static node: t1: no runtime")
}

func TestStaticProfileServesValidAccount(t *testing.T) {
	active := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{staticTenant("t1", "alice")}}
	suspended := proto.Clone(active).(*agentv1.DesiredState)
	suspended.Tenants[0].Status = "suspended"

	o, stages := staticOrchestrator()
	for _, step := range [][2]*agentv1.DesiredState{{nil, active}, {active, suspended}, {suspended, active}, {active, {}}} {
		result, err := o.Sync(t.Context(), step[0], step[1])
		require.NoError(t, err)
		assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	}
	for _, stage := range staticStages {
		assert.Equal(t, []string{"provision:alice", "suspend:alice", "resume:alice", "deprovision:alice"}, stages[stage].actions, stage)
	}
}

// A removal needs none of the provisioners a static node lacks, whatever the
// stored account still lists.
func TestStaticProfileAllowsRemoval(t *testing.T) {
	for _, tc := range staticMisfits {
		t.Run(tc.name, func(t *testing.T) {
			stored := staticTenant("t1", "alice")
			tc.change(stored)
			o, stages := staticOrchestrator()
			result, err := o.Sync(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{stored}}, &agentv1.DesiredState{})
			require.NoError(t, err)
			assert.True(t, result.GetSuccess(), "%v", result.GetResults())
			for _, stage := range staticStages {
				assert.Equal(t, []string{"deprovision:alice"}, stages[stage].actions, stage)
			}
		})
	}
}

// Taking the last misfit off an account makes it valid. What was taken off
// has no provisioner here, and that must not fail the change.
func TestStaticProfileAppliesAccountThatFitsAgain(t *testing.T) {
	for _, tc := range staticMisfits {
		t.Run(tc.name, func(t *testing.T) {
			stored := staticTenant("t1", "alice")
			tc.change(stored)
			o, stages := staticOrchestrator()
			result, err := o.Sync(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{stored}},
				&agentv1.DesiredState{Tenants: []*agentv1.Tenant{staticTenant("t1", "alice")}})
			require.NoError(t, err)
			assert.True(t, result.GetSuccess(), "%v", result.GetResults())
			assert.Equal(t, []string{"provision:alice"}, stages["web"].actions)
		})
	}
}

func TestSplitRefused(t *testing.T) {
	bad := staticTenant("t1", "alice")
	bad.Emails = []*agentv1.EmailAccount{{Address: "a@alice.example.com"}}
	desired := &agentv1.DesiredState{NodeId: "n1", Hostname: "static1", Tenants: []*agentv1.Tenant{
		// The second entry of an id that has a refused one goes with it: the
		// caller leaves that id alone as a whole.
		staticTenant("t1", "alice"), bad, staticTenant("t2", "bob"),
	}}
	before := proto.Clone(desired)
	o, _ := staticOrchestrator()

	accepted, refused := o.SplitRefused(desired)
	assert.True(t, proto.Equal(before, desired), "the request is not changed")
	assert.True(t, proto.Equal(&agentv1.DesiredState{NodeId: "n1", Hostname: "static1",
		Tenants: []*agentv1.Tenant{staticTenant("t2", "bob")}}, accepted))
	assert.True(t, refused.Has("t1"))
	assert.False(t, refused.Has("t2"))

	result := &agentv1.SyncResult{Success: true}
	refused.Report(result)
	assert.False(t, result.GetSuccess())
	assert.Equal(t, []string{"static node: alice: mailboxes"}, refusals(result))

	desired.Tenants = desired.Tenants[2:]
	accepted, refused = o.SplitRefused(desired)
	assert.Same(t, desired, accepted)
	result = &agentv1.SyncResult{Success: true}
	refused.Report(result)
	assert.True(t, proto.Equal(&agentv1.SyncResult{Success: true}, result))
}
