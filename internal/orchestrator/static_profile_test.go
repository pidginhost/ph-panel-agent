package orchestrator_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// staticStages are the provisioners a static node with DNS off registers.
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
				suspended := proto.Clone(bad).(*agentv1.Tenant)
				suspended.Status = "suspended"
				for name, state := range map[string][2]*agentv1.DesiredState{
					"create":           {nil, desired},
					"create suspended": {nil, {Tenants: []*agentv1.Tenant{suspended, good}}},
					"update":           {{Tenants: []*agentv1.Tenant{staticTenant("t1", "alice")}}, desired},
					"resume":           {{Tenants: []*agentv1.Tenant{suspended}}, desired},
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
			t.Run("reconcile suspended", func(t *testing.T) {
				suspended := proto.Clone(bad).(*agentv1.Tenant)
				suspended.Status = "suspended"
				stored := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{suspended}}
				o, stages := staticOrchestrator()
				result, err := o.Reconcile(t.Context(), stored)
				require.NoError(t, err)
				assert.True(t, result.GetSuccess(), "%v", result.GetResults())
				result, err = o.ReconcileTenant(t.Context(), stored, "t1")
				require.NoError(t, err)
				assert.True(t, result.GetSuccess(), "%v", result.GetResults())
				for _, stage := range staticStages {
					assert.Equal(t, []string{"suspend:alice", "suspend:alice"}, stages[stage].actions, stage)
				}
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

	accepted, refused := o.SplitRefused(nil, desired)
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
	accepted, refused = o.SplitRefused(nil, desired)
	assert.Same(t, desired, accepted)
	result = &agentv1.SyncResult{Success: true}
	refused.Report(result)
	assert.True(t, proto.Equal(&agentv1.SyncResult{Success: true}, result))
}

// Suspending closes the websites of an account whatever else is wrong with
// it. Nothing but the status is taken over.
func TestStaticProfileSuspendsMisfits(t *testing.T) {
	for _, tc := range staticMisfits {
		t.Run(tc.name, func(t *testing.T) {
			misfit := staticTenant("t1", "alice")
			tc.change(misfit)
			suspended := proto.Clone(misfit).(*agentv1.Tenant)
			suspended.Status = "suspended"

			t.Run("stored", func(t *testing.T) {
				o, stages := staticOrchestrator()
				current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{misfit}}
				desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{suspended}}
				accepted, refused := o.SplitRefused(current, desired)
				assert.False(t, refused.Has("t1"))
				assert.True(t, proto.Equal(desired, accepted))
				result, err := o.Sync(t.Context(), current, desired)
				require.NoError(t, err)
				assert.True(t, result.GetSuccess(), "%v", result.GetResults())
				for _, stage := range staticStages {
					assert.Equal(t, []string{"suspend:alice"}, stages[stage].actions, stage)
				}
			})
			t.Run("with the change that does not fit", func(t *testing.T) {
				o, stages := staticOrchestrator()
				current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{staticTenant("t1", "alice")}}
				accepted, refused := o.SplitRefused(current, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{suspended}})
				assert.False(t, refused.Has("t1"))
				want := staticTenant("t1", "alice")
				want.Status = "suspended"
				assert.True(t, proto.Equal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{want}}, accepted), "%v", accepted)

				result, err := o.Sync(t.Context(), current, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{suspended}})
				require.NoError(t, err)
				assert.False(t, result.GetSuccess())
				require.Len(t, refusals(result), 1)
				assert.Contains(t, refusals(result)[0], tc.want+"; suspension only, not applied: ")
				assert.NotContains(t, refusals(result)[0], "private")
				for _, stage := range staticStages {
					assert.Equal(t, []string{"suspend:alice"}, stages[stage].actions, stage)
				}
			})
		})
	}
}

// Nothing on a static node touches a database server, so what another account
// records there must not keep a website online.
func TestStaticProfileSuspendsDespiteDatabaseConflict(t *testing.T) {
	database := []*agentv1.Database{{Name: "shared_db", Engine: "mariadb", Username: "shared_db"}}
	alice, bob := staticTenant("t1", "alice"), staticTenant("t2", "bob")
	alice.Databases, bob.Databases = database, database
	current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{alice, bob}}
	desired := proto.Clone(current).(*agentv1.DesiredState)
	desired.Tenants[0].Status = "suspended"

	o, stages := staticOrchestrator()
	require.NoError(t, o.AdmitDatabases(t.Context(), nil, current, desired, "t1"))
	result, err := o.ReconcileTenant(t.Context(), desired, "t1")
	require.NoError(t, err)
	assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	assert.Equal(t, []string{"suspend:alice"}, stages["web"].actions)
}

// A domain stays with the account this node still serves it for.
func TestStaticProfileKeepsNamesOfRefusedAccounts(t *testing.T) {
	site := func(name string, aliases ...string) *agentv1.Domain {
		return &agentv1.Domain{Name: name, Aliases: aliases, StaticSite: &agentv1.StaticSite{Site: "site"}}
	}
	const taken = "static node: bob: a domain another account still holds"
	for _, tc := range []struct {
		name       string
		status     string // asked for alice
		storedName *agentv1.Domain
		takenName  *agentv1.Domain
		wantAlice  string
	}{
		{"domain", "active", site("moved.example.com"), site("Moved.example.com"), "static node: alice: cron jobs"},
		{"alias", "active", site("a.example.com", "moved.example.com"), site("moved.example.com"), "static node: alice: cron jobs"},
		{"as alias", "active", site("moved.example.com"), site("b.example.com", "moved.example.com"), "static node: alice: cron jobs"},
		{"suspended", "suspended", site("moved.example.com"), site("moved.example.com"),
			"static node: alice: cron jobs; suspension only, not applied: domains, cron jobs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
				staticTenant("t1", "alice"), staticTenant("t2", "bob"), staticTenant("t3", "carol"), staticTenant("t4", "dave"),
			}}
			stored.Tenants[0].Domains = append(stored.Tenants[0].Domains, tc.storedName)
			desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
				// In this order each refusal is found after the account before it.
				staticTenant("t4", "dave"), staticTenant("t3", "carol"), staticTenant("t2", "bob"), staticTenant("t1", "alice"),
			}}
			desired.Tenants[3].Status = tc.status
			desired.Tenants[3].CronJobs = []*agentv1.CronJob{{Id: "c1"}}
			// bob gives his first domain to carol and takes the one of alice.
			desired.Tenants[2].Domains = []*agentv1.Domain{tc.takenName}
			desired.Tenants[1].Domains = append(desired.Tenants[1].Domains, site("bob.example.com"))

			o, _ := staticOrchestrator()
			accepted, refused := o.SplitRefused(stored, desired)
			assert.True(t, refused.Has("t2"))
			assert.True(t, refused.Has("t3"), "bob keeps the domain carol was to get")
			assert.False(t, refused.Has("t4"))
			assert.Equal(t, tc.status == "active", refused.Has("t1"))
			result := &agentv1.SyncResult{}
			refused.Report(result)
			assert.Equal(t, []string{tc.wantAlice, taken, "static node: carol: a domain another account still holds"}, refusals(result))
			assert.Len(t, accepted.GetTenants(), map[string]int{"active": 1, "suspended": 2}[tc.status])
		})
	}
	t.Run("both stored it", func(t *testing.T) {
		stored := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{staticTenant("t1", "alice"), staticTenant("t2", "bob")}}
		stored.Tenants[1].Domains[0].Name = "alice.example.com"
		desired := proto.Clone(stored).(*agentv1.DesiredState)
		desired.Tenants[0].Runtime.Runtime = "php"
		o, _ := staticOrchestrator()
		_, refused := o.SplitRefused(stored, desired)
		assert.False(t, refused.Has("t2"), "bob takes nothing new")
	})
	t.Run("suspended as well", func(t *testing.T) {
		stored := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{staticTenant("t1", "alice"), staticTenant("t2", "bob")}}
		desired := proto.Clone(stored).(*agentv1.DesiredState)
		desired.Tenants[0].Runtime.Runtime = "php"
		desired.Tenants[1].Status = "suspended"
		desired.Tenants[1].Domains[0].Name = "alice.example.com"
		o, _ := staticOrchestrator()
		accepted, refused := o.SplitRefused(stored, desired)
		assert.False(t, refused.Has("t2"))
		want := staticTenant("t2", "bob")
		want.Status = "suspended"
		assert.True(t, proto.Equal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{want}}, accepted), "%v", accepted)
		result := &agentv1.SyncResult{}
		refused.Report(result)
		assert.Equal(t, []string{`static node: alice: runtime "php"`, taken + "; suspension only, not applied: domains"}, refusals(result))
	})
}

// zoneCall is what the dns stage was given in one call.
type zoneCall struct {
	action           string
	domains, removed []string
}

// zoneStage records the zones the dns stage is asked about and fails with err.
type zoneStage struct {
	calls []zoneCall
	err   error
}

func (z *zoneStage) Name() string { return "dns" }

func (z *zoneStage) record(action string, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	z.calls = append(z.calls, zoneCall{action, domainInfoNames(t.Domains), domainInfoNames(t.RemovedDomains)})
	if z.err != nil {
		return nil, z.err
	}
	return &provisioner.Result{}, nil
}

func (z *zoneStage) Provision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return z.record("provision", t)
}

func (z *zoneStage) Deprovision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return z.record("deprovision", t)
}

func (z *zoneStage) Suspend(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return z.record("suspend", t)
}

func (z *zoneStage) Resume(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return z.record("resume", t)
}

func (z *zoneStage) Validate(context.Context) error { return nil }

func domainInfoNames(domains []provisioner.DomainInfo) []string {
	var names []string
	for _, d := range domains {
		names = append(names, d.Name)
	}
	return names
}

// openZoneStore opens the state store of a static node at path.
func openZoneStore(t *testing.T, path string) *state.Store {
	t.Helper()
	store, err := state.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// staticZoneOrchestrator returns the orchestrator of a static node with a dns
// provisioner registered, serving zones if dnsEnabled.
func staticZoneOrchestrator(t *testing.T, dnsEnabled bool) (*orchestrator.Orchestrator, map[string]*recordingProvisioner, *zoneStage) {
	reg := provisioner.NewRegistry()
	stages := map[string]*recordingProvisioner{}
	for _, name := range staticStages {
		stages[name] = &recordingProvisioner{name: name}
		reg.Register(stages[name])
	}
	zones := &zoneStage{}
	reg.Register(zones)
	store := openZoneStore(t, filepath.Join(t.TempDir(), "state.db"))
	o := orchestrator.New(reg, "/home", true, true, dnsEnabled).WithStaticProfile().WithZoneRecord(store)
	return o, stages, zones
}

// zoneTenant is a static account with a zone for phost.example and a site,
// other.example, without one.
func zoneTenant() *agentv1.Tenant {
	t := staticTenant("t1", "alice")
	t.Domains = []*agentv1.Domain{
		{
			Name: "phost.example", SslEnabled: true,
			StaticSite: &agentv1.StaticSite{Site: "phost.example"},
			DnsRecords: []*agentv1.DNSRecord{{Name: "@", Type: "NS", Data: "ns1.phost.example.", Ttl: 3600}},
		},
		{Name: "other.example", SslEnabled: true, StaticSite: &agentv1.StaticSite{Site: "other.example"}},
	}
	return t
}

func TestStaticProfileProvisionsOnlyZonesWithRecords(t *testing.T) {
	suspended := zoneTenant()
	suspended.Status = "suspended"
	for _, tc := range []struct {
		name    string
		current *agentv1.DesiredState
		desired *agentv1.DesiredState
		action  string
	}{
		{"create", nil, stateOf(zoneTenant()), "provision"},
		{"create suspended", nil, stateOf(suspended), "provision"},
		{"update", stateOf(staticTenant("t1", "alice")), stateOf(zoneTenant()), "provision"},
		{"resume", stateOf(suspended), stateOf(zoneTenant()), "resume"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, stages, zones := staticZoneOrchestrator(t, true)
			result, err := o.Sync(t.Context(), tc.current, tc.desired)
			require.NoError(t, err)
			assert.True(t, result.GetSuccess(), "%v", result.GetResults())
			require.NotEmpty(t, zones.calls)
			assert.Equal(t, tc.action, zones.calls[0].action)
			assert.Equal(t, []string{"phost.example"}, zones.calls[0].domains)
			if tc.name != "create suspended" {
				// ssl runs after dns and still sees every site.
				for _, stage := range []string{"web", "ssl"} {
					require.Len(t, stages[stage].tenants, 1, stage)
					assert.Equal(t, []string{"phost.example", "other.example"},
						domainInfoNames(stages[stage].tenants[0].Domains), stage)
				}
			}
		})
	}
	t.Run("reconcile", func(t *testing.T) {
		o, _, zones := staticZoneOrchestrator(t, true)
		result, err := o.Reconcile(t.Context(), stateOf(zoneTenant(), staticTenant("t2", "bob")))
		require.NoError(t, err)
		assert.True(t, result.GetSuccess(), "%v", result.GetResults())
		// bob has no zone, so dns is not called for him.
		assert.Equal(t, []zoneCall{{action: "provision", domains: []string{"phost.example"}}}, zones.calls)
	})
}

func TestStaticProfileWithoutDNSRunsNoDNSStage(t *testing.T) {
	suspended := zoneTenant()
	suspended.Status = "suspended"
	o, stages, zones := staticZoneOrchestrator(t, false)
	for _, step := range [][2]*agentv1.DesiredState{
		{nil, stateOf(zoneTenant())},
		{stateOf(zoneTenant()), stateOf(suspended)},
		{stateOf(suspended), stateOf(zoneTenant())},
		{stateOf(zoneTenant()), stateOf()},
	} {
		result, err := o.Sync(t.Context(), step[0], step[1])
		require.NoError(t, err)
		assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	}
	assert.Empty(t, zones.calls)
	assert.Len(t, stages["web"].actions, 4)
}

// The zone of a removed domain goes, although the removal carries no records.
func TestStaticProfileDropsZoneOfRemovedDomain(t *testing.T) {
	kept := zoneTenant()
	kept.Domains = kept.Domains[1:]
	suspended := proto.Clone(kept).(*agentv1.Tenant)
	suspended.Status = "suspended"
	for _, tc := range []struct {
		name    string
		desired *agentv1.DesiredState
		want    zoneCall
	}{
		{"domain", stateOf(kept), zoneCall{action: "provision", removed: []string{"phost.example"}}},
		{"domain and suspension", stateOf(suspended), zoneCall{action: "suspend", removed: []string{"phost.example"}}},
		// other.example never had a zone.
		{"account", stateOf(), zoneCall{action: "deprovision", domains: []string{"phost.example"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, _, zones := staticZoneOrchestrator(t, true)
			_, err := o.Sync(t.Context(), nil, stateOf(zoneTenant()))
			require.NoError(t, err)
			zones.calls = nil
			result, err := o.Sync(t.Context(), stateOf(zoneTenant()), tc.desired)
			require.NoError(t, err)
			assert.True(t, result.GetSuccess(), "%v", result.GetResults())
			assert.Equal(t, []zoneCall{tc.want}, zones.calls)
		})
	}
}

func TestStaticProfileKeepsZoneOnSuspend(t *testing.T) {
	suspended := zoneTenant()
	suspended.Status = "suspended"
	o, _, zones := staticZoneOrchestrator(t, true)
	result, err := o.Sync(t.Context(), stateOf(zoneTenant()), stateOf(suspended))
	require.NoError(t, err)
	assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	result, err = o.Reconcile(t.Context(), stateOf(suspended))
	require.NoError(t, err)
	assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	want := zoneCall{action: "suspend", domains: []string{"phost.example"}}
	assert.Equal(t, []zoneCall{want, want}, zones.calls)
}

func TestStaticProfileServesSitesWhenDNSFails(t *testing.T) {
	o, stages, zones := staticZoneOrchestrator(t, true)
	zones.err = errors.New("knot is not running")
	result, err := o.Sync(t.Context(), nil, stateOf(zoneTenant()))
	require.NoError(t, err)
	assert.False(t, result.GetSuccess())
	rows := map[string]bool{}
	for _, r := range result.GetResults() {
		rows[r.GetName()] = r.GetSuccess()
	}
	assert.Equal(t, map[string]bool{"system": true, "web": true, "dns": false, "ssl": true}, rows)
	assert.Equal(t, []string{"knot is not running"}, refusals(result))
	for _, stage := range staticStages {
		assert.Equal(t, []string{"provision:alice"}, stages[stage].actions, stage)
	}
}
