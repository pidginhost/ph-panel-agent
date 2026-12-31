package orchestrator_test

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// zoneNode is a static node with DNS and its state store.
type zoneNode struct {
	o      *orchestrator.Orchestrator
	store  *state.Store
	stages map[string]*recordingProvisioner
	zones  *zoneStage
}

func newZoneNode(t *testing.T, store *state.Store) *zoneNode {
	t.Helper()
	reg := provisioner.NewRegistry()
	n := &zoneNode{store: store, stages: map[string]*recordingProvisioner{}, zones: &zoneStage{}}
	for _, name := range staticStages {
		n.stages[name] = &recordingProvisioner{name: name}
		reg.Register(n.stages[name])
	}
	reg.Register(n.zones)
	n.o = orchestrator.New(reg, "/home", true, true, true).WithStaticProfile().WithZoneRecord(store)
	return n
}

// apply saves desired as the panel's change to account t1, the way the server
// does: it marks a removal first and keeps what a failed change left undone.
func (n *zoneNode) apply(t *testing.T, desired *agentv1.DesiredState) *agentv1.SyncResult {
	t.Helper()
	stored, err := orchestrator.LoadDesiredState(n.store)
	require.NoError(t, err)
	if stored == nil {
		require.NoError(t, orchestrator.SaveDesiredState(n.store, stateOf()))
		stored = stateOf()
	}
	before, err := orchestrator.WithPending(n.store, stored, desired, "t1")
	require.NoError(t, err)
	deleting := len(desired.GetTenants()) == 0
	if deleting {
		require.NoError(t, orchestrator.MarkRemovals(n.store, stored, desired))
	}
	n.zones.calls = nil
	result, err := n.o.Sync(t.Context(), before, desired)
	require.NoError(t, err)
	switch {
	case result.GetSuccess():
		require.NoError(t, orchestrator.FinishChange(n.store, before, desired, "t1", true))
	case !deleting:
		require.NoError(t, orchestrator.FinishChange(n.store, before, desired, "t1", false))
	}
	return result
}

// storedKeys returns the keys of a bucket of the node's store.
func storedKeys(t *testing.T, store *state.Store, bucket string) []string {
	t.Helper()
	var keys []string
	require.NoError(t, store.ForEach(bucket, func(key, _ []byte) error {
		keys = append(keys, string(key))
		return nil
	}))
	return keys
}

func storedTenants(t *testing.T, store *state.Store) []*agentv1.Tenant {
	t.Helper()
	stored, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	return stored.GetTenants()
}

func rowSuccess(result *agentv1.SyncResult) map[string]bool {
	rows := map[string]bool{}
	for _, r := range result.GetResults() {
		rows[r.GetName()] = r.GetSuccess()
	}
	return rows
}

// withoutRecords is zoneTenant after a push that no longer carries the records.
func withoutRecords() *agentv1.Tenant {
	t := zoneTenant()
	t.Domains[0].DnsRecords = nil
	return t
}

var errKnotDown = errors.New("knot is not running")

func newStore(t *testing.T) *state.Store {
	t.Helper()
	return openZoneStore(t, filepath.Join(t.TempDir(), "state.db"))
}

func TestStaticZonesRecordTheZonesGiven(t *testing.T) {
	n := newZoneNode(t, newStore(t))
	tenant := zoneTenant()
	tenant.Domains[0].Name = "PHost.Example."
	require.True(t, n.apply(t, stateOf(tenant)).GetSuccess())
	assert.Equal(t, []string{"phost.example"}, storedKeys(t, n.store, "static_zones"))
}

// A deletion nothing retries must not wait for a DNS server it does not need.
func TestStaticZonesDeleteAccountWithoutZoneWhileDNSFails(t *testing.T) {
	n := newZoneNode(t, newStore(t))
	require.True(t, n.apply(t, stateOf(staticTenant("t1", "alice"))).GetSuccess())
	n.zones.err = errKnotDown

	result := n.apply(t, stateOf())
	assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	assert.Empty(t, n.zones.calls)
	for _, r := range result.GetResults() {
		if r.GetName() == "dns" {
			assert.Zero(t, r.GetChanged())
		}
	}
	// Nothing is left that would keep the username from a new account.
	assert.Empty(t, storedTenants(t, n.store))
}

func TestStaticZonesDeleteAccountWithZoneWhileDNSFails(t *testing.T) {
	n := newZoneNode(t, newStore(t))
	require.True(t, n.apply(t, stateOf(zoneTenant())).GetSuccess())
	n.zones.err = errKnotDown

	result := n.apply(t, stateOf())
	assert.False(t, result.GetSuccess())
	assert.Equal(t, map[string]bool{"system": true, "web": true, "dns": false, "ssl": true}, rowSuccess(result))
	assert.Equal(t, []string{"phost.example"}, storedKeys(t, n.store, "static_zones"))
	require.Len(t, storedTenants(t, n.store), 1)
	assert.Equal(t, orchestrator.Removing, storedTenants(t, n.store)[0].GetStatus())

	n.zones.err = nil
	result = n.apply(t, stateOf())
	assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	assert.Equal(t, []zoneCall{{action: "deprovision", domains: []string{"phost.example"}}}, n.zones.calls)
	assert.Empty(t, storedKeys(t, n.store, "static_zones"))
	assert.Empty(t, storedTenants(t, n.store))
}

func TestStaticZonesRemoveDomainWithoutZoneWhileDNSFails(t *testing.T) {
	n := newZoneNode(t, newStore(t))
	require.True(t, n.apply(t, stateOf(staticTenant("t1", "alice"))).GetSuccess())
	n.zones.err = errKnotDown

	moved := staticTenant("t1", "alice")
	moved.Domains[0].Name = "new.example.com"
	result := n.apply(t, stateOf(moved))
	assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	assert.Empty(t, n.zones.calls)
	assert.Empty(t, storedKeys(t, n.store, "pending_changes"))
}

// The record, not the last state, says which zones are here.
func TestStaticZonesRemoveDomainThatLostItsRecords(t *testing.T) {
	gone := withoutRecords()
	gone.Domains = gone.Domains[1:]
	for name, desired := range map[string]*agentv1.DesiredState{"domain": stateOf(gone), "account": stateOf()} {
		t.Run(name, func(t *testing.T) {
			n := newZoneNode(t, newStore(t))
			require.True(t, n.apply(t, stateOf(zoneTenant())).GetSuccess())
			require.True(t, n.apply(t, stateOf(withoutRecords())).GetSuccess())
			assert.Empty(t, n.zones.calls, "nothing to create or delete")

			require.True(t, n.apply(t, desired).GetSuccess())
			require.Len(t, n.zones.calls, 1)
			assert.Equal(t, []string{"phost.example"}, slices.Concat(n.zones.calls[0].domains, n.zones.calls[0].removed))
			assert.Empty(t, storedKeys(t, n.store, "static_zones"))
		})
	}
}

// A removal that failed is retried: the record still names the zone.
func TestStaticZonesRetryFailedDomainRemoval(t *testing.T) {
	n := newZoneNode(t, newStore(t))
	require.True(t, n.apply(t, stateOf(zoneTenant())).GetSuccess())
	gone := zoneTenant()
	gone.Domains = gone.Domains[1:]
	n.zones.err = errKnotDown
	assert.False(t, n.apply(t, stateOf(gone)).GetSuccess())
	assert.Equal(t, []string{"phost.example"}, storedKeys(t, n.store, "static_zones"))

	n.zones.err, n.zones.calls = nil, nil
	result, err := n.o.ReconcilePending(t.Context(), n.store, stateOf(gone), "t1", true)
	require.NoError(t, err)
	require.True(t, result.GetSuccess(), "%v", result.GetResults())
	assert.Equal(t, []zoneCall{{action: "provision", removed: []string{"phost.example"}}}, n.zones.calls)
	assert.Empty(t, storedKeys(t, n.store, "static_zones"))
}

func TestStaticZonesRecordSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	store := openZoneStore(t, path)
	require.True(t, newZoneNode(t, store).apply(t, stateOf(zoneTenant())).GetSuccess())
	require.True(t, newZoneNode(t, store).apply(t, stateOf(withoutRecords())).GetSuccess())
	require.NoError(t, store.Close())

	n := newZoneNode(t, openZoneStore(t, path))
	require.True(t, n.apply(t, stateOf()).GetSuccess())
	assert.Equal(t, []zoneCall{{action: "deprovision", domains: []string{"phost.example"}}}, n.zones.calls)
}

// The intent is saved first, so a creation that stops halfway is not lost.
func TestStaticZonesRecordNameOfFailedCreation(t *testing.T) {
	n := newZoneNode(t, newStore(t))
	n.zones.err = errKnotDown
	assert.False(t, n.apply(t, stateOf(zoneTenant())).GetSuccess())
	assert.Equal(t, []string{"phost.example"}, storedKeys(t, n.store, "static_zones"))
}

func TestStaticZonesFailWithoutRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	require.NoError(t, openZoneStore(t, path).Close())
	readOnly, err := state.OpenReadOnly(path, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = readOnly.Close() })

	n := newZoneNode(t, readOnly)
	result, err := n.o.Sync(t.Context(), nil, stateOf(zoneTenant()))
	require.NoError(t, err)
	assert.False(t, result.GetSuccess())
	assert.Equal(t, map[string]bool{"system": true, "web": true, "dns": false, "ssl": true}, rowSuccess(result))
	assert.Empty(t, n.zones.calls, "no zone without its record")
}

// A zone another account still holds is neither deleted nor forgotten.
func TestStaticZonesKeepZoneHeldByAnotherAccount(t *testing.T) {
	n := newZoneNode(t, newStore(t))
	require.True(t, n.apply(t, stateOf(zoneTenant())).GetSuccess())
	n.zones.calls = nil

	ctx := provisioner.WithKeptSites(t.Context(), provisioner.KeptSites{Zones: map[string]bool{"phost.example": true}})
	result, err := n.o.Sync(ctx, stateOf(zoneTenant()), stateOf())
	require.NoError(t, err)
	assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	assert.Empty(t, n.zones.calls)
	assert.Equal(t, []string{"phost.example"}, storedKeys(t, n.store, "static_zones"))
}

// A domain pushed again in another spelling is one zone, which stays.
func TestStaticZonesKeepRecordOfRespelledDomain(t *testing.T) {
	n := newZoneNode(t, newStore(t))
	require.True(t, n.apply(t, stateOf(zoneTenant())).GetSuccess())
	respelled := zoneTenant()
	respelled.Domains[0].Name = "PHost.Example"
	require.True(t, n.apply(t, stateOf(respelled)).GetSuccess())
	assert.Equal(t, []string{"phost.example"}, storedKeys(t, n.store, "static_zones"))
}

type secondaryZones string

func (z secondaryZones) IsManaged(string) (bool, error)        { return false, nil }
func (z secondaryZones) IsSecondary(zone string) (bool, error) { return zone == string(z), nil }

// The real Knot provisioner is asked to create and delete only the zones the
// static node was given.
func TestStaticZonesKnot(t *testing.T) {
	configured := map[string]bool{}
	var created, deleted []string
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		zone := ""
		if len(args) > 1 && strings.HasPrefix(args[1], "zone[") {
			zone = strings.TrimSuffix(strings.TrimPrefix(args[1], "zone["), "]")
		}
		switch {
		case args[0] == "conf-read" && zone != "" && !configured[zone]:
			return platform.CmdResult{ExitCode: 1, Stderr: "error: (invalid identifier)"}, nil
		case args[0] == "conf-set" && len(args) == 2:
			configured[zone] = true
			created = append(created, zone)
		case args[0] == "conf-unset" && zone != "" && !strings.Contains(args[1], "]."):
			delete(configured, zone)
			deleted = append(deleted, zone)
		}
		return platform.CmdResult{}, nil
	})
	reg := provisioner.NewRegistry()
	for _, name := range staticStages {
		reg.Register(&recordingProvisioner{name: name})
	}
	reg.Register(knot.NewProvisioner(exec).WithZoneRoles(secondaryZones("cluster.example")))
	o := orchestrator.New(reg, "/home", true, true, true).WithStaticProfile().WithZoneRecord(newStore(t))

	alice := zoneTenant()
	alice.Domains = append(alice.Domains, proto.Clone(alice.Domains[0]).(*agentv1.Domain))
	alice.Domains[2].Name = "cluster.example"
	bob := staticTenant("t2", "bob")

	// The cluster serves cluster.example from another node, so no zone of
	// it is made here.
	result, err := o.Sync(t.Context(), nil, stateOf(alice, bob))
	require.NoError(t, err)
	assert.False(t, result.GetSuccess())
	assert.Equal(t, []string{"phost.example"}, created)
	assert.Empty(t, deleted)

	calls := len(exec.History())
	result, err = o.Sync(t.Context(), stateOf(alice, bob), stateOf(alice))
	require.NoError(t, err)
	assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	assert.Len(t, exec.History(), calls, "an account without a zone needs no knotc")

	result, err = o.Sync(t.Context(), stateOf(alice), stateOf())
	require.NoError(t, err)
	assert.True(t, result.GetSuccess(), "%v", result.GetResults())
	assert.Equal(t, []string{"phost.example"}, deleted)
}
