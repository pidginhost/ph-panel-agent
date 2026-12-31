package main

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	panelv1 "github.com/pidginhost/ph-panel-agent/gen/proto/panel/v1"
	"github.com/pidginhost/ph-panel-agent/internal/dnscluster"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/ph-panel-agent/internal/server"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func openStateDB(t *testing.T, marker []byte) *state.Store {
	t.Helper()
	db, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	if marker != nil {
		require.NoError(t, db.Set("dns_cluster", "enrolled", marker))
	}
	return db
}

// ACME is built before the applier. Until the applier is handed over, the
// enrollment marker decides: standalone as before, or fail closed.
func TestClusterApplierRefBeforeTheApplierExists(t *testing.T) {
	for _, tc := range []struct {
		name   string
		marker []byte
		fails  bool
	}{
		{"never enrolled", nil, false},
		{"enrolled", []byte("1"), true},
		{"corrupt marker", []byte("x"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := newClusterApplierRef(openStateDB(t, tc.marker))
			secondary, sErr := ref.IsSecondary("example.com")
			gen, addrs, clustered, pErr := ref.PublisherAddrs()
			assert.False(t, secondary)
			assert.Zero(t, gen)
			assert.Nil(t, addrs)
			assert.False(t, clustered)
			if tc.fails {
				require.Error(t, sErr)
				require.Error(t, pErr)
			} else {
				require.NoError(t, sErr)
				require.NoError(t, pErr)
			}
		})
	}
}

func TestClusterApplierRefUsesTheApplierOnceSet(t *testing.T) {
	ref := newClusterApplierRef(openStateDB(t, nil))
	// An applier that cannot read its state key on an enrolled node.
	a := dnscluster.NewApplier(nil, nil, nil, nil, nil, nil, nil, "", nil).
		WithEnrollmentReader(func() (bool, error) { return true, nil })
	ref.set(a)
	_, _, _, err := ref.PublisherAddrs()
	require.Error(t, err, "the applier answers, not the never-enrolled marker")
	_, err = ref.IsSecondary("example.com")
	require.Error(t, err)
}

func TestTenantPrimaryZones(t *testing.T) {
	db := openStateDB(t, nil)
	zones, err := tenantPrimaryZones(db)(context.Background())
	require.NoError(t, err)
	assert.Empty(t, zones, "no desired state yet")

	require.NoError(t, orchestrator.SaveDesiredState(db, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "t1", Domains: []*agentv1.Domain{{Name: "Example.COM."}, {Name: "b.example"}}},
		{Id: "t2", Status: "suspended", Domains: []*agentv1.Domain{{Name: "a.example"}, {Name: "example.com"}}},
	}}))
	zones, err = tenantPrimaryZones(db)(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"a.example", "b.example", "example.com"}, zones)

	isTenant := tenantZoneCheck(tenantPrimaryZones(db))
	ok, err := isTenant("EXAMPLE.com.")
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = isTenant("other.example")
	require.NoError(t, err)
	assert.False(t, ok)

	require.NoError(t, db.Set("desired_state", "current", []byte("not a protobuf")))
	_, err = tenantPrimaryZones(db)(context.Background())
	require.Error(t, err)
	_, err = isTenant("example.com")
	require.Error(t, err, "an unreadable tenant list never allows a purge")
}

// staticZoneState is a static node holding a site without a zone, one whose
// domain carries records and one the node only has on record.
func staticZoneState(t *testing.T, profile string) *state.Store {
	t.Helper()
	db := openStateDB(t, nil)
	require.NoError(t, db.SetNodeProfile(profile))
	require.NoError(t, orchestrator.SaveDesiredState(db, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "t1", Domains: []*agentv1.Domain{
			{Name: "zoneless.example"},
			{Name: "records.example", DnsRecords: []*agentv1.DNSRecord{{Name: "@", Type: "NS", Data: "ns1.example."}}},
		}},
		{Id: "t2", Status: "suspended", Domains: []*agentv1.Domain{{Name: "Recorded.Example."}}},
	}}))
	require.NoError(t, db.Set("static_zones", "recorded.example", []byte("t2")))
	return db
}

func TestStaticNodeTenantPrimaryZones(t *testing.T) {
	for profile, want := range map[string][]string{
		"static": {"recorded.example", "records.example"},
		// Hosting and DNS-only nodes make a zone for every domain.
		"": {"recorded.example", "records.example", "zoneless.example"},
	} {
		t.Run("profile "+profile, func(t *testing.T) {
			db := staticZoneState(t, profile)
			zones, err := tenantPrimaryZones(db)(t.Context())
			require.NoError(t, err)
			assert.Equal(t, want, zones)

			held, err := tenantZoneCheck(tenantPrimaryZones(db))("zoneless.example")
			require.NoError(t, err)
			assert.Equal(t, profile == "", held)
		})
	}
}

// blankKnot is a knotc whose configuration holds only what it was told to set,
// enough for one cluster apply to read its own work back.
func blankKnot() *platform.MockExecutor {
	var sets [][]string
	run := func(args []string) (platform.CmdResult, error) {
		switch args[0] {
		case "conf-set":
			sets = append(sets, args[1:])
		case "conf-read":
			var out strings.Builder
			for _, set := range sets {
				section, rest, ok := strings.Cut(set[0], "[")
				if !ok {
					if name, found := strings.CutPrefix(set[0], args[1]+"."); found {
						fmt.Fprintf(&out, "%s.%s = %s\n", args[1], name, strings.Join(set[1:], " "))
					}
					continue
				}
				id, item, _ := strings.Cut(rest, "]")
				id = strings.TrimSuffix(id, ".")
				if section != args[1] {
					continue
				}
				field := "id"
				if section == "zone" || section == "key" {
					id += "."
				}
				if section == "zone" {
					field = "domain"
				}
				values := strings.Join(set[1:], " ")
				switch item = strings.TrimPrefix(item, "."); item {
				case "":
					fmt.Fprintf(&out, "%s.%s = %s\n", section, field, id)
					continue
				case "key":
					values += "."
				}
				fmt.Fprintf(&out, "%s[%s].%s = %s\n", section, id, item, values)
			}
			return platform.CmdResult{Stdout: out.String()}, nil
		}
		return platform.CmdResult{Stdout: "OK"}, nil
	}
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", run)
	exec.RegisterInputFunc("knotc", func(stdin string, _ []string) (platform.CmdResult, error) {
		var out strings.Builder
		for line := range strings.Lines(stdin) {
			if _, err := run(strings.Fields(line)); err != nil {
				return platform.CmdResult{}, err
			}
			out.WriteString("OK\n")
		}
		return platform.CmdResult{Stdout: out.String()}, nil
	})
	return exec
}

// A zoneless site kept on a static node does not stop the node from serving
// the zone its name has on another node.
func TestStaticNodeClusterAcceptsSecondaryOfZonelessDomain(t *testing.T) {
	const peer = "33333333-3333-4333-8333-333333333333"
	key := "phc-" + strings.ReplaceAll(peer, "-", "") + "-g1"
	db := staticZoneState(t, "static")
	enc, err := state.NewEncryptor(db, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key")})
	require.NoError(t, err)
	st, err := dnscluster.NewStore(db, enc)
	require.NoError(t, err)
	prov := knot.NewProvisioner(blankKnot()).WithOwnershipStore(st)
	managed, err := tenantPrimaryZones(db)(t.Context())
	require.NoError(t, err)

	result, _, err := prov.ApplyCluster(t.Context(), &dnscluster.Snapshot{
		NodeID:    "11111111-1111-4111-8111-111111111111",
		Keys:      map[string][]byte{key: []byte("0123456789abcdef0123456789abcdef")},
		Peers:     map[string]dnscluster.Peer{peer: {NodeID: peer, Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.5")}, Pins: [][]byte{bytes.Repeat([]byte{1}, 32)}}},
		Upstreams: map[string]string{peer: key},
		Secondaries: map[string]string{
			"zoneless.example": peer, "records.example": peer, "recorded.example": peer,
		},
		LocalAddrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
	}, managed, dnscluster.OwnedObjects{})
	require.NoError(t, err)
	assert.Equal(t, []string{"zoneless.example"}, result.Added)
	assert.Equal(t, []dnscluster.Conflict{
		{Zone: "recorded.example", Reason: dnscluster.ConflictLocalPrimary},
		{Zone: "records.example", Reason: dnscluster.ConflictLocalPrimary},
	}, result.Conflicts)
}

func TestRestartKnotReturnsOnceKnotdAnswers(t *testing.T) {
	t.Run("waits for knotd", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.Register("systemctl", platform.CmdResult{}, nil)
		statuses := 0
		exec.RegisterFunc("knotc", func([]string) (platform.CmdResult, error) {
			statuses++
			if statuses < 3 {
				return platform.CmdResult{ExitCode: 1, Stderr: "failed to connect to socket"}, nil
			}
			return platform.CmdResult{}, nil
		})
		require.NoError(t, restartKnot(exec, time.Second, time.Millisecond)(context.Background()))
		assert.Equal(t, 3, statuses)
		h := exec.History()
		assert.Equal(t, []string{"restart", "knot"}, h[0].Args)
		assert.Equal(t, []string{"status"}, h[1].Args)
	})
	t.Run("knotd never answers", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.Register("systemctl", platform.CmdResult{}, nil)
		exec.Register("knotc", platform.CmdResult{ExitCode: 1}, nil)
		err := restartKnot(exec, 20*time.Millisecond, time.Millisecond)(context.Background())
		require.ErrorContains(t, err, "knotd did not answer after the restart")
	})
	t.Run("restart fails", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.Register("systemctl", platform.CmdResult{ExitCode: 1, Stderr: "Job for knot.service failed"}, nil)
		err := restartKnot(exec, time.Second, time.Millisecond)(context.Background())
		require.ErrorContains(t, err, "systemctl restart knot")
		assert.Len(t, exec.History(), 1)
	})
}

// The applier reports the heartbeat identity from the cached prerequisite
// probe. Without the state key the node reports blocked either way, but
// only an enrolled node refuses issuance through local Knot.
func TestNewDNSClusterApplierWithoutStateKey(t *testing.T) {
	for _, tc := range []struct {
		name   string
		marker []byte
		state  panelv1.DNSClusterNodeState
		fails  bool
	}{
		{"never enrolled", nil, panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_BLOCKED, false},
		{"enrolled", []byte("1"), panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_BLOCKED, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openStateDB(t, tc.marker)
			probes := 0
			prereq := newDNSClusterIdentity(func(context.Context) dnscluster.Prerequisites {
				probes++
				return goodPrerequisites()
			}).prerequisites
			prov := knot.NewProvisioner(platform.NewMockExecutor())
			a := newDNSClusterApplier(prov, db, nil, "00000000-0000-4000-8000-000000000001", prereq, nil)
			id := a.Identity(context.Background())
			a.Identity(context.Background())
			assert.Equal(t, tc.state, id.GetState(), id.GetReason())
			assert.Equal(t, goodPrerequisites().Pin, id.GetTlsPin())
			assert.Equal(t, 1, probes, "the prerequisite cache is kept")
			_, _, _, err := a.PublisherAddrs()
			assert.Equal(t, tc.fails, err != nil)
		})
	}
}

func TestStartDNSClusterWiresServiceAndRef(t *testing.T) {
	db := openStateDB(t, nil)
	ref := newClusterApplierRef(db)
	prov := knot.NewProvisioner(platform.NewMockExecutor())
	svc := &fakeClusterService{}
	a := newDNSClusterApplier(prov, db, nil, "00000000-0000-4000-8000-000000000001",
		func(context.Context) dnscluster.Prerequisites { return goodPrerequisites() }, nil)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	startDNSCluster(func(fn func(context.Context)) { wg.Go(func() { fn(ctx) }) }, a, svc, ref)
	assert.Same(t, a, svc.applier)
	assert.Same(t, a, ref.applier.Load())
	cancel()
	wg.Wait() // the periodic verification stops with the agent
}

type fakeClusterService struct{ applier server.ClusterApplier }

func (f *fakeClusterService) WithClusterApplier(a server.ClusterApplier) { f.applier = a }

// Host bootstrap opens configuration transactions before the cluster applier
// exists. Recovery must already know tenant and cluster ownership then.
func TestRecoverKnotBeforeHostBootstrap(t *testing.T) {
	for _, hasKey := range []bool{false, true} {
		t.Run(fmt.Sprint(hasKey), func(t *testing.T) {
			db := openStateDB(t, nil)
			require.NoError(t, orchestrator.SaveDesiredState(db, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
				{Id: "tenant", Domains: []*agentv1.Domain{{Name: "tenant.example"}}},
			}}))
			enc, err := state.NewEncryptor(db, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key")})
			require.NoError(t, err)
			st, err := dnscluster.NewStore(db, enc)
			require.NoError(t, err)
			require.NoError(t, st.SetOwned(dnscluster.OwnedObjects{ObjectSet: dnscluster.ObjectSet{SecondaryZones: []string{"copy.example"}}}))
			if !hasKey {
				enc = nil
			}
			open := map[string]bool{"tenant.example.": true, "copy.example.": true, "operator.example.": true}
			runner := platform.NewMockExecutor()
			runner.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				switch args[0] {
				case "zone-status":
					return platform.CmdResult{Stdout: "[tenant.example.] transaction: open\n[copy.example.] transaction: open\n[operator.example.] transaction: open"}, nil
				case "zone-abort":
					delete(open, args[1])
					return platform.CmdResult{}, nil
				default:
					t.Fatalf("unexpected command: %v", args)
					return platform.CmdResult{}, nil
				}
			})
			err = recoverKnotBeforeHostBootstrap(t.Context(), runner, db, enc)
			if hasKey {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, dnscluster.ErrNoEncryptor)
			}
			assert.NotContains(t, open, "tenant.example.")
			assert.Equal(t, !hasKey, open["copy.example."])
			assert.True(t, open["operator.example."])
		})
	}
}
