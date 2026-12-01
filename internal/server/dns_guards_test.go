package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

const (
	guardSecondary = "sec.example.net"
	guardPrimary   = "pri.example.com"
	guardLegacy    = "legacy.example.org"
)

type zoneRoles struct{}

func (zoneRoles) IsManaged(z string) (bool, error)   { return z == guardPrimary, nil }
func (zoneRoles) IsSecondary(z string) (bool, error) { return z == guardSecondary, nil }

// guardedKnot is a Knot daemon where every zone exists; the legacy zone is an
// operator secondary.
func guardedKnot() *platform.MockExecutor {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		switch {
		case args[0] == "zone-status" && len(args) == 2 && args[1] == guardLegacy+".":
			return platform.CmdResult{Stdout: "[" + args[1] + "] role: slave | serial: 7\n"}, nil
		case args[0] == "zone-read" && len(args) == 4:
			z := args[1]
			return platform.CmdResult{Stdout: z + " 3600 SOA " + z + " hostmaster." + z + " 7 3600 600 1209600 60"}, nil
		}
		return platform.CmdResult{}, nil
	})
	exec.Register("keymgr", platform.CmdResult{}, nil)
	return exec
}

func mutated(exec *platform.MockExecutor, zone string) []string {
	var out []string
	for _, h := range exec.History() {
		c := strings.Join(h.Args, " ")
		if strings.Contains(c, zone) && (strings.HasPrefix(c, "conf-") && !strings.HasPrefix(c, "conf-read") ||
			strings.Contains(c, "zone-begin") || strings.Contains(c, "zone-purge") || strings.Contains(c, "zone-key") ||
			strings.Contains(c, "zone-ksk") || strings.Contains(c, "zone-sign")) {
			out = append(out, c)
		}
	}
	return out
}

func requireFailedPrecondition(t *testing.T, err error, want error) {
	t.Helper()
	st, ok := status.FromError(err)
	require.True(t, ok, "gRPC status: %v", err)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
	assert.Contains(t, st.Message(), want.Error())
}

func TestDNSServiceRefusesClusterZones(t *testing.T) {
	for _, tc := range []struct {
		name, zone string
		want       error
		call       func(ctx context.Context, s *dnsService, zone string) error
	}{
		{"create secondary", guardSecondary, dnscluster.ErrSecondaryZone, func(ctx context.Context, s *dnsService, z string) error {
			_, err := s.ManageZone(ctx, &agentv1.ManageZoneRequest{Zone: z, Action: agentv1.ZoneAction_ZONE_CREATE})
			return err
		}},
		{"delete secondary", guardSecondary, dnscluster.ErrSecondaryZone, func(ctx context.Context, s *dnsService, z string) error {
			_, err := s.ManageZone(ctx, &agentv1.ManageZoneRequest{Zone: z, Action: agentv1.ZoneAction_ZONE_DELETE})
			return err
		}},
		{"delete managed primary", guardPrimary, dnscluster.ErrManagedZone, func(ctx context.Context, s *dnsService, z string) error {
			_, err := s.ManageZone(ctx, &agentv1.ManageZoneRequest{Zone: z, Action: agentv1.ZoneAction_ZONE_DELETE})
			return err
		}},
		{"sync records on secondary", guardSecondary, dnscluster.ErrSecondaryZone, func(ctx context.Context, s *dnsService, z string) error {
			_, err := s.SyncZoneRecords(ctx, &agentv1.SyncZoneRecordsRequest{Zone: z,
				Records: []*agentv1.DNSRecord{{Name: "www", Type: "A", Data: "192.0.2.7", Ttl: 300}}})
			return err
		}},
		{"promote managed primary", guardPrimary, dnscluster.ErrManagedZone, func(ctx context.Context, s *dnsService, z string) error {
			_, err := s.PromoteZone(ctx, &agentv1.PromoteZoneRequest{Zone: z, Acl: "ops"})
			return err
		}},
		{"promote secondary copy", guardSecondary, dnscluster.ErrManagedZone, func(ctx context.Context, s *dnsService, z string) error {
			_, err := s.PromoteZone(ctx, &agentv1.PromoteZoneRequest{Zone: z, Acl: "ops"})
			return err
		}},
		{"set dnssec on secondary", guardSecondary, dnscluster.ErrSecondaryZone, func(ctx context.Context, s *dnsService, z string) error {
			_, err := s.SetDNSSEC(ctx, &agentv1.SetDNSSECRequest{Zone: z, Enabled: true})
			return err
		}},
		{"rotate dnssec key on secondary", guardSecondary, dnscluster.ErrSecondaryZone, func(ctx context.Context, s *dnsService, z string) error {
			_, err := s.RotateDNSSECKey(ctx, &agentv1.RotateDNSSECKeyRequest{Zone: z, KeyType: "zsk"})
			return err
		}},
		{"confirm ksk on secondary", guardSecondary, dnscluster.ErrSecondaryZone, func(ctx context.Context, s *dnsService, z string) error {
			_, err := s.ConfirmDNSSECKSKSubmitted(ctx, &agentv1.ConfirmDNSSECKSKSubmittedRequest{Zone: z})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := guardedKnot()
			s := newDNSService(knot.NewProvisioner(exec).WithZoneRoles(zoneRoles{}))
			requireFailedPrecondition(t, tc.call(t.Context(), s, tc.zone), tc.want)
			assert.Empty(t, mutated(exec, tc.zone))
		})
	}
}

func TestDNSServiceKeepsUnmanagedAndPrimaryControls(t *testing.T) {
	exec := guardedKnot()
	s := newDNSService(knot.NewProvisioner(exec).WithZoneRoles(zoneRoles{}))
	promoted, err := s.PromoteZone(t.Context(), &agentv1.PromoteZoneRequest{Zone: guardLegacy, Acl: "ops"})
	require.NoError(t, err)
	assert.True(t, promoted.GetSuccess(), promoted.GetMessage())

	signed, err := s.SetDNSSEC(t.Context(), &agentv1.SetDNSSECRequest{Zone: guardPrimary, Enabled: true})
	require.NoError(t, err)
	assert.True(t, signed.GetSuccess(), signed.GetMessage())
	rotated, err := s.RotateDNSSECKey(t.Context(), &agentv1.RotateDNSSECKeyRequest{Zone: guardPrimary, KeyType: "zsk"})
	require.NoError(t, err)
	assert.True(t, rotated.GetSuccess(), rotated.GetMessage())
	synced, err := s.SyncZoneRecords(t.Context(), &agentv1.SyncZoneRecordsRequest{Zone: guardPrimary})
	require.NoError(t, err)
	assert.True(t, synced.GetSuccess(), synced.GetMessage())
}

// Tenant deletion through SyncState or an ApplyChange DELETE removes the
// tenant's primary but never purges a secondary copy the cluster owns.
func TestTenantDeletionRetainsClusterSecondary(t *testing.T) {
	bob := func() *agentv1.Tenant {
		return &agentv1.Tenant{Id: "bob", Username: "bob", Status: "active",
			Domains: []*agentv1.Domain{{Name: guardSecondary}, {Name: guardPrimary}}}
	}
	for _, tc := range []struct {
		name string
		run  func(ctx context.Context, svc *provisioningService) error
	}{
		{"SyncState orphan", func(ctx context.Context, svc *provisioningService) error {
			res, err := svc.SyncState(ctx, &agentv1.DesiredState{})
			if err == nil && !res.GetSuccess() {
				t.Errorf("sync failed: %v", res.GetResults())
			}
			return err
		}},
		{"tenant DELETE", func(ctx context.Context, svc *provisioningService) error {
			res, err := svc.ApplyChange(ctx, &agentv1.ChangeRequest{TenantId: "bob", Type: agentv1.ChangeType_DELETE,
				Change: &agentv1.ChangeRequest_Tenant{Tenant: bob()}})
			if err == nil && !res.GetSuccess() {
				t.Errorf("delete failed: %s", res.GetMessage())
			}
			return err
		}},
		{"domain DELETE", func(ctx context.Context, svc *provisioningService) error {
			res, err := svc.ApplyChange(ctx, &agentv1.ChangeRequest{TenantId: "bob", Type: agentv1.ChangeType_DELETE,
				Change: &agentv1.ChangeRequest_Domain{Domain: &agentv1.Domain{Name: guardSecondary}}})
			if err == nil && !res.GetSuccess() {
				t.Errorf("delete failed: %s", res.GetMessage())
			}
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			defer store.Close()
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{bob()}}))
			exec := guardedKnot()
			reg := provisioner.NewRegistry()
			reg.Register(knot.NewProvisioner(exec).WithZoneRoles(zoneRoles{}))
			svc := newProvisioningService(orchestrator.New(reg, "/home", false, false, true), store, nil)
			require.NoError(t, tc.run(t.Context(), svc))
			assert.Empty(t, mutated(exec, guardSecondary), "the secondary copy keeps serving")
			if tc.name != "domain DELETE" {
				assert.Contains(t, mutated(exec, guardPrimary), "conf-unset zone["+guardPrimary+"]", "durable tenant deletion removes its primary")
			}
		})
	}
}
