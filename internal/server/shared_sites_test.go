package server_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/ssl"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const sharedSite = "shared.test"

func sharedAccounts() *agentv1.DesiredState {
	st := twoTenants(nil, nil)
	for _, tenant := range st.Tenants {
		tenant.Domains = []*agentv1.Domain{{Name: sharedSite}}
	}
	return st
}

func TestSharedSiteAdmission(t *testing.T) {
	for _, order := range []string{"existing first", "new first"} {
		t.Run(order, func(t *testing.T) {
			f := newPendingFixture(t, sharedAccounts())
			st := f.state(t)
			st.Tenants[0].Domains = append(st.Tenants[0].Domains, &agentv1.Domain{Name: "other.test"})
			result, err := f.client.SyncState(t.Context(), st)
			require.NoError(t, err)
			require.True(t, result.GetSuccess())
			assert.True(t, f.web.sites["other.test"])
			assert.True(t, f.web.sites[sharedSite])

			third := &agentv1.Tenant{Id: "third", Username: "carol", Status: "active",
				Subdomains: []*agentv1.Subdomain{{Name: "SHARED.test."}}}
			res := f.apply(t, change(third.Id, create, third))
			require.False(t, res.Success)
			assert.Contains(t, res.Message, "site held")
			st.Tenants = append(st.Tenants, third)
			if order == "new first" {
				st.Tenants[0], st.Tenants[2] = st.Tenants[2], st.Tenants[0]
			}
			_, err = f.client.SyncState(t.Context(), st)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			require.Len(t, f.state(t).Tenants, 2)
		})
	}
}

// A second deletion cannot decide that the first account is keeping the site
// while that account is dropping it under its own lock.
func TestSharedSiteConcurrentWithdrawals(t *testing.T) {
	for name, resource := range map[string]any{
		"site":    &agentv1.Domain{Name: sharedSite},
		"account": &agentv1.Tenant{Id: "t-bob"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPendingFixture(t, sharedAccounts())
			unlock, _, err := orchestrator.LockChanges(t.Context(), f.store, []string{"t-alice"}, nil)
			require.NoError(t, err)
			defer unlock()

			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			second, _, err := orchestrator.LockChanges(ctx, f.store, []string{"t-bob"}, nil)
			if second != nil {
				second()
			}
			require.ErrorIs(t, err, context.DeadlineExceeded)

			before := f.state(t)
			after := f.state(t)
			after.Tenants[0].Domains = nil
			require.NoError(t, orchestrator.FinishChange(f.store, before, after, "t-alice", true))
			unlock()
			res := f.apply(t, change("t-bob", remove, resource))
			require.True(t, res.Success, res.Message)
			assert.Empty(t, f.web.sites)
		})
	}
}

func TestSharedSiteAfterInterruptedSync(t *testing.T) {
	for _, finish := range []string{"both keep", "sync", "drop site", "delete account"} {
		t.Run(finish, func(t *testing.T) {
			f := newPendingFixture(t, sharedAccounts())
			// A missing runtime fails the sync after web can withdraw the site.
			drop := twoTenants(nil, nil)
			drop.Tenants = append(drop.Tenants, &agentv1.Tenant{Id: "third", Username: "carol",
				Runtime: &agentv1.RuntimeConfig{Runtime: "php"}})
			result, err := f.client.SyncState(t.Context(), drop)
			require.NoError(t, err)
			require.False(t, result.GetSuccess())
			require.Empty(t, f.web.sites)
			f.restart(t)
			st := f.state(t)
			require.Len(t, st.Tenants[1].Domains, 1)
			switch finish {
			case "both keep", "sync":
				if finish == "sync" {
					st.Tenants[0].Domains = nil
				}
				result, err = f.client.SyncState(t.Context(), st)
				require.NoError(t, err)
				require.True(t, result.GetSuccess())
			case "drop site":
				require.True(t, f.apply(t, change("t-alice", remove, st.Tenants[0].Domains[0])).Success)
			case "delete account":
				require.True(t, f.apply(t, change("t-alice", remove, st.Tenants[0])).Success)
			}
			assert.True(t, f.web.sites[sharedSite])
		})
	}
}

func TestSharedSiteDuringAccountRemoval(t *testing.T) {
	f := newPendingFixture(t, sharedAccounts())
	require.NoError(t, orchestrator.MarkRemovals(f.store, f.state(t), &agentv1.DesiredState{
		Tenants: f.state(t).Tenants[1:],
	}))
	f.restart(t)
	f.web.stuck = sharedSite
	req := change("t-bob", remove, &agentv1.Domain{Name: sharedSite})
	require.False(t, f.apply(t, req).Success, "the last live holder must attempt withdrawal")
	f.restart(t)
	f.web.stuck = ""
	require.True(t, f.reconcile(t, "t-bob"))
	assert.Empty(t, f.web.sites)
}

// Admission compares DNS names, but nginx configuration filenames preserve
// the exact spelling. Two distinct files require two withdrawals.
func TestSharedSiteDistinctVHosts(t *testing.T) {
	st := sharedAccounts()
	st.Tenants[0].Domains[0].Name = "Shared.test."
	f := newPendingFixture(t, st)
	for _, tenant := range st.Tenants {
		res := f.apply(t, change(tenant.Id, remove, tenant.Domains[0]))
		require.True(t, res.Success, res.Message)
		assert.NotContains(t, f.web.sites, tenant.Domains[0].Name)
	}
	assert.Empty(t, f.web.sites)
}

func TestSharedSiteKeeperFailureIsRetryable(t *testing.T) {
	f := newPendingFixture(t, sharedAccounts())
	cache, err := state.NewIdempotency(f.store, time.Hour)
	require.NoError(t, err)
	f.client, _ = startProvisioningClient(t, f.orch, f.store, cache)
	req := change("t-alice", remove, &agentv1.Domain{Name: sharedSite})
	req.OperationId = "withdraw"
	f.web.down = true
	result, err := f.client.ApplyChange(t.Context(), req)
	require.True(t, err != nil || !result.GetSuccess())
	require.Len(t, f.state(t).Tenants[0].Domains, 1)
	f.web.down = false
	require.True(t, f.apply(t, req).Success)
	assert.Empty(t, f.state(t).Tenants[0].Domains)
	assert.True(t, f.web.sites[sharedSite])
}

func TestSharedSiteDistinctVHostsKeepOneZone(t *testing.T) {
	st := sharedAccounts()
	st.Tenants[0].Domains[0].Name = "Shared.test"
	f := newPendingFixture(t, st)
	reg := provisioner.NewRegistry()
	reg.Register(f.web)
	dns := &recordingProvisioner{name: "dns"}
	reg.Register(dns)
	orch := orchestrator.New(reg, "/home", false, true, true)
	f.client, _ = startProvisioningClient(t, orch, f.store, nil)
	res := f.apply(t, change("t-alice", remove, st.Tenants[0]))
	require.True(t, res.Success, res.Message)
	assert.Equal(t, map[string]bool{sharedSite: true}, f.web.sites)
	for _, call := range dns.deprovs {
		assert.Empty(t, call.Domains, "the zone belongs to both spellings")
	}
}

func TestSharedSiteKeepsCertificateDuringBundleCleanup(t *testing.T) {
	st := sharedAccounts()
	st.Tenants[0].Domains = []*agentv1.Domain{{Name: "disabled.test"}}
	st.Tenants[0].Subdomains = []*agentv1.Subdomain{{Name: "unrelated.test", SslEnabled: true}}
	f := newPendingFixture(t, st)
	certs, conf := t.TempDir(), t.TempDir()
	bundles := acme.NewBundleStore(f.store)
	require.NoError(t, bundles.Put(&acme.BundleRecord{BundleID: "previous", TenantID: "t-alice", Domains: []string{sharedSite, "gone.test", "disabled.test", "unrelated.test"}}))
	for _, name := range []string{sharedSite, "gone.test", "disabled.test", "unrelated.test"} {
		require.NoError(t, os.Mkdir(filepath.Join(certs, name), 0700))
	}
	p := ssl.NewProvisioner(certs, conf, t.TempDir(), nil)
	p.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{BundleStore: bundles, CertDir: certs, ConfigDir: conf}))
	reg := provisioner.NewRegistry()
	reg.Register(f.web)
	reg.Register(p)
	orch := orchestrator.New(reg, "/home", false, true, false)
	result, err := orch.ReconcileTenant(t.Context(), st, "t-alice")
	require.NoError(t, err)
	require.True(t, result.GetSuccess(), result.String())
	assert.DirExists(t, filepath.Join(certs, sharedSite))
	assert.DirExists(t, filepath.Join(certs, "unrelated.test"))
	assert.NoDirExists(t, filepath.Join(certs, "gone.test"))
	assert.NoDirExists(t, filepath.Join(certs, "disabled.test"))
	record, err := bundles.Get("previous")
	require.NoError(t, err)
	assert.Nil(t, record)
}

func TestSharedSiteSyncWaitsForKeeperBeforeTeardown(t *testing.T) {
	for _, transfer := range []bool{false, true} {
		t.Run(map[bool]string{false: "keep", true: "keep and transfer another site"}[transfer], func(t *testing.T) {
			st := sharedAccounts()
			st.Tenants[0].Domains = append(st.Tenants[0].Domains, &agentv1.Domain{Name: "other.test"})
			f := newPendingFixture(t, st)
			reg := provisioner.NewRegistry()
			system := &recordingProvisioner{name: "system"}
			reg.Register(system)
			reg.Register(f.web)
			orch := orchestrator.New(reg, "/home", true, true, false)
			f.client, _ = startProvisioningClient(t, orch, f.store, nil)
			next := &agentv1.DesiredState{Tenants: st.Tenants[1:]}
			if transfer {
				next.Tenants[0].Domains = append(next.Tenants[0].Domains, st.Tenants[0].Domains[1])
			}

			f.web.down = true
			result, err := f.client.SyncState(t.Context(), next)
			require.NoError(t, err)
			require.False(t, result.GetSuccess())
			assert.Empty(t, system.deprovs, "the current vhost can still depend on the old home")
			f.web.down = false
			result, err = f.client.SyncState(t.Context(), next)
			require.NoError(t, err)
			require.True(t, result.GetSuccess())
			assert.Len(t, system.deprovs, 1)
			assert.True(t, f.web.sites[sharedSite])
			assert.Equal(t, transfer, f.web.sites["other.test"])
		})
	}
}

// Removing a shared name suppresses the vhost withdrawal, but changing the
// account still has to update its own mail domain claims.
func TestSharedSiteDropReappliesMail(t *testing.T) {
	st := sharedAccounts()
	alice := st.Tenants[0]
	alice.Domains = append(alice.Domains, &agentv1.Domain{Name: "other.test"})
	alice.Emails = []*agentv1.EmailAccount{{Address: "info@other.test"}}
	f := newPendingFixture(t, st)
	reg := provisioner.NewRegistry()
	reg.Register(f.web)
	mail := &recordingProvisioner{name: "mail"}
	reg.Register(mail)
	orch := orchestrator.New(reg, "/home", false, true, false)
	f.client, _ = startProvisioningClient(t, orch, f.store, nil)
	res := f.apply(t, change(alice.Id, remove, alice.Domains[0]))
	require.True(t, res.Success, res.Message)
	require.Len(t, mail.provisions, 1)
	require.Len(t, mail.provisions[0].Domains, 1)
	assert.Equal(t, "other.test", mail.provisions[0].Domains[0].Name)
	assert.True(t, f.web.sites[sharedSite])
}

func TestSharedSiteKeeperAdoptsDepartingSpelling(t *testing.T) {
	st := sharedAccounts()
	st.Tenants[1].Domains[0].Name = "Shared.test."
	f := newPendingFixture(t, st)
	next := &agentv1.DesiredState{Tenants: st.Tenants[1:]}
	next.Tenants[0].Domains[0].Name = sharedSite
	result, err := f.client.SyncState(t.Context(), next)
	require.NoError(t, err)
	require.True(t, result.GetSuccess())
	assert.Equal(t, map[string]bool{sharedSite: true}, f.web.sites)
}

func TestSharedSiteKeeperSwitchesToSubdomain(t *testing.T) {
	st := sharedAccounts()
	f := newPendingFixture(t, st)
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "web"})
	certs := &recordingProvisioner{name: "ssl"}
	reg.Register(certs)
	orch := orchestrator.New(reg, "/home", false, true, false)
	f.client, _ = startProvisioningClient(t, orch, f.store, nil)
	keeper := st.Tenants[1]
	keeper.Domains = nil
	keeper.Subdomains = []*agentv1.Subdomain{{Name: sharedSite, SslEnabled: true}}
	result, err := f.client.SyncState(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{keeper}})
	require.NoError(t, err)
	require.True(t, result.GetSuccess())
	require.Len(t, certs.provisions, 1)
	assert.Empty(t, certs.provisions[0].RemovedDomains, "the new vhost still reads the same certificate")
}
