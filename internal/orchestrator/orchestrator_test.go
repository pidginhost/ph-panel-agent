package orchestrator_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

var errProvisionFailed = errors.New("provision failed")

// recordingProvisioner records which operations were performed and on which tenants.
type recordingProvisioner struct {
	name    string
	actions []string
	tenants []*provisioner.TenantInfo
}

func (r *recordingProvisioner) Name() string { return r.name }

func (r *recordingProvisioner) Provision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.actions = append(r.actions, "provision:"+tenant.Username)
	r.tenants = append(r.tenants, tenant)
	return &provisioner.Result{Changed: 1}, nil
}

func (r *recordingProvisioner) Deprovision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.actions = append(r.actions, "deprovision:"+tenant.Username)
	return &provisioner.Result{Changed: 1}, nil
}

func (r *recordingProvisioner) Suspend(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.actions = append(r.actions, "suspend:"+tenant.Username)
	r.tenants = append(r.tenants, tenant)
	return &provisioner.Result{Changed: 1}, nil
}

func (r *recordingProvisioner) Resume(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.actions = append(r.actions, "resume:"+tenant.Username)
	r.tenants = append(r.tenants, tenant)
	return &provisioner.Result{Changed: 1}, nil
}

func (r *recordingProvisioner) Validate(_ context.Context) error { return nil }

// failingProvisioner returns an error from Provision.
type failingProvisioner struct {
	name string
}

func (f *failingProvisioner) Name() string { return f.name }

func (f *failingProvisioner) Provision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return nil, errProvisionFailed
}

func (f *failingProvisioner) Deprovision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return nil, errProvisionFailed
}

func (f *failingProvisioner) Suspend(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return nil, errProvisionFailed
}

func (f *failingProvisioner) Resume(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return nil, errProvisionFailed
}

func (f *failingProvisioner) Validate(_ context.Context) error { return nil }

// --- Diff tests ---

func TestDiffDetectsNewTenant(t *testing.T) {
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active"},
		},
	}
	diff := orchestrator.ComputeDiff(nil, desired)
	assert.Len(t, diff.ToCreate, 1)
	assert.Equal(t, "alice", diff.ToCreate[0].Username)
	assert.Empty(t, diff.ToUpdate)
	assert.Empty(t, diff.ToDelete)
	assert.Empty(t, diff.ToSuspend)
	assert.Empty(t, diff.ToResume)
}

func TestDiffDetectsDeletedTenant(t *testing.T) {
	current := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active"},
		},
	}
	desired := &agentv1.DesiredState{}
	diff := orchestrator.ComputeDiff(current, desired)
	assert.Len(t, diff.ToDelete, 1)
	assert.Equal(t, "alice", diff.ToDelete[0].Username)
	assert.Empty(t, diff.ToCreate)
	assert.Empty(t, diff.ToUpdate)
}

func TestDiffDetectsSuspended(t *testing.T) {
	current := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active"},
		},
	}
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "suspended"},
		},
	}
	diff := orchestrator.ComputeDiff(current, desired)
	assert.Len(t, diff.ToSuspend, 1)
	assert.Equal(t, "alice", diff.ToSuspend[0].Username)
	assert.Empty(t, diff.ToCreate)
	assert.Empty(t, diff.ToUpdate)
	assert.Empty(t, diff.ToDelete)
	assert.Empty(t, diff.ToResume)
}

func TestDiffDetectsResumed(t *testing.T) {
	current := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "suspended"},
		},
	}
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active"},
		},
	}
	diff := orchestrator.ComputeDiff(current, desired)
	assert.Len(t, diff.ToResume, 1)
	assert.Equal(t, "alice", diff.ToResume[0].Username)
	assert.Empty(t, diff.ToCreate)
	assert.Empty(t, diff.ToUpdate)
	assert.Empty(t, diff.ToDelete)
	assert.Empty(t, diff.ToSuspend)
}

func TestDiffDetectsUpdate(t *testing.T) {
	current := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "t1",
				Username: "alice",
				Status:   "active",
				Limits:   &agentv1.ResourceLimits{MemoryMaxBytes: 512 * 1024 * 1024},
			},
		},
	}
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "t1",
				Username: "alice",
				Status:   "active",
				Limits:   &agentv1.ResourceLimits{MemoryMaxBytes: 1024 * 1024 * 1024},
			},
		},
	}
	diff := orchestrator.ComputeDiff(current, desired)
	assert.Len(t, diff.ToUpdate, 1)
	assert.Equal(t, "alice", diff.ToUpdate[0].Username)
	assert.Empty(t, diff.ToCreate)
	assert.Empty(t, diff.ToDelete)
	assert.Empty(t, diff.ToSuspend)
	assert.Empty(t, diff.ToResume)
}

func TestDiffNoChangeSkipsUpdate(t *testing.T) {
	tenant := &agentv1.Tenant{
		Id:       "t1",
		Username: "alice",
		Status:   "active",
		Limits:   &agentv1.ResourceLimits{MemoryMaxBytes: 512 * 1024 * 1024},
	}
	current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{tenant}}
	// Use a separate but identical-value tenant for desired.
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "t1",
				Username: "alice",
				Status:   "active",
				Limits:   &agentv1.ResourceLimits{MemoryMaxBytes: 512 * 1024 * 1024},
			},
		},
	}
	diff := orchestrator.ComputeDiff(current, desired)
	assert.Empty(t, diff.ToCreate)
	assert.Empty(t, diff.ToUpdate)
	assert.Empty(t, diff.ToDelete)
	assert.Empty(t, diff.ToSuspend)
	assert.Empty(t, diff.ToResume)
}

// TestSyncUpdateOnSuspendedTenantSuspends is a regression guard: a config /
// branding UPDATE that does NOT change status must keep a suspended tenant
// suspended (Suspend), not re-provision the active vhost (Provision). Before
// the fix, ToUpdate always called Provision(), so a branding re-push (or any
// domain/email/cron change) silently un-suspended a suspended tenant — leaving
// the panel's "suspended" intent and the physical vhost out of lockstep, after
// which a later suspend push became a no-op transition.
func TestSyncUpdateOnSuspendedTenantSuspends(t *testing.T) {
	prov := &recordingProvisioner{name: "web"}
	reg := provisioner.NewRegistry()
	reg.Register(prov)
	orch := orchestrator.New(reg, "/home", false, true, false) // webEnabled

	current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "t1", Username: "alice", Status: "suspended",
			Domains:  []*agentv1.Domain{{Name: "alice.test"}},
			Branding: &agentv1.TenantBranding{BrandName: "Old Brand"}},
	}}
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "t1", Username: "alice", Status: "suspended",
			Domains:  []*agentv1.Domain{{Name: "alice.test"}},
			Branding: &agentv1.TenantBranding{BrandName: "New Brand"}},
	}}

	// Sanity: a branding-only change on a still-suspended tenant is a ToUpdate.
	diff := orchestrator.ComputeDiff(current, desired)
	require.Len(t, diff.ToUpdate, 1)
	require.Empty(t, diff.ToSuspend)

	_, err := orch.Sync(context.Background(), current, desired)
	require.NoError(t, err)
	assert.Contains(t, prov.actions, "suspend:alice", "suspended tenant must stay suspended on a config/branding update")
	assert.NotContains(t, prov.actions, "provision:alice", "must not re-provision (un-suspend) a suspended tenant")
}

type suspendRecorder struct {
	*recordingProvisioner
	suspended []*provisioner.TenantInfo
}

func (s *suspendRecorder) Suspend(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	s.suspended = append(s.suspended, tenant)
	return &provisioner.Result{}, nil
}

// An Email DELETE for a suspended tenant reaches mail as a suspend pass.
// That pass must carry the removed mailbox: resume diffs nothing, so it is
// the only pass that can drop the mailbox's storage.
func TestSyncUpdateOnSuspendedTenantCarriesRemovedEmails(t *testing.T) {
	mailProv := &suspendRecorder{recordingProvisioner: &recordingProvisioner{name: "mail"}}
	reg := provisioner.NewRegistry()
	reg.Register(mailProv)
	orch := orchestrator.New(reg, "/home", false, false, false)
	tenant := func(addresses ...string) *agentv1.DesiredState {
		t1 := &agentv1.Tenant{Id: "t1", Username: "alice", Status: "suspended"}
		for _, address := range addresses {
			t1.Emails = append(t1.Emails, &agentv1.EmailAccount{Address: address})
		}
		return &agentv1.DesiredState{Tenants: []*agentv1.Tenant{t1}}
	}

	_, err := orch.Sync(context.Background(), tenant("a@example.com", "b@example.com"), tenant("b@example.com"))
	require.NoError(t, err)
	require.Len(t, mailProv.suspended, 1)
	assert.Equal(t, []provisioner.EmailInfo{{Address: "a@example.com"}}, mailProv.suspended[0].RemovedEmails)
	assert.Empty(t, mailProv.actions, "a suspended tenant is not provisioned")
}

// --- Orchestrator sync tests ---

func TestOrchestratorMapsOutboundMailLimit(t *testing.T) {
	mailProv := &recordingProvisioner{name: "mail"}
	reg := provisioner.NewRegistry()
	reg.Register(mailProv)
	orch := orchestrator.New(reg, "/home", false, false, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Limits:   &agentv1.ResourceLimits{OutboundMailPerHour: 75},
			Emails: []*agentv1.EmailAccount{{
				Address:      "alice@example.com",
				PasswordHash: "$2y$10$hash",
			}},
		}},
	})
	require.NoError(t, err)
	require.Len(t, mailProv.tenants, 1)
	assert.Equal(t, uint32(75), mailProv.tenants[0].Limits.OutboundMailPerHour)
}

func TestOrchestratorMapsTenantBranding(t *testing.T) {
	sysProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(sysProv)
	orch := orchestrator.New(reg, "/home", true, false, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Branding: &agentv1.TenantBranding{
				BrandName:    "Acme Hosting",
				LogoUrl:      "https://cdn.acme.example/logo.png",
				PrimaryColor: "#ff8800",
				ContactEmail: "help@acme.example",
				ContactUrl:   "https://acme.example",
			},
		}},
	})
	require.NoError(t, err)
	require.Len(t, sysProv.tenants, 1)
	b := sysProv.tenants[0].Branding
	require.NotNil(t, b, "proto branding must map to TenantInfo.Branding")
	assert.Equal(t, "Acme Hosting", b.BrandName)
	assert.Equal(t, "https://cdn.acme.example/logo.png", b.LogoURL)
	assert.Equal(t, "#ff8800", b.PrimaryColor)
	assert.Equal(t, "help@acme.example", b.ContactEmail)
	assert.Equal(t, "https://acme.example", b.ContactURL)
}

func TestTrafficPauseMapsOnlyOnSuspension(t *testing.T) {
	sysProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(sysProv)
	orch := orchestrator.New(reg, "/home", true, false, false)
	for _, status := range []string{"suspended", "active"} {
		_, err := orch.Reconcile(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: status, TrafficPaused: true}}})
		require.NoError(t, err)
		require.NotEmpty(t, sysProv.tenants)
		require.Equal(t, status == "suspended", sysProv.tenants[len(sysProv.tenants)-1].TrafficPaused)
	}
}

func TestOrchestratorNilBrandingMapsNil(t *testing.T) {
	sysProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(sysProv)
	orch := orchestrator.New(reg, "/home", true, false, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	})
	require.NoError(t, err)
	require.Len(t, sysProv.tenants, 1)
	assert.Nil(t, sysProv.tenants[0].Branding, "absent proto branding must map to nil (generic page)")
}

func TestOrchestratorAppliesDefaultLimitsWhenTenantLimitsMissing(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	orch := orchestrator.New(reg, "/home", true, false, false).WithDefaultLimits(provisioner.ResourceLimits{
		CPUQuotaUS:     100000,
		CPUPeriodUS:    100000,
		MemoryMaxBytes: 512 * 1024 * 1024,
		PidsMax:        50,
	})

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
		}},
	})
	require.NoError(t, err)
	require.Len(t, systemProv.tenants, 1)
	assert.Equal(t, uint64(100000), systemProv.tenants[0].Limits.CPUQuotaUS)
	assert.Equal(t, uint64(512*1024*1024), systemProv.tenants[0].Limits.MemoryMaxBytes)
	assert.Equal(t, uint32(50), systemProv.tenants[0].Limits.PidsMax)
}

func TestOrchestratorTenantLimitsOverrideDefaults(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	orch := orchestrator.New(reg, "/home", true, false, false).WithDefaultLimits(provisioner.ResourceLimits{
		CPUQuotaUS:     100000,
		CPUPeriodUS:    100000,
		MemoryMaxBytes: 512 * 1024 * 1024,
		PidsMax:        50,
	})

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Limits: &agentv1.ResourceLimits{
				MemoryMaxBytes: 1024 * 1024 * 1024,
			},
		}},
	})
	require.NoError(t, err)
	require.Len(t, systemProv.tenants, 1)
	assert.Equal(t, uint64(0), systemProv.tenants[0].Limits.CPUQuotaUS)
	assert.Equal(t, uint64(1024*1024*1024), systemProv.tenants[0].Limits.MemoryMaxBytes)
	assert.Equal(t, uint32(0), systemProv.tenants[0].Limits.PidsMax)
}

func TestOrchestratorMapsDomainRedirects(t *testing.T) {
	webProv := &recordingProvisioner{name: "web"}
	reg := provisioner.NewRegistry()
	reg.Register(webProv)
	orch := orchestrator.New(reg, "/home", false, true, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Domains: []*agentv1.Domain{{
				Name: "example.com",
				Redirects: []*agentv1.HTTPRedirect{{
					SourcePath:   "/old",
					TargetUrl:    "https://example.net/new",
					StatusCode:   302,
					PreservePath: true,
				}},
			}},
		}},
	})
	require.NoError(t, err)
	require.Len(t, webProv.tenants, 1)
	require.Len(t, webProv.tenants[0].Domains, 1)
	require.Len(t, webProv.tenants[0].Domains[0].Redirects, 1)
	redirect := webProv.tenants[0].Domains[0].Redirects[0]
	assert.Equal(t, "/old", redirect.SourcePath)
	assert.Equal(t, "https://example.net/new", redirect.TargetURL)
	assert.Equal(t, uint32(302), redirect.StatusCode)
	assert.True(t, redirect.PreservePath)
}

func TestOrchestratorMapsDomainSiteControls(t *testing.T) {
	webProv := &recordingProvisioner{name: "web"}
	reg := provisioner.NewRegistry()
	reg.Register(webProv)
	orch := orchestrator.New(reg, "/home", false, true, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Domains: []*agentv1.Domain{{
				Name: "example.com",
				HotlinkProtection: &agentv1.HotlinkProtection{
					Enabled:             true,
					AllowedHosts:        []string{"cdn.example.com"},
					ProtectedExtensions: []string{"jpg", "png"},
					AllowEmptyReferer:   true,
					RedirectUrl:         "https://example.com/no-hotlink.png",
				},
				IpAccessRules: []*agentv1.IPAccessRule{
					{Action: "allow", Cidr: "198.51.100.0/24"},
					{Action: "deny", Cidr: "203.0.113.7"},
				},
				DirectoryIndexMode: "disabled",
				DirectoryIndexRules: []*agentv1.DirectoryIndexRule{
					{Path: "/downloads", Mode: "enabled"},
					{Path: "/private", Mode: "disabled"},
				},
			}},
		}},
	})
	require.NoError(t, err)
	require.Len(t, webProv.tenants, 1)
	require.Len(t, webProv.tenants[0].Domains, 1)

	domain := webProv.tenants[0].Domains[0]
	require.NotNil(t, domain.HotlinkProtection)
	assert.True(t, domain.HotlinkProtection.Enabled)
	assert.Equal(t, []string{"cdn.example.com"}, domain.HotlinkProtection.AllowedHosts)
	assert.Equal(t, []string{"jpg", "png"}, domain.HotlinkProtection.ProtectedExtensions)
	assert.True(t, domain.HotlinkProtection.AllowEmptyReferer)
	assert.Equal(t, "https://example.com/no-hotlink.png", domain.HotlinkProtection.RedirectURL)
	assert.Equal(t, []provisioner.IPAccessRuleInfo{
		{Action: "allow", CIDR: "198.51.100.0/24"},
		{Action: "deny", CIDR: "203.0.113.7"},
	}, domain.IPAccessRules)
	assert.Equal(t, "disabled", domain.DirectoryIndexMode)
	assert.Equal(t, []provisioner.DirectoryIndexRuleInfo{
		{Path: "/downloads", Mode: "enabled"},
		{Path: "/private", Mode: "disabled"},
	}, domain.DirectoryIndexRules)
}

func TestOrchestratorMapsDomainPHPVersion(t *testing.T) {
	webProv := &recordingProvisioner{name: "web"}
	reg := provisioner.NewRegistry()
	reg.Register(webProv)
	orch := orchestrator.New(reg, "/home", false, true, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Runtime:  &agentv1.RuntimeConfig{Runtime: "php", Version: "8.4"},
			Domains: []*agentv1.Domain{
				{Name: "pinned.com", PhpVersion: "8.3"},
				{Name: "inherit.com"},
			},
		}},
	})
	require.NoError(t, err)
	require.Len(t, webProv.tenants, 1)
	require.Len(t, webProv.tenants[0].Domains, 2)

	assert.Equal(t, "8.3", webProv.tenants[0].Domains[0].PHPVersion)
	assert.Empty(t, webProv.tenants[0].Domains[1].PHPVersion)
}

func TestOrchestratorMapsDomainWAFMode(t *testing.T) {
	webProv := &recordingProvisioner{name: "web"}
	reg := provisioner.NewRegistry()
	reg.Register(webProv)
	orch := orchestrator.New(reg, "/home", false, true, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Domains: []*agentv1.Domain{
				{Name: "guarded.com", WafMode: "on"},
				{Name: "watched.com", WafMode: "detect"},
				{Name: "open.com"},
			},
		}},
	})
	require.NoError(t, err)
	require.Len(t, webProv.tenants, 1)
	require.Len(t, webProv.tenants[0].Domains, 3)

	assert.Equal(t, "on", webProv.tenants[0].Domains[0].WAFMode)
	assert.Equal(t, "detect", webProv.tenants[0].Domains[1].WAFMode)
	assert.Empty(t, webProv.tenants[0].Domains[2].WAFMode)
}

func TestOrchestratorMapsPageCache(t *testing.T) {
	webProv := &recordingProvisioner{name: "web"}
	reg := provisioner.NewRegistry()
	reg.Register(webProv)
	orch := orchestrator.New(reg, "/home", false, true, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Limits:   &agentv1.ResourceLimits{PageCacheMaxBytes: 64 << 20},
			Domains: []*agentv1.Domain{
				{Name: "cached.com", PageCache: true},
				{Name: "open.com"},
			},
		}},
	})
	require.NoError(t, err)
	require.Len(t, webProv.tenants, 1)
	got := webProv.tenants[0]
	assert.Equal(t, uint64(64<<20), got.Limits.PageCacheMaxBytes)
	require.Len(t, got.Domains, 2)
	assert.True(t, got.Domains[0].PageCache)
	assert.False(t, got.Domains[1].PageCache)
}

func TestOrchestratorMapsStaticSite(t *testing.T) {
	webProv := &recordingProvisioner{name: "web"}
	reg := provisioner.NewRegistry()
	reg.Register(webProv)
	orch := orchestrator.New(reg, "/home", false, true, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Domains: []*agentv1.Domain{
				{Name: "static.com", DocumentRoot: "sites/static.com/current", StaticSite: &agentv1.StaticSite{
					SpaMode: "on", ReleaseId: "3f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b11", Site: "static.com",
				}},
				{Name: "php.com"},
				{Name: "new.com", StaticSite: &agentv1.StaticSite{Site: "new.com", Placeholder: true}, CanonicalName: "new.com"},
			},
		}},
	})
	require.NoError(t, err)
	require.Len(t, webProv.tenants, 1)
	require.Len(t, webProv.tenants[0].Domains, 3)

	assert.Equal(t, &provisioner.StaticSiteInfo{
		SPAMode: "on", ReleaseID: "3f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b11", Site: "static.com",
	}, webProv.tenants[0].Domains[0].StaticSite)
	assert.Nil(t, webProv.tenants[0].Domains[1].StaticSite)
	assert.Equal(t, &provisioner.StaticSiteInfo{Site: "new.com", Placeholder: true}, webProv.tenants[0].Domains[2].StaticSite)
	assert.Equal(t, "new.com", webProv.tenants[0].Domains[2].CanonicalName)
}

func TestToTenantInfoMapsSiteRules(t *testing.T) {
	webProv := &recordingProvisioner{name: "web"}
	reg := provisioner.NewRegistry()
	reg.Register(webProv)
	orch := orchestrator.New(reg, "/home", false, true, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Domains: []*agentv1.Domain{{
				Name:          "example.com",
				CanonicalName: "www.example.com",
				Aliases:       []string{"www.example.com"},
				SiteRules: &agentv1.SiteRules{
					Headers:          []*agentv1.SiteHeaderRule{{Path: "/*", Values: []*agentv1.SiteHeader{{Name: "X-Frame-Options", Value: "DENY"}}}},
					DenyPaths:        []string{"/private/*"},
					FrontControllers: []*agentv1.FrontController{{Path: "/blog", Script: "/blog/index.php"}},
					AssetCache:       true,
				},
			}},
		}},
	})
	require.NoError(t, err)
	require.Len(t, webProv.tenants, 1)
	d := webProv.tenants[0].Domains[0]
	assert.Equal(t, "www.example.com", d.CanonicalName)
	assert.Equal(t, provisioner.SiteRulesInfo{
		Headers:          []provisioner.SiteHeaderRuleInfo{{Path: "/*", Values: []provisioner.SiteHeaderInfo{{Name: "X-Frame-Options", Value: "DENY"}}}},
		DenyPaths:        []string{"/private/*"},
		FrontControllers: []provisioner.FrontControllerInfo{{Path: "/blog", Script: "/blog/index.php"}},
		AssetCache:       true,
	}, d.SiteRules)
}

func TestToTenantInfoMapsSOAMName(t *testing.T) {
	dnsProv := &recordingProvisioner{name: "dns"}
	reg := provisioner.NewRegistry()
	reg.Register(dnsProv)
	orch := orchestrator.New(reg, "/home", false, false, true)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Domains: []*agentv1.Domain{
				{Name: "fleet.com", SoaMname: "ns1.fleet.example.net."},
				{Name: "legacy.com"},
			},
		}},
	})
	require.NoError(t, err)
	require.Len(t, dnsProv.tenants, 1)
	require.Len(t, dnsProv.tenants[0].Domains, 2)

	assert.Equal(t, "ns1.fleet.example.net.", dnsProv.tenants[0].Domains[0].SOAMName)
	assert.Empty(t, dnsProv.tenants[0].Domains[1].SOAMName)
}

func TestOrchestratorMapsDomainErrorPages(t *testing.T) {
	webProv := &recordingProvisioner{name: "web"}
	reg := provisioner.NewRegistry()
	reg.Register(webProv)
	orch := orchestrator.New(reg, "/home", false, true, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Domains: []*agentv1.Domain{{
				Name: "example.com",
				ErrorPages: []*agentv1.CustomErrorPage{
					{StatusCode: 404, Content: "<h1>missing</h1>"},
					{StatusCode: 500, Content: "<h1>boom</h1>"},
				},
			}},
		}},
	})
	require.NoError(t, err)
	require.Len(t, webProv.tenants, 1)
	require.Len(t, webProv.tenants[0].Domains, 1)
	assert.Equal(t, []provisioner.ErrorPageInfo{
		{StatusCode: 404, Content: "<h1>missing</h1>"},
		{StatusCode: 500, Content: "<h1>boom</h1>"},
	}, webProv.tenants[0].Domains[0].ErrorPages)
}

func TestOrchestratorMapsMailSpamPolicy(t *testing.T) {
	mailProv := &recordingProvisioner{name: "mail"}
	reg := provisioner.NewRegistry()
	reg.Register(mailProv)
	orch := orchestrator.New(reg, "/home", false, false, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			SpamPolicy: &agentv1.MailSpamPolicy{
				Mode:           agentv1.MailSpamFilterMode_MAIL_SPAM_FILTER_MODE_STRICT,
				SubjectPrefix:  "JUNK",
				Allowlist:      []string{"trusted@partner.com"},
				Blocklist:      []string{"spammer@bad.example"},
				ScoreThreshold: 8.5,
			},
			Emails: []*agentv1.EmailAccount{{
				Address:      "alice@example.com",
				PasswordHash: "$2y$10$hash",
			}},
		}},
	})
	require.NoError(t, err)
	require.Len(t, mailProv.tenants, 1)
	assert.Equal(t, provisioner.MailSpamModeStrict, mailProv.tenants[0].SpamPolicy.Mode)
	assert.Equal(t, "JUNK", mailProv.tenants[0].SpamPolicy.SubjectPrefix)
	assert.Equal(t, []string{"trusted@partner.com"}, mailProv.tenants[0].SpamPolicy.Allowlist)
	assert.Equal(t, []string{"spammer@bad.example"}, mailProv.tenants[0].SpamPolicy.Blocklist)
	assert.Equal(t, 8.5, mailProv.tenants[0].SpamPolicy.ScoreThreshold)
}

func TestOrchestratorMapsEmailAutoresponder(t *testing.T) {
	mailProv := &recordingProvisioner{name: "mail"}
	reg := provisioner.NewRegistry()
	reg.Register(mailProv)
	orch := orchestrator.New(reg, "/home", false, false, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Emails: []*agentv1.EmailAccount{{
				Address:              "alice@example.com",
				PasswordHash:         "$2y$10$hash",
				AutoresponderEnabled: true,
				AutoresponderSubject: "Out",
				AutoresponderBody:    "Back tomorrow.",
			}},
		}},
	})
	require.NoError(t, err)
	require.Len(t, mailProv.tenants, 1)
	require.Len(t, mailProv.tenants[0].Emails, 1)
	email := mailProv.tenants[0].Emails[0]
	assert.True(t, email.AutoresponderEnabled)
	assert.Equal(t, "Out", email.AutoresponderSubject)
	assert.Equal(t, "Back tomorrow.", email.AutoresponderBody)
}

func TestOrchestratorMapsEmailSuspension(t *testing.T) {
	mailProv := &recordingProvisioner{name: "mail"}
	reg := provisioner.NewRegistry()
	reg.Register(mailProv)
	orch := orchestrator.New(reg, "/home", false, false, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Emails: []*agentv1.EmailAccount{
				{Address: "login@example.com", PasswordHash: "$2y$10$hash", LoginSuspended: true},
				{Address: "in@example.com", PasswordHash: "$2y$10$hash", IncomingSuspended: true},
				{Address: "out@example.com", PasswordHash: "$2y$10$hash", OutgoingSuspended: true},
				{Address: "open@example.com", PasswordHash: "$2y$10$hash"},
			},
		}},
	})
	require.NoError(t, err)
	require.Len(t, mailProv.tenants, 1)
	type flags struct{ login, incoming, outgoing bool }
	got := map[string]flags{}
	for _, e := range mailProv.tenants[0].Emails {
		got[e.Address] = flags{e.LoginSuspended, e.IncomingSuspended, e.OutgoingSuspended}
	}
	assert.Equal(t, map[string]flags{
		"login@example.com": {login: true},
		"in@example.com":    {incoming: true},
		"out@example.com":   {outgoing: true},
		"open@example.com":  {},
	}, got)
}

func TestOrchestratorMapsDomainMailRouting(t *testing.T) {
	mailProv := &recordingProvisioner{name: "mail"}
	reg := provisioner.NewRegistry()
	reg.Register(mailProv)
	orch := orchestrator.New(reg, "/home", false, false, false)

	_, err := orch.Sync(context.Background(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			Domains: []*agentv1.Domain{{
				Name:        "example.com",
				MailRouting: agentv1.MailRouting_MAIL_ROUTING_REMOTE,
				MtaStsMode:  "enforce",
			}},
			Emails: []*agentv1.EmailAccount{{Address: "alice@example.com"}},
		}},
	})
	require.NoError(t, err)
	require.Len(t, mailProv.tenants, 1)
	require.Len(t, mailProv.tenants[0].Domains, 1)
	assert.Equal(t, provisioner.MailRoutingRemote, mailProv.tenants[0].Domains[0].MailRouting)
	assert.Equal(t, "enforce", mailProv.tenants[0].Domains[0].MTASTSMode)
}

func TestOrchestratorSync(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	runtimeProv := &recordingProvisioner{name: "runtime"}

	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	reg.Register(runtimeProv)

	o := orchestrator.New(reg, "/home", true, true, false)

	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active", Runtime: &agentv1.RuntimeConfig{Runtime: "python", Version: "3.12"}},
			{Id: "t2", Username: "bob", Status: "active", Runtime: &agentv1.RuntimeConfig{Runtime: "python", Version: "3.12"}},
		},
	}

	result, err := o.Sync(context.Background(), nil, desired)
	require.NoError(t, err)
	assert.True(t, result.Success)

	// Both provisioners should have been called for both tenants.
	assert.Contains(t, systemProv.actions, "provision:alice")
	assert.Contains(t, systemProv.actions, "provision:bob")
	assert.Contains(t, runtimeProv.actions, "provision:alice")
	assert.Contains(t, runtimeProv.actions, "provision:bob")
}

func TestOrchestratorSyncWithFailingProvisioner(t *testing.T) {
	failProv := &failingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(failProv)

	o := orchestrator.New(reg, "/home", true, true, false)
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active"},
		},
	}

	result, err := o.Sync(context.Background(), nil, desired)
	require.NoError(t, err) // Sync returns nil error, failures are in result
	assert.False(t, result.Success)
	require.Len(t, result.Results, 1)
	assert.False(t, result.Results[0].Success)
}

func TestOrchestratorSyncFailsWhenRequiredProvisionerMissing(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&recordingProvisioner{name: "system"})

	o := orchestrator.New(reg, "/home", true, true, false)
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "t1",
				Username: "alice",
				Status:   "active",
				Runtime: &agentv1.RuntimeConfig{
					Runtime: "python",
					Version: "3.12",
				},
			},
		},
	}

	result, err := o.Sync(context.Background(), nil, desired)
	require.NoError(t, err)
	assert.False(t, result.Success)
	require.Len(t, result.Results, 1)
	assert.Equal(t, "runtime", result.Results[0].Name)
	assert.False(t, result.Results[0].Success)
}

func TestOrchestratorUpdateKeepsCleanupProvisionersWhenLastResourcesRemoved(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	webProv := &recordingProvisioner{name: "web"}
	sslProv := &recordingProvisioner{name: "ssl"}
	dnsProv := &recordingProvisioner{name: "dns"}
	dbProv := &recordingProvisioner{name: "db"}
	mailProv := &recordingProvisioner{name: "mail"}

	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	reg.Register(webProv)
	reg.Register(sslProv)
	reg.Register(dnsProv)
	reg.Register(dbProv)
	reg.Register(mailProv)

	o := orchestrator.New(reg, "/home", true, true, true)
	current := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "t1",
				Username: "alice",
				Status:   "active",
				Domains: []*agentv1.Domain{
					{Name: "example.com", SslEnabled: true},
				},
				Databases: []*agentv1.Database{
					{Name: "app_db", Engine: "mariadb", Username: "app_user"},
				},
				Emails: []*agentv1.EmailAccount{
					{Address: "alice@example.com"},
				},
			},
		},
	}
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "t1",
				Username: "alice",
				Status:   "active",
			},
		},
	}

	result, err := o.Sync(context.Background(), current, desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Contains(t, webProv.actions, "provision:alice")
	assert.Contains(t, sslProv.actions, "provision:alice")
	assert.Contains(t, dnsProv.actions, "provision:alice")
	assert.Contains(t, dbProv.actions, "provision:alice")
	assert.Contains(t, mailProv.actions, "provision:alice")
}

func TestOrchestratorRunsCronProvisionerForCronJobs(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	cronProv := &recordingProvisioner{name: "cron"}

	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	reg.Register(cronProv)

	o := orchestrator.New(reg, "/home", true, true, false)
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			CronJobs: []*agentv1.CronJob{{
				Id:       "job-1",
				Schedule: "@hourly",
				Command:  "/usr/bin/php /home/alice/cron.php",
				Enabled:  true,
			}},
		}},
	}

	result, err := o.Sync(context.Background(), nil, desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Contains(t, systemProv.actions, "provision:alice")
	assert.Contains(t, cronProv.actions, "provision:alice")
}

func TestOrchestratorUpdateRunsCronWhenLastCronJobRemoved(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	cronProv := &recordingProvisioner{name: "cron"}

	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	reg.Register(cronProv)

	o := orchestrator.New(reg, "/home", true, true, false)
	current := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
			CronJobs: []*agentv1.CronJob{{
				Id:       "job-1",
				Schedule: "@daily",
				Command:  "/usr/bin/php /home/alice/daily.php",
				Enabled:  true,
			}},
		}},
	}
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t1",
			Username: "alice",
			Status:   "active",
		}},
	}

	result, err := o.Sync(context.Background(), current, desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Contains(t, cronProv.actions, "provision:alice",
		"removing the final cron job must still invoke cron so it can delete the stale cron.d file")
}

// --- Reconcile tests ---

func TestReconcileProvisionesActiveTenants(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)

	o := orchestrator.New(reg, "/home", true, true, false)
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active"},
			{Id: "t2", Username: "bob", Status: "active"},
		},
	}

	result, err := o.Reconcile(context.Background(), desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Contains(t, systemProv.actions, "provision:alice")
	assert.Contains(t, systemProv.actions, "provision:bob")
}

func TestReconcileSuspendsSuspendedTenants(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)

	o := orchestrator.New(reg, "/home", true, true, false)
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "suspended"},
		},
	}

	result, err := o.Reconcile(context.Background(), desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Contains(t, systemProv.actions, "suspend:alice")
	assert.NotContains(t, systemProv.actions, "provision:alice")
}

func TestReconcileSuppliesStoredDatabaseStateAsPrevious(t *testing.T) {
	dbProv := &recordingProvisioner{name: "db"}
	reg := provisioner.NewRegistry()
	reg.Register(dbProv)

	o := orchestrator.New(reg, "/home", false, false, false)
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id:       "t1",
		Username: "alice",
		Status:   "active",
		Databases: []*agentv1.Database{{
			Name: "alice_db", Engine: "mariadb", Username: "alice_owner", Password: "sha256:owner",
		}},
		DatabaseUsers: []*agentv1.DatabaseUser{{
			Username: "alice_reader", Engine: "mariadb", Password: "sha256:reader",
			Grants: []*agentv1.DatabaseGrant{{DatabaseName: "alice_db", Privileges: []string{"SELECT"}}},
		}},
	}}}

	result, err := o.Reconcile(context.Background(), desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	require.Len(t, dbProv.tenants, 1)
	assert.Equal(t, dbProv.tenants[0].Databases, dbProv.tenants[0].PreviousDatabases)
	assert.Equal(t, dbProv.tenants[0].DatabaseUsers, dbProv.tenants[0].PreviousDatabaseUsers)
}

func TestResumeSuppliesCurrentDatabaseStateAsPrevious(t *testing.T) {
	dbProv := &recordingProvisioner{name: "db"}
	reg := provisioner.NewRegistry()
	reg.Register(dbProv)
	o := orchestrator.New(reg, "/home", false, false, false)

	current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id:       "t1",
		Username: "alice",
		Status:   "suspended",
		Databases: []*agentv1.Database{{
			Name: "alice_db", Engine: "mariadb", Username: "alice_owner", Password: "sha256:old-owner",
		}},
		DatabaseUsers: []*agentv1.DatabaseUser{{
			Username: "alice_reader", Engine: "mariadb", Password: "sha256:old-reader",
			Grants: []*agentv1.DatabaseGrant{{DatabaseName: "alice_db", Privileges: []string{"SELECT"}}},
		}},
	}}}
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id:       "t1",
		Username: "alice",
		Status:   "active",
		Databases: []*agentv1.Database{{
			Name: "alice_db", Engine: "mariadb", Username: "alice_owner", Password: "new-owner",
		}},
		DatabaseUsers: []*agentv1.DatabaseUser{{
			Username: "alice_reader", Engine: "mariadb", Password: "new-reader",
			Grants: []*agentv1.DatabaseGrant{{DatabaseName: "alice_db", Privileges: []string{"INSERT"}}},
		}},
	}}}

	result, err := o.Sync(context.Background(), current, desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	require.Len(t, dbProv.tenants, 1)
	require.Len(t, dbProv.tenants[0].PreviousDatabases, 1)
	assert.Equal(t, "alice_db", dbProv.tenants[0].PreviousDatabases[0].Name)
	assert.Equal(t, "sha256:old-owner", dbProv.tenants[0].PreviousDatabases[0].Password)
	require.Len(t, dbProv.tenants[0].PreviousDatabaseUsers, 1)
	assert.Equal(t, "sha256:old-reader", dbProv.tenants[0].PreviousDatabaseUsers[0].Password)
	assert.Equal(t, []string{"SELECT"}, dbProv.tenants[0].PreviousDatabaseUsers[0].Grants[0].Privileges)
}

func TestDBOnlyProfileRunsOnlyDBProvisioner(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	webProv := &recordingProvisioner{name: "web"}
	dbProv := &recordingProvisioner{name: "db"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	reg.Register(webProv)
	reg.Register(dbProv)

	// system + web enabled, but the db-only profile must whitelist db
	// and skip everything else even when the desired state carries a
	// domain (which would normally pull in web).
	o := orchestrator.New(reg, "/home", true, true, false).WithDBOnlyProfile()
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "t1",
				Username: "alice",
				Status:   "active",
				Domains:  []*agentv1.Domain{{Name: "alice.example", DocumentRoot: "/home/alice/public_html"}},
				Databases: []*agentv1.Database{
					{Name: "alice_db", Engine: "postgresql", Username: "alice_u", Password: "p"},
				},
			},
		},
	}

	result, err := o.Sync(context.Background(), nil, desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Equal(t, []string{"provision:alice"}, dbProv.actions)
	assert.Empty(t, webProv.actions, "web must be skipped under db-only profile")
	assert.Empty(t, systemProv.actions, "system must be skipped under db-only profile")
}

func TestDBOnlyProfileWithoutDBResourcesRunsNothing(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	dbProv := &recordingProvisioner{name: "db"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	reg.Register(dbProv)

	o := orchestrator.New(reg, "/home", true, false, false).WithDBOnlyProfile()
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "bob", Status: "active",
				Domains: []*agentv1.Domain{{Name: "bob.example", DocumentRoot: "/home/bob/public_html"}}},
		},
	}

	result, err := o.Sync(context.Background(), nil, desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Empty(t, dbProv.actions)
	assert.Empty(t, systemProv.actions)
}

func TestDBOnlyProfileDefaultsOffSoWebStillRuns(t *testing.T) {
	webProv := &recordingProvisioner{name: "web"}
	reg := provisioner.NewRegistry()
	reg.Register(webProv)

	o := orchestrator.New(reg, "/home", false, true, false)
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "carol", Status: "active",
				Domains: []*agentv1.Domain{{Name: "carol.example", DocumentRoot: "/home/carol/public_html"}}},
		},
	}

	result, err := o.Sync(context.Background(), nil, desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Equal(t, []string{"provision:carol"}, webProv.actions)
}

// A node rebuild or a migration can create an account that is already
// suspended. Its cron jobs, processes and sites must not stay live.
func TestCreatingASuspendedTenantLeavesItSuspended(t *testing.T) {
	reg := provisioner.NewRegistry()
	system, cron, web := &recordingProvisioner{name: "system"}, &recordingProvisioner{name: "cron"}, &recordingProvisioner{name: "web"}
	reg.Register(system)
	reg.Register(cron)
	reg.Register(web)
	orch := orchestrator.New(reg, "/home", true, true, false)

	result, err := orch.Sync(t.Context(), nil, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t1", Username: "alice", Status: "suspended",
		Domains:  []*agentv1.Domain{{Name: "alice.example.com"}},
		CronJobs: []*agentv1.CronJob{{Id: "c1", Schedule: "* * * * *", Command: "true", Enabled: true}},
	}}})
	require.NoError(t, err)
	require.True(t, result.Success)
	assert.Equal(t, []string{"provision:alice", "suspend:alice"}, system.actions)
	for _, p := range []*recordingProvisioner{cron, web} {
		assert.Equal(t, []string{"suspend:alice"}, p.actions, "must never publish an active %s configuration", p.name)
	}
}

// sequenceProvisioner appends "<name>:<action>" to a shared log so a
// test can assert cross-provisioner ordering.
type sequenceProvisioner struct {
	name string
	log  *[]string
}

func (s *sequenceProvisioner) Name() string { return s.name }
func (s *sequenceProvisioner) Provision(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	*s.log = append(*s.log, s.name+":provision")
	return &provisioner.Result{}, nil
}
func (s *sequenceProvisioner) Deprovision(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	*s.log = append(*s.log, s.name+":deprovision")
	return &provisioner.Result{}, nil
}
func (s *sequenceProvisioner) Suspend(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	*s.log = append(*s.log, s.name+":suspend")
	return &provisioner.Result{}, nil
}
func (s *sequenceProvisioner) Resume(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	*s.log = append(*s.log, s.name+":resume")
	return &provisioner.Result{}, nil
}
func (s *sequenceProvisioner) Validate(_ context.Context) error { return nil }

// TestSyncDeleteRunsProvisionersInReverseOrder pins teardown-safe
// ordering: creation runs system -> ... -> mail, deletion must run the
// exact reverse so nothing is torn down while a later-stage resource
// still depends on it (e.g. the Linux user must outlive the runtime
// processes and web configs that reference it).
func TestSyncDeleteRunsProvisionersInReverseOrder(t *testing.T) {
	var log []string
	reg := provisioner.NewRegistry()
	reg.Register(&sequenceProvisioner{name: "system", log: &log})
	reg.Register(&sequenceProvisioner{name: "web", log: &log})

	orch := orchestrator.New(reg, t.TempDir(), true, true, false)

	current := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active",
				Domains: []*agentv1.Domain{{Name: "example.com"}}},
		},
	}
	desired := &agentv1.DesiredState{}

	result, err := orch.Sync(context.Background(), current, desired)
	require.NoError(t, err)
	require.True(t, result.Success)

	assert.Equal(t, []string{"web:deprovision", "system:deprovision"}, log,
		"deletion must run provisioners in reverse creation order")
}

// TestSyncDeleteRemovesVhostsBeforeCertificates pins the one exception to
// reverse order: ssl deletes the certificate files the tenant's TLS vhosts
// name, and until web removes those vhosts nginx -t fails for every tenant.
func TestSyncDeleteRemovesVhostsBeforeCertificates(t *testing.T) {
	var log []string
	reg := provisioner.NewRegistry()
	for _, name := range []string{"system", "web", "dns", "ssl"} {
		reg.Register(&sequenceProvisioner{name: name, log: &log})
	}
	orch := orchestrator.New(reg, t.TempDir(), true, true, true)

	current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t1", Username: "alice", Status: "active",
		Domains: []*agentv1.Domain{{Name: "example.com", SslEnabled: true}},
	}}}
	result, err := orch.Sync(context.Background(), current, &agentv1.DesiredState{})
	require.NoError(t, err)
	require.True(t, result.Success)

	assert.Equal(t, []string{"dns:deprovision", "web:deprovision", "ssl:deprovision", "system:deprovision"}, log)
}

// TestReconcileTenantChecksOwnershipAgainstEveryTenant: the reconciler
// re-applies one tenant at a time, but the database ownership check must
// still see every other tenant, or two tenants recording one database name
// would both have it re-provisioned.
func TestReconcileTenantChecksOwnershipAgainstEveryTenant(t *testing.T) {
	dbProv := &recordingProvisioner{name: "db"}
	reg := provisioner.NewRegistry()
	reg.Register(dbProv)
	o := orchestrator.New(reg, "/home", false, false, false)
	stored := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "t1", Username: "alice", Status: "active", Databases: []*agentv1.Database{{Name: "shop", Engine: "mariadb", Username: "alice_u"}}},
		{Id: "t2", Username: "bob", Status: "active", Databases: []*agentv1.Database{{Name: "shop", Engine: "mariadb", Username: "bob_u"}}},
	}}

	result, err := o.ReconcileTenant(context.Background(), stored, "t1")
	require.NoError(t, err)
	assert.False(t, result.Success, "a database another tenant records must not reconcile")
	assert.Empty(t, dbProv.actions)
}

// TestReconcileTenantAppliesOnlyThatTenant pins that the rest of the state
// is context for the ownership check, never re-applied.
func TestReconcileTenantAppliesOnlyThatTenant(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	o := orchestrator.New(reg, "/home", true, true, false)
	stored := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "t1", Username: "alice", Status: "active"},
		{Id: "t2", Username: "bob", Status: "suspended"},
	}}

	result, err := o.ReconcileTenant(context.Background(), stored, "t2")
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Equal(t, []string{"suspend:bob"}, systemProv.actions)

	result, err = o.ReconcileTenant(context.Background(), stored, "missing")
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Empty(t, result.Results)
}

func dnsOnlyOrchestrator() (*orchestrator.Orchestrator, *recordingProvisioner) {
	dnsProv := &recordingProvisioner{name: "dns"}
	reg := provisioner.NewRegistry()
	reg.Register(dnsProv)
	return orchestrator.New(reg, "/home", false, false, true).WithDNSOnlyProfile(), dnsProv
}

func dnsOnlyTenantState() *agentv1.DesiredState {
	return &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t1", Username: "alice", Status: "active",
		Domains:   []*agentv1.Domain{{Name: "alice.example", DocumentRoot: "/home/alice/public_html"}},
		Databases: []*agentv1.Database{{Name: "alice_db", Engine: "postgresql", Username: "alice_u", Password: "p"}},
	}}}
}

// A DNS-only node serves zones through DNSService and holds no tenants, so
// every tenant-state path refuses before any provisioner runs.
func TestDNSOnlyProfileRefusesTenantState(t *testing.T) {
	ctx := context.Background()
	o, dnsProv := dnsOnlyOrchestrator()
	desired := dnsOnlyTenantState()

	_, err := o.Sync(ctx, nil, desired)
	require.ErrorContains(t, err, "dns-only node does not host tenants")
	_, err = o.Reconcile(ctx, desired)
	require.ErrorContains(t, err, "dns-only node does not host tenants")
	_, err = o.ReconcileTenant(ctx, desired, "t1")
	require.ErrorContains(t, err, "dns-only node does not host tenants")
	// SyncState and ApplyChange admit databases before they sync.
	err = o.PreflightDatabases(ctx, nil, desired, "t1")
	require.ErrorContains(t, err, "dns-only node does not host tenants")
	assert.Empty(t, dnsProv.actions)
}

func TestDNSOnlyProfileSyncsEmptyState(t *testing.T) {
	o, dnsProv := dnsOnlyOrchestrator()
	result, err := o.Sync(context.Background(), nil, &agentv1.DesiredState{NodeId: "n1"})
	require.NoError(t, err)
	assert.True(t, result.Success)
	require.NoError(t, o.PreflightDatabases(context.Background(), nil, &agentv1.DesiredState{}))
	assert.Empty(t, dnsProv.actions)
}

func TestDNSOnlyProfileRefusesTenantRemoval(t *testing.T) {
	o, dnsProv := dnsOnlyOrchestrator()
	current := dnsOnlyTenantState()
	// Keep DNS as the only required provisioner, so missing DB wiring
	// cannot prevent the destructive path independently of the profile.
	current.Tenants[0].Databases = nil
	desired := &agentv1.DesiredState{}
	_, err := o.Sync(context.Background(), current, desired)
	require.ErrorContains(t, err, "dns-only node does not host tenants")
	require.ErrorContains(t, o.PreflightDatabases(context.Background(), current, desired, "t1"), "dns-only node does not host tenants")
	assert.Empty(t, dnsProv.actions, "an empty snapshot must not delete zones from stored tenant state")
}

func TestSuspendedCreationNeverStartsRuntime(t *testing.T) {
	reg := provisioner.NewRegistry()
	system, runtime := &recordingProvisioner{name: "system"}, &recordingProvisioner{name: "runtime"}
	reg.Register(system)
	reg.Register(runtime)
	orch := orchestrator.New(reg, "/home", true, false, false)
	result, err := orch.Sync(t.Context(), nil, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t1", Username: "alice", Status: "suspended", Runtime: &agentv1.RuntimeConfig{Runtime: "node"},
	}}})
	require.NoError(t, err)
	require.True(t, result.Success)
	assert.Equal(t, []string{"provision:alice", "suspend:alice"}, system.actions)
	assert.Equal(t, []string{"suspend:alice"}, runtime.actions)
}

// An absent setting and one that keeps no version are different accounts.
func TestDiffNoticesStaticRevisions(t *testing.T) {
	keeping := func(n uint32) *agentv1.StaticRevisions { return &agentv1.StaticRevisions{Keep: n} }
	for _, tc := range []struct {
		name            string
		current, wanted *agentv1.StaticRevisions
		changed         bool
	}{
		{"both absent", nil, nil, false},
		{"same keep", keeping(5), keeping(5), false},
		{"absent to none", nil, keeping(0), true},
		{"none to absent", keeping(0), nil, true},
		{"none to five", keeping(0), keeping(5), true},
		{"five to none", keeping(5), keeping(0), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := func(keep *agentv1.StaticRevisions) *agentv1.DesiredState {
				return &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active", StaticRevisions: keep}}}
			}
			diff := orchestrator.ComputeDiff(state(tc.current), state(tc.wanted))
			assert.Equal(t, tc.changed, len(diff.ToUpdate) == 1)
		})
	}
}
