package system_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner/system"
)

// The reconciler re-applies desired state every tick and treats a
// non-zero Changed as drift it just corrected, which gates the
// drift_fixed event. This provisioner counted the nftables rule and the
// disk quota on every pass, so a converged node reported drift every
// five minutes forever.
func TestProvisionIsQuietOnceConverged(t *testing.T) {
	plat := &mockPlatform{absentBeforeCreate: true, lookupUID: 1001, lookupGID: 1001, homeMatches: true}
	fq := &fakeQuota{}
	identity := &fakeIdentityStore{}
	p := system.New(plat, t.TempDir(), fq).WithIdentityStore(identity)

	tenant := newTenant()
	tenant.HomeDir = t.TempDir()
	tenant.Limits.DiskQuotaBytes = 2 << 30
	tenant.Limits.InodesSoft = 5000
	tenant.Limits.InodesHard = 10000

	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, first.Changed, "first pass creates the user, rule and quota")

	// The mock platform keeps the user and the nftables rule, and the
	// fake backend keeps the applied caps, exactly as the real host does.
	plat.exists = true

	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed,
		"a converged node must report no drift; reporting some emits a drift event every tick")
	// "user exists" is an observation, not a change claim. Nothing in a
	// no-op pass may say it created or applied anything.
	for _, msg := range second.Messages {
		assert.NotContains(t, msg, "created")
		assert.NotContains(t, msg, "added")
		assert.NotContains(t, msg, "quota set")
	}
}

// A plan change is real drift and must still be reported, otherwise the
// operator loses the signal that the reconciler corrected something.
func TestProvisionReportsARealQuotaChange(t *testing.T) {
	plat := &mockPlatform{absentBeforeCreate: true, lookupUID: 1001, lookupGID: 1001, homeMatches: true}
	fq := &fakeQuota{}
	identity := &fakeIdentityStore{}
	p := system.New(plat, t.TempDir(), fq).WithIdentityStore(identity)

	tenant := newTenant()
	tenant.HomeDir = t.TempDir()
	tenant.Limits.DiskQuotaBytes = 2 << 30

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	plat.exists = true

	tenant.Limits.DiskQuotaBytes = 4 << 30
	third, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, third.Changed, "a new cap is real drift")
}

func TestMissingReleaseMountBlocksActivationButNotSuspension(t *testing.T) {
	plat := &mockPlatform{absentBeforeCreate: true, lookupUID: 1001, lookupGID: 1001, homeMatches: true}
	p := system.New(plat, t.TempDir(), &fakeQuota{}).WithIdentityStore(&fakeIdentityStore{}).WithStaticProfile(true).WithReleaseQuotas(t.TempDir())
	tenant := newTenant()
	tenant.ID = "bffe0000-1111-2222-3333-0123456789ab"
	tenant.HomeDir = t.TempDir()
	tenant.Runtime.Runtime = "static"
	tenant.Limits.DiskQuotaBytes = 512 << 20
	_, err := p.Provision(t.Context(), tenant)
	require.ErrorContains(t, err, "release")
	plat.exists = true
	_, err = p.Suspend(t.Context(), tenant)
	require.NoError(t, err)
	_, err = p.Resume(t.Context(), tenant)
	require.ErrorContains(t, err, "release")
	assert.NotContains(t, plat.actions, "unlock-user:alice")
	_, err = p.Deprovision(t.Context(), tenant)
	require.ErrorContains(t, err, "release")
	assert.NotContains(t, plat.actions, "delete-user:alice")
}
