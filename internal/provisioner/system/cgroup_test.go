package system_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/system"
)

// Every tenant goes through the system stage, including static-runtime
// tenants the runtime stage never sees. Their cron jobs are attached to the
// tenant cgroup by phpanel-cgexec, so the cgroup and its limits must exist
// whatever the runtime is.
func TestProvisionCreatesTenantCgroupForStaticRuntime(t *testing.T) {
	for _, runtimeName := range []string{"", "static"} {
		t.Run("runtime="+runtimeName, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), "phpanel")
			p := system.New(&mockPlatform{absentBeforeCreate: true}, "/home", &fakeQuota{}).WithCgroupBase(base)
			tenant := newTenant()
			tenant.HomeDir = t.TempDir()
			tenant.Runtime = provisioner.RuntimeInfo{Runtime: runtimeName}
			tenant.Limits = provisioner.ResourceLimits{
				CPUQuotaUS: 50000, CPUPeriodUS: 100000, MemoryMaxBytes: 134217728, PidsMax: 30,
			}

			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)

			dir := filepath.Join(base, "tenant-alice")
			for file, want := range map[string]string{
				"cpu.max":    "50000 100000\n",
				"memory.max": "134217728\n",
				"pids.max":   "30\n",
			} {
				got, err := os.ReadFile(filepath.Join(dir, file))
				require.NoError(t, err, file)
				assert.Equal(t, want, string(got), file)
			}
		})
	}
}

// A tenant without its cgroup would run cron jobs outside every limit, so the
// system stage fails closed rather than reporting the tenant provisioned.
func TestProvisionFailsClosedWhenTenantCgroupCannotBeCreated(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	mock := &mockPlatform{absentBeforeCreate: true}
	p := system.New(mock, "/home", &fakeQuota{}).WithCgroupBase(blocker)
	tenant := newTenant()
	tenant.HomeDir = t.TempDir()

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cgroup")
	for _, action := range mock.actions {
		assert.NotContains(t, action, "nft-add", "the tenant must not be reported ready without its cgroup")
	}
}

// After a reboot cgroupfs is empty; a resumed tenant's cron line would then
// have no cgroup to attach to until the next reconcile, so Resume recreates it.
func TestResumeEnsuresTenantCgroup(t *testing.T) {
	base := filepath.Join(t.TempDir(), "phpanel")
	mock := &mockPlatform{exists: true, managed: true}
	p := system.New(mock, "/home", &fakeQuota{}).WithCgroupBase(base)
	tenant := newTenant()
	tenant.HomeDir = t.TempDir()

	_, err := p.Resume(context.Background(), tenant)
	require.NoError(t, err)
	assert.DirExists(t, filepath.Join(base, "tenant-alice"))
}

func TestDeprovisionRemovesTenantCgroupBeforeDeletingUser(t *testing.T) {
	base := filepath.Join(t.TempDir(), "phpanel")
	dir := filepath.Join(base, "tenant-alice")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	var cgroupAtDelete bool
	mock := &mockPlatform{exists: true, managed: true}
	mock.beforeDelete = func() {
		_, err := os.Stat(dir)
		cgroupAtDelete = err == nil
	}
	p := system.New(mock, "/home", &fakeQuota{}).WithCgroupBase(base)

	_, err := p.Deprovision(context.Background(), newTenant())
	require.NoError(t, err)
	assert.Contains(t, mock.actions, "delete-user:alice")
	assert.False(t, cgroupAtDelete, "the cgroup must be gone before the account is deleted")
	assert.NoDirExists(t, dir)
}

func TestDeprovisionPreservesResourcesWhenCgroupRemovalFails(t *testing.T) {
	base := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(base, nil, 0o600))
	mock := &mockPlatform{exists: true, managed: true, nftRules: map[int]bool{1000: true}}
	q := &fakeQuota{}
	p := system.New(mock, "/home", q).WithCgroupBase(base)
	tenant := newTenant()

	_, err := p.Deprovision(context.Background(), tenant)
	require.ErrorContains(t, err, "remove tenant cgroup")
	assert.True(t, mock.nftRules[1000], "a surviving tenant must keep its firewall isolation")
	assert.Empty(t, q.removed, "a surviving tenant must keep its quota container and data")
	assert.NotContains(t, mock.actions, "delete-user:alice")

	// Recovery is an idempotent retry once cgroup removal is possible.
	require.NoError(t, os.Remove(base))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "tenant-alice"), 0o755))
	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.False(t, mock.nftRules[1000])
	assert.Equal(t, []string{"alice"}, q.removed)
	assert.Contains(t, mock.actions, "delete-user:alice")
}

func TestResumeKeepsAccountLockedWhenCgroupCreationFails(t *testing.T) {
	base := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(base, nil, 0o600))
	mock := &mockPlatform{exists: true, managed: true}
	p := system.New(mock, "/home", &fakeQuota{}).WithCgroupBase(base)

	_, err := p.Resume(context.Background(), newTenant())
	require.ErrorContains(t, err, "cgroup")
	assert.NotContains(t, mock.actions, "unlock-user:alice")
}

func TestStaticProfileHome(t *testing.T) {
	for _, static := range []bool{false, true} {
		home := t.TempDir()
		tenant := newTenant()
		tenant.HomeDir = home
		tenant.Runtime = provisioner.RuntimeInfo{Runtime: "static"}
		p := system.New(&mockPlatform{absentBeforeCreate: true}, "/home", &fakeQuota{}).WithStaticProfile(static)
		_, err := p.Provision(t.Context(), tenant)
		require.NoError(t, err)
		if static {
			require.NoDirExists(t, filepath.Join(home, "public_html"))
		} else {
			require.DirExists(t, filepath.Join(home, "public_html"))
		}
		require.DirExists(t, filepath.Join(home, "logs"))
	}
}
