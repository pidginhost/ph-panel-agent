package system_test

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/system"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func hostFloor(t *testing.T) platform.TenantIDFloor {
	t.Helper()
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	return floor
}

// A reserved name is refused before the platform is asked anything: the
// system stage must never look up, lock, unlock, or delete a host account.
func TestSystemRefusesReservedUsernames(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"root", "www-data", "mysql", "_rspamd", "systemd-network"} {
		t.Run(name, func(t *testing.T) {
			mock := &mockPlatform{exists: true, managed: true, homeMatches: true}
			fq := &fakeQuota{}
			p := system.New(mock, "/home", fq)
			tenant := newTenant()
			tenant.Username = name
			tenant.HomeDir = "/home/" + name

			_, err := p.Provision(ctx, tenant)
			require.Error(t, err)
			_, err = p.Suspend(ctx, tenant)
			require.Error(t, err)
			_, err = p.Resume(ctx, tenant)
			require.Error(t, err)
			_, err = p.Deprovision(ctx, tenant)
			require.Error(t, err)

			assert.Empty(t, mock.actions)
			assert.Empty(t, fq.ensured)
			assert.Empty(t, fq.removed)
		})
	}
}

// useradd allocates from UID_MIN upwards, so a resolved id below the floor
// means the name maps to a root or system account. The stage must fail
// before the id reaches the tenant, the identity store, or nftables.
func TestProvisionRefusesIdentityBelowFloor(t *testing.T) {
	floor := hostFloor(t)
	for _, tc := range []struct {
		name     string
		uid, gid int
		existing bool
	}{
		{name: "new account resolves to a system uid", uid: 33, gid: floor.GID},
		{name: "new account resolves to a system gid", uid: floor.UID, gid: 42},
		{name: "new account one below the uid floor", uid: floor.UID - 1, gid: floor.GID},
		{name: "managed account resolves to a system uid", uid: 33, gid: 33, existing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &mockPlatform{absentBeforeCreate: !tc.existing, exists: tc.existing, managed: tc.existing, lookupUID: tc.uid, lookupGID: tc.gid}
			store := &fakeIdentityStore{}
			p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store)
			tenant := newTenant()
			tenant.UID, tenant.GID = 0, 0

			_, err := p.Provision(context.Background(), tenant)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "floor")
			assert.Zero(t, tenant.UID, "a refused identity must not reach later stages")
			assert.Zero(t, tenant.GID)
			assert.Empty(t, store.saved)
			for _, action := range mock.actions {
				assert.NotContains(t, action, "nft-add")
			}
		})
	}
}

func TestSuspendAndResumeRefuseUnmanagedAccounts(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		mock *mockPlatform
	}{
		{name: "operator login with the tenant's name", mock: &mockPlatform{exists: true, lookupUID: 1000, lookupGID: 1000}},
		{name: "managed marker on a system uid", mock: &mockPlatform{exists: true, managed: true, lookupUID: 34, lookupGID: 34}},
		{name: "missing account", mock: &mockPlatform{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := system.New(tc.mock, "/home", &fakeQuota{})

			_, err := p.Suspend(ctx, newTenant())
			require.Error(t, err)
			_, err = p.Resume(ctx, newTenant())
			require.Error(t, err)
			assert.Empty(t, tc.mock.actions, "an unverified account must not be locked or unlocked")
		})
	}
}

// Resume runs before cron and runtime in the chain, and those stages act as
// the account, so it hands them the verified ids exactly as Provision does.
func TestResumeUnlocksVerifiedAccountAndResolvesIdentity(t *testing.T) {
	mock := &mockPlatform{exists: true, homeMatches: true, lookupUID: 1234, lookupGID: 1235}
	store := &fakeIdentityStore{loaded: map[string]state.TenantIdentity{
		"t1": {TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 1234, GID: 1235},
	}}
	p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store)
	tenant := newTenant()
	tenant.UID, tenant.GID = 0, 0

	_, err := p.Resume(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{"unlock-user:alice"}, mock.actions)
	assert.Equal(t, 1234, tenant.UID)
	assert.Equal(t, 1235, tenant.GID)
}

func TestResumeRefusesIdentityMismatch(t *testing.T) {
	mock := &mockPlatform{exists: true, homeMatches: true, lookupUID: 1234, lookupGID: 1234}
	store := &fakeIdentityStore{loaded: map[string]state.TenantIdentity{
		"t1": {TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 4321, GID: 4321},
	}}
	p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store)

	_, err := p.Resume(context.Background(), newTenant())
	require.Error(t, err)
	assert.Empty(t, mock.actions)
}

// Deleting a tenant runs `userdel -r` as root. A tenant named after an
// account the agent does not manage must never delete that account or its
// home, and a uid below the floor must never have its nftables rule or quota
// container removed.
func TestDeprovisionRefusesAccountsItDoesNotManage(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mock   *mockPlatform
		uid    int
		loaded map[string]state.TenantIdentity
	}{
		{name: "operator login with the tenant's name", mock: &mockPlatform{exists: true, lookupUID: 1000, lookupGID: 1000}},
		{name: "managed account lookup fails closed", mock: &mockPlatform{exists: true, managed: true, lookupErr: true}},
		{name: "resolved system uid", mock: &mockPlatform{lookupUID: 33, lookupGID: 33}},
		{name: "supplied system uid", mock: &mockPlatform{}, uid: 33},
		{
			name: "identity row for another home",
			mock: &mockPlatform{exists: true, homeMatches: true, lookupUID: 1000, lookupGID: 1000},
			loaded: map[string]state.TenantIdentity{
				"t1": {TenantID: "t1", Username: "alice", HomeDir: "/srv/alice", UID: 1000, GID: 1000},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fq := &fakeQuota{}
			store := &fakeIdentityStore{loaded: tc.loaded}
			p := system.New(tc.mock, "/home", fq).WithIdentityStore(store)
			tenant := newTenant()
			tenant.UID, tenant.GID = tc.uid, tc.uid

			_, err := p.Deprovision(context.Background(), tenant)
			require.Error(t, err)
			assert.Empty(t, tc.mock.actions, "no nftables removal and no userdel")
			assert.Empty(t, fq.removed)
			assert.Empty(t, store.deleted)
		})
	}
}

func TestDeprovisionDeletesVerifiedExistingAccount(t *testing.T) {
	mock := &mockPlatform{exists: true, managed: true, lookupUID: 1234, lookupGID: 1234}
	fq := &fakeQuota{}
	p := system.New(mock, "/home", fq)
	tenant := newTenant()
	tenant.UID, tenant.GID = 0, 0

	_, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{"nft-remove:1234", "delete-user:alice"}, mock.actions)
	assert.Equal(t, []string{"alice"}, fq.removed)
}

// A failed `id` command must not bypass ownership checks in teardown.
func TestDeprovisionRefusesUnverifiedFallbackIdentity(t *testing.T) {
	for _, supplied := range []bool{false, true} {
		t.Run(fmt.Sprintf("supplied=%v", supplied), func(t *testing.T) {
			mock := &mockPlatform{exists: false, lookupUID: 1234, lookupGID: 1234}
			fq := &fakeQuota{}
			tenant := newTenant()
			if !supplied {
				tenant.UID, tenant.GID = 0, 0
			}
			_, err := system.New(mock, "/home", fq).Deprovision(context.Background(), tenant)
			require.Error(t, err)
			assert.Empty(t, mock.actions)
			assert.Empty(t, fq.removed)
		})
	}
}

type absentAccountPlatform struct{ mockPlatform }

func (*absentAccountPlatform) LookupUserIDs(context.Context, string) (int, int, error) {
	return 0, 0, fmt.Errorf("lookup: %w", user.UnknownUserError("alice"))
}

func TestDeprovisionAlreadyAbsentAccount(t *testing.T) {
	for _, persisted := range []bool{false, true} {
		t.Run(fmt.Sprintf("persisted=%v", persisted), func(t *testing.T) {
			mock := &absentAccountPlatform{}
			fq := &fakeQuota{}
			store := &fakeIdentityStore{}
			if persisted {
				store.loaded = map[string]state.TenantIdentity{"t1": {
					TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 1234, GID: 1234,
				}}
			}
			tenant := newTenant()
			tenant.UID, tenant.GID = 0, 0
			_, err := system.New(mock, "/home", fq).WithIdentityStore(store).Deprovision(context.Background(), tenant)
			require.NoError(t, err)
			assert.NotContains(t, mock.actions, "delete-user:alice")
			if persisted {
				assert.Empty(t, mock.actions, "an absent account UID may already have been recycled")
				assert.Equal(t, []string{"alice"}, fq.removed)
			} else {
				assert.Empty(t, mock.actions)
				assert.Empty(t, fq.removed)
			}
		})
	}
}

// The identity stays until Redis cleanup succeeds, so a repeated removal still
// finds the tenant and finishes.
func TestDeprovisionRepeatsRedisCleanup(t *testing.T) {
	mock := &mockPlatform{exists: true, managed: true, lookupUID: 1234, lookupGID: 1234}
	store := &fakeIdentityStore{}
	var cleaned []string
	cleanupErr := errors.New("redis is down")
	p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store).
		WithRedisCleanup(func(_ context.Context, username string) error {
			assert.Contains(t, mock.actions, "delete-user:alice", "tenant processes must be gone first")
			cleaned = append(cleaned, username)
			return cleanupErr
		})

	_, err := p.Deprovision(context.Background(), newTenant())
	require.ErrorIs(t, err, cleanupErr)
	assert.Empty(t, store.deleted)

	cleanupErr = nil
	_, err = p.Deprovision(context.Background(), newTenant())
	require.NoError(t, err)
	assert.Equal(t, []string{"alice", "alice"}, cleaned)
	assert.Equal(t, []string{"t1"}, store.deleted)
}

func TestSuspendPublishesOnlyVerifiedIdentity(t *testing.T) {
	mock := &mockPlatform{exists: true, managed: true, lookupUID: 1234, lookupGID: 1235}
	tenant := newTenant()
	tenant.UID, tenant.GID = 0, 0
	_, err := system.New(mock, "/home", &fakeQuota{}).Suspend(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1234, tenant.UID)
	assert.Equal(t, 1235, tenant.GID)
}

func TestVerifyDeprovisionRefusesUnprovenHome(t *testing.T) {
	for _, missingHome := range []bool{false, true} {
		t.Run(fmt.Sprintf("missingHome=%v", missingHome), func(t *testing.T) {
			tenant := newTenant()
			tenant.HomeDir = t.TempDir()
			if missingHome {
				tenant.HomeDir += "/absent"
			}
			p := system.New(&absentAccountPlatform{}, "/home", &fakeQuota{})
			err := p.VerifyDeprovision(context.Background(), tenant)
			if missingHome {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestProvisionDoesNotTrustFailedExistenceProbe(t *testing.T) {
	for _, lookupError := range []bool{false, true} {
		t.Run(fmt.Sprintf("lookupError=%v", lookupError), func(t *testing.T) {
			mock := &mockPlatform{exists: false, lookupErr: lookupError}
			fq := &fakeQuota{}
			_, err := system.New(mock, "/home", fq).Provision(context.Background(), newTenant())
			require.Error(t, err)
			assert.Empty(t, mock.actions, "must not run useradd against an unverified account")
			assert.Empty(t, fq.ensured, "must not create or mount a quota container over an operator home")
		})
	}
}
