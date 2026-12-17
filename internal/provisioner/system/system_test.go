package system_test

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/system"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// mockPlatform records method calls for assertions.
// Only implements the methods the system provisioner uses.
type mockPlatform struct {
	absentBeforeCreate bool
	actions            []string
	exists             bool
	lookupErr          bool
	lookupUID          int
	lookupGID          int
	managed            bool
	managedErr         error
	homeMatches        bool
	homeErr            error
	nftRemoveErr       error
	nftRules           map[int]bool
	// beforeDelete, when set, runs at the start of DeleteUser so a test can
	// observe what teardown already did before the account is removed.
	beforeDelete    func()
	beforeNftRemove func()
}

func (m *mockPlatform) CreateUser(_ context.Context, username, homeDir string, uid, gid int) error {
	m.actions = append(m.actions, fmt.Sprintf("create-user:%s", username))
	m.absentBeforeCreate = false
	return nil
}
func (m *mockPlatform) DeleteUser(_ context.Context, username string) error {
	if m.beforeDelete != nil {
		m.beforeDelete()
	}
	m.actions = append(m.actions, fmt.Sprintf("delete-user:%s", username))
	return nil
}
func (m *mockPlatform) LockUser(_ context.Context, username string) error {
	m.actions = append(m.actions, fmt.Sprintf("lock-user:%s", username))
	return nil
}
func (m *mockPlatform) UnlockUser(_ context.Context, username string) error {
	m.actions = append(m.actions, fmt.Sprintf("unlock-user:%s", username))
	return nil
}
func (m *mockPlatform) UserExists(_ context.Context, username string) bool { return m.exists }
func (m *mockPlatform) IsManagedTenantUser(_ context.Context, _, _ string) (bool, error) {
	return m.managed, m.managedErr
}
func (m *mockPlatform) TenantUserHomeMatches(_ context.Context, _, _ string) (bool, error) {
	return m.homeMatches, m.homeErr
}
func (m *mockPlatform) LookupUserIDs(_ context.Context, username string) (int, int, error) {
	if m.absentBeforeCreate {
		return 0, 0, user.UnknownUserError(username)
	}
	if m.lookupErr {
		return 0, 0, fmt.Errorf("lookup failed for %s", username)
	}
	uid, gid := m.lookupUID, m.lookupGID
	if uid == 0 {
		uid = 1000
	}
	if gid == 0 {
		gid = 1000
	}
	return uid, gid, nil
}

// Mirrors the real providers: the rule stays in the chain once installed,
// so a re-apply reports no change.
func (m *mockPlatform) AddNftablesRule(_ context.Context, uid int) (bool, error) {
	m.actions = append(m.actions, fmt.Sprintf("nft-add:%d", uid))
	if m.nftRules == nil {
		m.nftRules = map[int]bool{}
	}
	if m.nftRules[uid] {
		return false, nil
	}
	m.nftRules[uid] = true
	return true, nil
}
func (m *mockPlatform) RemoveNftablesRule(_ context.Context, uid int) error {
	if m.beforeNftRemove != nil {
		m.beforeNftRemove()
	}
	if m.nftRemoveErr != nil {
		return m.nftRemoveErr
	}
	m.actions = append(m.actions, fmt.Sprintf("nft-remove:%d", uid))
	delete(m.nftRules, uid)
	return nil
}
func (m *mockPlatform) ID() string                                                 { return "debian" }
func (m *mockPlatform) String() string                                             { return "debian-12" }
func (m *mockPlatform) InstallPackages(_ context.Context, pkgs ...string) error    { return nil }
func (m *mockPlatform) InstallPackageVersion(_ context.Context, _, _ string) error { return nil }
func (m *mockPlatform) RemovePackages(_ context.Context, pkgs ...string) error     { return nil }
func (m *mockPlatform) ServiceStart(_ context.Context, name string) error          { return nil }
func (m *mockPlatform) ServiceStop(_ context.Context, name string) error           { return nil }
func (m *mockPlatform) ServiceReload(_ context.Context, name string) error         { return nil }
func (m *mockPlatform) ServiceEnable(_ context.Context, name string) error         { return nil }
func (m *mockPlatform) ConfigPath(service string) string                           { return "/etc/" + service }
func (m *mockPlatform) LoadMACProfile(_ context.Context, profile []byte) error     { return nil }
func (m *mockPlatform) ValidateServiceConfig(_ context.Context, name string) error { return nil }
func (m *mockPlatform) AddUserToGroup(_ context.Context, userName, group string) error {
	m.actions = append(m.actions, fmt.Sprintf("add-user-to-group:%s:%s", userName, group))
	return nil
}
func (m *mockPlatform) WebServerUser() string { return "www-data" }

// fakeQuota records quota.Backend calls so tests can assert the system
// provisioner converges quota state through the backend.
type fakeQuota struct {
	ensured         []quota.TenantRef
	setBytes        map[string]uint64
	setInodesSoft   map[string]uint64
	setInodesHard   map[string]uint64
	removed         []string
	ensureErr       error
	ensureErrOnCall int
	setErr          error
	removeErr       error
	beforeRemove    func()
	setCalls        int
	applied         map[string]quotaCaps
}

func (f *fakeQuota) Name() string                        { return "fake" }
func (f *fakeQuota) EnsureReady(_ context.Context) error { return nil }
func (f *fakeQuota) EnsureTenant(_ context.Context, t quota.TenantRef) error {
	f.ensured = append(f.ensured, t)
	if f.ensureErr != nil && (f.ensureErrOnCall == 0 || len(f.ensured) == f.ensureErrOnCall) {
		return f.ensureErr
	}
	return nil
}

// Mirrors the real backends: applying caps that already match is a
// no-op, so a converged tenant reports no change.
func (f *fakeQuota) SetQuota(_ context.Context, t quota.TenantRef, hardBytes, inodesSoft, inodesHard uint64) (bool, error) {
	if f.setBytes == nil {
		f.setBytes = map[string]uint64{}
		f.setInodesSoft = map[string]uint64{}
		f.setInodesHard = map[string]uint64{}
	}
	f.setCalls++
	unchanged := f.applied[t.Username] == quotaCaps{hardBytes, inodesSoft, inodesHard}
	f.setBytes[t.Username] = hardBytes
	f.setInodesSoft[t.Username] = inodesSoft
	f.setInodesHard[t.Username] = inodesHard
	if f.setErr != nil {
		return false, f.setErr
	}
	if unchanged {
		return false, nil
	}
	if f.applied == nil {
		f.applied = map[string]quotaCaps{}
	}
	f.applied[t.Username] = quotaCaps{hardBytes, inodesSoft, inodesHard}
	return true, nil
}

type quotaCaps struct {
	hardBytes  uint64
	inodesSoft uint64
	inodesHard uint64
}

func (f *fakeQuota) Usage(_ context.Context) (map[string]uint64, error) { return nil, nil }
func (f *fakeQuota) RemoveTenant(_ context.Context, t quota.TenantRef) error {
	if f.beforeRemove != nil {
		f.beforeRemove()
	}
	f.removed = append(f.removed, t.Username)
	return f.removeErr
}

func newTenant() *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  "/home/alice",
		UID:      1001,
		GID:      1001,
	}
}

func TestProvisionCreatesUser(t *testing.T) {
	mock := &mockPlatform{absentBeforeCreate: true}
	fq := &fakeQuota{}
	p := system.New(mock, "/home", fq)
	tenant := newTenant()

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)
	assert.Contains(t, mock.actions, "create-user:alice")
	// The quota container is ensured before useradd, then repaired once
	// the system-resolved UID/GID is known.
	require.Len(t, fq.ensured, 2)
	assert.Equal(t, "alice", fq.ensured[0].Username)
	assert.Zero(t, fq.ensured[0].UID)
	assert.Zero(t, fq.ensured[0].GID)
	assert.Equal(t, 1000, fq.ensured[1].UID)
	assert.Equal(t, 1000, fq.ensured[1].GID)
	// nftables rule must use the system-resolved UID (1000 from
	// LookupUserIDs mock), not the stale tenant.UID the panel
	// shipped — see the 2026-04-29 UID-0 root-collision fix.
	assert.Contains(t, mock.actions, "nft-add:1000")
}

func TestProvisionExistingUserIsIdempotent(t *testing.T) {
	mock := &mockPlatform{exists: true, homeMatches: true}
	fq := &fakeQuota{}
	store := &fakeIdentityStore{loaded: map[string]state.TenantIdentity{
		"t1": {TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 1000, GID: 1000},
	}}
	p := system.New(mock, "/home", fq).WithIdentityStore(store)
	tenant := newTenant()

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	assert.NotContains(t, mock.actions, "create-user:alice")
	require.Len(t, fq.ensured, 1)
	assert.Equal(t, quota.TenantRef{Username: "alice", UID: 1000, HomeDir: "/home/alice", GID: 1000}, fq.ensured[0])
	// nftables rule must use the system-resolved UID (1000 from
	// LookupUserIDs mock), not the stale tenant.UID the panel
	// shipped — see the 2026-04-29 UID-0 root-collision fix.
	assert.Contains(t, mock.actions, "nft-add:1000")
}

func TestProvisionRejectsExistingAccountCollisions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mock   *mockPlatform
		loaded map[string]state.TenantIdentity
	}{
		{
			name: "untracked regular account",
			mock: &mockPlatform{exists: true, lookupUID: 1000, lookupGID: 1000, homeMatches: true},
		},
		{
			name: "untracked system account",
			mock: &mockPlatform{exists: true, lookupUID: 1, lookupGID: 1},
		},
		{
			name: "managed account lookup failure",
			mock: &mockPlatform{exists: true, managedErr: errors.New("getent unavailable")},
		},
		{
			name: "tracked account uid mismatch",
			mock: &mockPlatform{exists: true, lookupUID: 1000, lookupGID: 1000, homeMatches: true},
			loaded: map[string]state.TenantIdentity{
				"t1": {TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: 1001},
			},
		},
		{
			name: "tracked account home lookup failure",
			mock: &mockPlatform{exists: true, homeErr: errors.New("getent unavailable")},
			loaded: map[string]state.TenantIdentity{
				"t1": {TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 1000, GID: 1000},
			},
		},
		{
			name: "legacy tracked system account has different host home",
			mock: &mockPlatform{exists: true, lookupUID: 1, lookupGID: 1},
			loaded: map[string]state.TenantIdentity{
				"t1": {TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 1, GID: 1},
			},
		},
		{
			name: "tracked account home mismatch",
			mock: &mockPlatform{exists: true, lookupUID: 1000, lookupGID: 1000},
			loaded: map[string]state.TenantIdentity{
				"t1": {TenantID: "t1", Username: "alice", HomeDir: "/srv/alice", UID: 1000, GID: 1000},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeIdentityStore{loaded: tc.loaded}
			p := system.New(tc.mock, "/home", &fakeQuota{}).WithIdentityStore(store)

			_, err := p.Provision(context.Background(), newTenant())
			require.Error(t, err)
			assert.Empty(t, tc.mock.actions,
				"an unverified Unix account must not receive tenant policy")
		})
	}
}

func TestProvisionRecoversManagedAccountWhenIdentityWriteWasInterrupted(t *testing.T) {
	mock := &mockPlatform{exists: true, managed: true, lookupUID: 1000, lookupGID: 1000}
	store := &fakeIdentityStore{}
	p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store)

	_, err := p.Provision(context.Background(), newTenant())
	require.NoError(t, err)
	require.Len(t, store.saved, 1)
	assert.Equal(t, "t1", store.saved[0].TenantID)
	assert.Contains(t, mock.actions, "nft-add:1000")
}

// A failure to ensure the quota container must abort the provision
// before the user is created: on ZFS, creating the user first would
// land its files on the parent filesystem with no enforceable cap.
func TestProvisionFailsClosedWhenQuotaContainerFails(t *testing.T) {
	mock := &mockPlatform{absentBeforeCreate: true}
	fq := &fakeQuota{ensureErr: fmt.Errorf("zfs create failed")}
	p := system.New(mock, "/home", fq)
	tenant := newTenant()

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "quota container")
	assert.NotContains(t, mock.actions, "create-user:alice", "user must not be created when the quota container fails")
}

func TestProvisionFailsWhenPostLookupQuotaRepairFails(t *testing.T) {
	mock := &mockPlatform{absentBeforeCreate: true}
	fq := &fakeQuota{ensureErr: fmt.Errorf("zfs chown failed"), ensureErrOnCall: 2}
	p := system.New(mock, "/home", fq)
	tenant := newTenant()

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "quota container")
	assert.Contains(t, mock.actions, "create-user:alice")
	assert.NotContains(t, mock.actions, "nft-add:1000")
	require.Len(t, fq.ensured, 2)
	assert.Equal(t, 1000, fq.ensured[1].UID)
	assert.Equal(t, 1000, fq.ensured[1].GID)
}

func TestProvisionerName(t *testing.T) {
	mock := &mockPlatform{}
	p := system.New(mock, "/home", &fakeQuota{})
	assert.Equal(t, "system", p.Name())
}

func TestDeprovisionDeletesUser(t *testing.T) {
	mock := &mockPlatform{exists: true, managed: true, lookupUID: 1001, lookupGID: 1001}
	fq := &fakeQuota{}
	p := system.New(mock, "/home", fq)
	tenant := newTenant()

	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	assert.Contains(t, mock.actions, "nft-remove:1001")
	assert.Contains(t, mock.actions, "delete-user:alice")
	// The tenant's quota container is torn down on deprovision.
	assert.Contains(t, fq.removed, "alice")
}

// RemoveTenant must run before DeleteUser: a failure to destroy the
// quota container aborts the deprovision so a retry can converge,
// rather than deleting the account and orphaning the dataset.
func TestDeprovisionFailsClosedWhenQuotaRemoveFails(t *testing.T) {
	mock := &mockPlatform{exists: true, managed: true}
	fq := &fakeQuota{removeErr: fmt.Errorf("zfs destroy failed")}
	p := system.New(mock, "/home", fq)
	tenant := newTenant()

	_, err := p.Deprovision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "quota container")
	assert.NotContains(t, mock.actions, "delete-user:alice", "user must not be deleted when the quota container survives")
}

func TestDeprovisionResolvesUIDBeforeNftablesRemoval(t *testing.T) {
	mock := &mockPlatform{exists: true, managed: true, lookupUID: 1234, lookupGID: 1235}
	p := system.New(mock, "/home", &fakeQuota{})
	tenant := newTenant()
	tenant.UID = 0
	tenant.GID = 0

	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	assert.Contains(t, mock.actions, "nft-remove:1234")
	assert.Contains(t, mock.actions, "delete-user:alice")
	assert.Equal(t, 1234, tenant.UID)
	assert.Equal(t, 1235, tenant.GID)
}

func TestDeprovisionFailsAndKeepsUserWhenUIDLookupFails(t *testing.T) {
	mock := &mockPlatform{lookupErr: true}
	p := system.New(mock, "/home", &fakeQuota{})
	tenant := newTenant()
	tenant.UID = 0
	tenant.GID = 0

	_, err := p.Deprovision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "resolve uid")
	assert.NotContains(t, mock.actions, "nft-remove:0")
	assert.NotContains(t, mock.actions, "delete-user:alice")
}

// A failure to remove the tenant's nftables rule must abort the
// deprovision before the user is deleted: deleting the user frees the
// UID for reuse, and a recycled UID would inherit the stale skuid rule.
func TestDeprovisionFailsAndKeepsUserWhenNftablesRemovalFails(t *testing.T) {
	mock := &mockPlatform{exists: true, managed: true, nftRemoveErr: fmt.Errorf("nft delete failed")}
	p := system.New(mock, "/home", &fakeQuota{})
	tenant := newTenant()

	_, err := p.Deprovision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nftables")
	assert.NotContains(t, mock.actions, "delete-user:alice")
}

func TestValidatePassesWhenHomeBaseExists(t *testing.T) {
	mock := &mockPlatform{}
	p := system.New(mock, t.TempDir(), &fakeQuota{})
	require.NoError(t, p.Validate(context.Background()))
}

func TestValidateFailsWhenHomeBaseMissing(t *testing.T) {
	mock := &mockPlatform{}
	p := system.New(mock, filepath.Join(t.TempDir(), "does-not-exist"), &fakeQuota{})
	err := p.Validate(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "home base")
}

func TestValidateFailsWhenPlatformMissing(t *testing.T) {
	p := system.New(nil, t.TempDir(), &fakeQuota{})
	err := p.Validate(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "platform")
}

func TestSuspendLocksUser(t *testing.T) {
	// Suspend only locks an account the agent proves it manages; see
	// TestSuspendAndResumeRefuseUnmanagedAccounts.
	mock := &mockPlatform{exists: true, managed: true}
	p := system.New(mock, "/home", &fakeQuota{})
	tenant := newTenant()

	result, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	assert.Contains(t, mock.actions, "lock-user:alice")
}

func TestProvisionSetsDiskQuota(t *testing.T) {
	mock := &mockPlatform{absentBeforeCreate: true}
	fq := &fakeQuota{}
	p := system.New(mock, "/home", fq)
	tenant := newTenant()
	tenant.Limits = provisioner.ResourceLimits{
		DiskQuotaBytes: 10 * 1024 * 1024 * 1024, // 10 GB
		InodesSoft:     50000,
		InodesHard:     100000,
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, result.Changed, 2)
	assert.Equal(t, uint64(10*1024*1024*1024), fq.setBytes["alice"])
	assert.Equal(t, uint64(50000), fq.setInodesSoft["alice"])
	assert.Equal(t, uint64(100000), fq.setInodesHard["alice"])
}

// A plan may cap inodes without capping bytes; the quota call must
// still fire so the inode cap lands (block cap stays 0 = unlimited).
func TestProvisionSetsInodeQuotaWithoutDiskQuota(t *testing.T) {
	mock := &mockPlatform{absentBeforeCreate: true}
	fq := &fakeQuota{}
	p := system.New(mock, "/home", fq)
	tenant := newTenant()
	tenant.Limits = provisioner.ResourceLimits{InodesHard: 100000}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Contains(t, fq.setBytes, "alice", "inode-only plan must still call SetQuota")
	assert.Equal(t, uint64(0), fq.setBytes["alice"], "block cap stays unlimited")
	assert.Equal(t, uint64(100000), fq.setInodesHard["alice"])
}

func TestProvisionSkipsQuotaWhenZero(t *testing.T) {
	mock := &mockPlatform{absentBeforeCreate: true}
	fq := &fakeQuota{}
	p := system.New(mock, "/home", fq)
	tenant := newTenant()
	// DiskQuotaBytes and inode limits are all 0 (default)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Empty(t, fq.setBytes, "no quota is set when block and inode limits are all zero")
}

type fakeIdentityStore struct {
	saved         []state.TenantIdentity
	loaded        map[string]state.TenantIdentity
	deleted       []string
	putQuotas     []fakeRedisQuotaCall
	deletedQuotas []string
	saveErr       error
	putQuotaErr   error
}

type fakeRedisQuotaCall struct {
	username string
	bytes    uint64
}

func (f *fakeIdentityStore) SaveTenantIdentity(id state.TenantIdentity) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saved = append(f.saved, id)
	if f.loaded == nil {
		f.loaded = make(map[string]state.TenantIdentity)
	}
	f.loaded[id.TenantID] = id
	return nil
}

func (f *fakeIdentityStore) LoadTenantIdentity(tenantID, expectedUsername string) (state.TenantIdentity, error) {
	id, ok := f.loaded[tenantID]
	if !ok {
		return state.TenantIdentity{}, state.ErrTenantIdentityNotFound
	}
	if id.Username != expectedUsername {
		return state.TenantIdentity{}, state.ErrTenantIdentityInvalid
	}
	return id, nil
}

func (f *fakeIdentityStore) DeleteTenantIdentity(tenantID string) error {
	f.deleted = append(f.deleted, tenantID)
	return nil
}

func (f *fakeIdentityStore) PutRedisQuota(username string, bytes uint64) error {
	if f.putQuotaErr != nil {
		return f.putQuotaErr
	}
	f.putQuotas = append(f.putQuotas, fakeRedisQuotaCall{username: username, bytes: bytes})
	return nil
}

func (f *fakeIdentityStore) DeleteRedisQuota(username string) error {
	f.deletedQuotas = append(f.deletedQuotas, username)
	return nil
}

func TestProvisionPersistsTenantIdentity(t *testing.T) {
	mock := &mockPlatform{absentBeforeCreate: true}
	store := &fakeIdentityStore{}
	p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store)
	tenant := newTenant()

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Len(t, store.saved, 1)
	got := store.saved[0]
	assert.Equal(t, "t1", got.TenantID)
	assert.Equal(t, "alice", got.Username)
	assert.Equal(t, "/home/alice", got.HomeDir)
	// LookupUserIDs mock returns uid=1000 (overrides the seeded 1001).
	assert.Equal(t, 1000, got.UID)
	assert.Equal(t, 1000, got.GID)
	assert.False(t, got.ResolvedAt.IsZero())
}

func TestProvisionFailsWhenIdentityLookupFails(t *testing.T) {
	mock := &mockPlatform{absentBeforeCreate: true, lookupErr: true}
	store := &fakeIdentityStore{}
	p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store)
	tenant := newTenant()

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Empty(t, store.saved, "uid lookup failure must not persist a stale identity")
}

func TestDeprovisionRemovesTenantIdentity(t *testing.T) {
	mock := &mockPlatform{exists: true, managed: true}
	store := &fakeIdentityStore{}
	p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store)
	tenant := newTenant()

	_, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{"t1"}, store.deleted)
}

func TestProvisionPersistsRedisQuota(t *testing.T) {
	mock := &mockPlatform{absentBeforeCreate: true}
	store := &fakeIdentityStore{}
	p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store)
	tenant := newTenant()
	tenant.Limits = provisioner.ResourceLimits{RedisMaxMemoryBytes: 256 * 1024 * 1024}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	require.Len(t, store.putQuotas, 1)
	assert.Equal(t, "alice", store.putQuotas[0].username)
	assert.Equal(t, uint64(256*1024*1024), store.putQuotas[0].bytes)
}

func TestProvisionSkipsRedisQuotaWhenLookupFails(t *testing.T) {
	mock := &mockPlatform{absentBeforeCreate: true, lookupErr: true}
	store := &fakeIdentityStore{}
	p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store)
	tenant := newTenant()
	tenant.Limits = provisioner.ResourceLimits{RedisMaxMemoryBytes: 256 * 1024 * 1024}

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Empty(t, store.putQuotas, "uid lookup failure must not persist redis quota")
}

func TestDeprovisionDeletesRedisQuota(t *testing.T) {
	mock := &mockPlatform{exists: true, managed: true}
	store := &fakeIdentityStore{}
	p := system.New(mock, "/home", &fakeQuota{}).WithIdentityStore(store)
	tenant := newTenant()

	_, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice"}, store.deletedQuotas)
}

func TestStaticQuotaWhileSuspended(t *testing.T) {
	for _, tc := range []struct {
		name, runtime string
		managed       bool
		disk          uint64
		calls         int
	}{
		{"static", "static", true, 3 << 30, 1}, {"unmanaged", "static", false, 1 << 30, 0}, {"hosting", "php", true, 1 << 30, 0}, {"no limits", "static", true, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plat := &mockPlatform{exists: true, managed: tc.managed}
			q := &fakeQuota{}
			p := system.New(plat, "/home", q)
			tenant := newTenant()
			tenant.Runtime.Runtime = tc.runtime
			tenant.Limits.DiskQuotaBytes = tc.disk
			_, err := p.Suspend(t.Context(), tenant)
			if !tc.managed {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.Contains(t, plat.actions, "lock-user:alice")
			}
			require.Equal(t, tc.calls, q.setCalls)
			if tc.calls > 0 {
				require.Equal(t, tc.disk, q.applied["alice"].hardBytes)
				tenant.Limits.DiskQuotaBytes = 2 << 30
				q.setErr = errors.New("quota unavailable")
				_, err = p.Suspend(t.Context(), tenant)
				require.NoError(t, err, "a quota error must not interrupt suspension of the web service")
				require.Equal(t, tc.disk, q.applied["alice"].hardBytes)
				q.setErr = nil
				_, err = p.Suspend(t.Context(), tenant)
				require.NoError(t, err)
				require.Equal(t, uint64(2<<30), q.applied["alice"].hardBytes)
				require.NotContains(t, plat.actions, "unlock-user:alice")
			}
		})
	}
}
