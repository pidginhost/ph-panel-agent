package draftimap

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestNewManager_RejectsNilDialer(t *testing.T) {
	_, err := NewManager(nil, nil)
	assert.Error(t, err)
}

func TestWrapperFor_RejectsInvalidIdentity(t *testing.T) {
	mgr := mustManager(t)
	cases := []state.TenantIdentity{
		{},
		{TenantID: " ", Username: "alice@example.com", HomeDir: "/home/alice", UID: 1001, GID: 1001},
		{TenantID: "t1"},
		{TenantID: "t1", Username: "alice@example.com"},
		{TenantID: "t1", Username: " ", HomeDir: "/home/alice", UID: 1001, GID: 1001},
		{TenantID: "t1", Username: "alice@example.com", HomeDir: " ", UID: 1001, GID: 1001},
		{TenantID: "t1", Username: "alice@example.com", HomeDir: "/home/alice"},                    // uid/gid zero
		{TenantID: "t1", Username: "alice@example.com", HomeDir: "/home/alice", UID: 0, GID: 1001}, // uid zero
		{TenantID: "t1", Username: "alice@example.com", HomeDir: "/home/alice", UID: 1001, GID: 0}, // gid zero
	}
	for i, id := range cases {
		_, err := mgr.WrapperFor(context.Background(), id)
		assert.Errorf(t, err, "case %d", i)
	}
}

func TestWrapperFor_CachesPerTenant(t *testing.T) {
	mgr := mustManager(t)
	id := state.TenantIdentity{
		TenantID: "tenant-1", Username: "alice@example.com",
		HomeDir: t.TempDir(), UID: 1001, GID: 1001,
	}
	w1, err := mgr.WrapperFor(context.Background(), id)
	require.NoError(t, err)
	w2, err := mgr.WrapperFor(context.Background(), id)
	require.NoError(t, err)
	assert.Same(t, w1, w2, "wrapper must be reused per tenant")
	assert.Equal(t, 1, mgr.Size())

	id2 := id
	id2.TenantID = "tenant-2"
	id2.HomeDir = t.TempDir()
	w3, err := mgr.WrapperFor(context.Background(), id2)
	require.NoError(t, err)
	assert.NotSame(t, w1, w3)
	assert.Equal(t, 2, mgr.Size())
}

func TestWrapperFor_EvictsIdleEntries(t *testing.T) {
	current := time.Unix(2_000_000, 0)
	clk := func() time.Time { return current }
	dialer := stubDialer{}
	mgr, err := NewManager(dialer, nil, WithIdleTTL(time.Hour))
	require.NoError(t, err)
	mgr.now = clk

	id1 := state.TenantIdentity{TenantID: "t1", Username: "a@e.com", HomeDir: t.TempDir(), UID: 1, GID: 1}
	_, err = mgr.WrapperFor(context.Background(), id1)
	require.NoError(t, err)

	current = current.Add(2 * time.Hour)
	id2 := state.TenantIdentity{TenantID: "t2", Username: "b@e.com", HomeDir: t.TempDir(), UID: 2, GID: 2}
	_, err = mgr.WrapperFor(context.Background(), id2)
	require.NoError(t, err)

	assert.Equal(t, 1, mgr.Size(), "t1 should have been evicted as idle")
}

func TestWrapperFor_RebuildsExpiredTenantOnAccess(t *testing.T) {
	current := time.Unix(2_000_000, 0)
	clk := func() time.Time { return current }
	mgr, err := NewManager(stubDialer{}, nil, WithIdleTTL(time.Hour))
	require.NoError(t, err)
	mgr.now = clk

	id := state.TenantIdentity{TenantID: "t1", Username: "a@e.com", HomeDir: t.TempDir(), UID: 1, GID: 1}
	w1, err := mgr.WrapperFor(context.Background(), id)
	require.NoError(t, err)

	current = current.Add(2 * time.Hour)
	w2, err := mgr.WrapperFor(context.Background(), id)
	require.NoError(t, err)

	assert.NotSame(t, w1, w2, "expired tenant wrapper must be rebuilt on access")
	assert.Equal(t, 1, mgr.Size())
}

func TestWrapperFor_EvictsOtherIdleEntriesOnCacheHit(t *testing.T) {
	current := time.Unix(2_000_000, 0)
	clk := func() time.Time { return current }
	mgr, err := NewManager(stubDialer{}, nil, WithIdleTTL(time.Hour))
	require.NoError(t, err)
	mgr.now = clk

	id1 := state.TenantIdentity{TenantID: "t1", Username: "a@e.com", HomeDir: t.TempDir(), UID: 1, GID: 1}
	_, err = mgr.WrapperFor(context.Background(), id1)
	require.NoError(t, err)

	current = current.Add(30 * time.Minute)
	id2 := state.TenantIdentity{TenantID: "t2", Username: "b@e.com", HomeDir: t.TempDir(), UID: 2, GID: 2}
	w2, err := mgr.WrapperFor(context.Background(), id2)
	require.NoError(t, err)
	require.Equal(t, 2, mgr.Size())

	current = current.Add(40 * time.Minute)
	got, err := mgr.WrapperFor(context.Background(), id2)
	require.NoError(t, err)

	assert.Same(t, w2, got, "active tenant wrapper should stay cached")
	assert.Equal(t, 1, mgr.Size(), "idle t1 should be evicted even when t2 is a cache hit")
}

func TestWrapperFor_RebuildsWhenIdentityChanges(t *testing.T) {
	mgr := mustManager(t)
	id := state.TenantIdentity{TenantID: "t1", Username: "a@e.com", HomeDir: t.TempDir(), UID: 1, GID: 1}
	w1, err := mgr.WrapperFor(context.Background(), id)
	require.NoError(t, err)

	changed := id
	changed.Username = "renamed@example.com"
	changed.HomeDir = t.TempDir()
	changed.UID = 2
	changed.GID = 3
	w2, err := mgr.WrapperFor(context.Background(), changed)
	require.NoError(t, err)

	assert.NotSame(t, w1, w2, "stale identity wrapper must not be reused")
	assert.Equal(t, changed.Username, w2.identity.Username)
	assert.Equal(t, changed.HomeDir, w2.paths.TenantHome)
	assert.Equal(t, changed.UID, w2.identity.UID)
	assert.Equal(t, changed.GID, w2.identity.GID)
	assert.Equal(t, 1, mgr.Size())
}

func TestWrapperFor_RejectsCanceledContext(t *testing.T) {
	mgr := mustManager(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	id := state.TenantIdentity{TenantID: "t1", Username: "a@e.com", HomeDir: t.TempDir(), UID: 1, GID: 1}
	_, err := mgr.WrapperFor(ctx, id)

	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 0, mgr.Size())
}

func TestEvict(t *testing.T) {
	mgr := mustManager(t)
	id := state.TenantIdentity{TenantID: "t1", Username: "a@e.com", HomeDir: t.TempDir(), UID: 1, GID: 1}
	_, err := mgr.WrapperFor(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, 1, mgr.Size())
	mgr.Evict("t1")
	assert.Equal(t, 0, mgr.Size())
}

type stubDialer struct{}

func (stubDialer) Dial(_ context.Context, _ string) (Session, error) {
	return nil, nil
}

func mustManager(t *testing.T) *Manager {
	t.Helper()
	mgr, err := NewManager(stubDialer{}, nil)
	require.NoError(t, err)
	return mgr
}
