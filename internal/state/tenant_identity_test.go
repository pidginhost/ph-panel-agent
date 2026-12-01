package state

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "agent.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestSaveLoadTenantIdentity(t *testing.T) {
	store := newTestStore(t)
	id := TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice",
		HomeDir:    "/home/alice",
		UID:        1001,
		GID:        1001,
		ResolvedAt: time.Now().UTC(),
	}
	require.NoError(t, store.SaveTenantIdentity(id))

	got, err := store.LoadTenantIdentity("tenant-1", "alice")
	require.NoError(t, err)
	assert.Equal(t, "alice", got.Username)
	assert.Equal(t, 1001, got.UID)
	assert.Equal(t, 1001, got.GID)
	assert.Equal(t, "/home/alice", got.HomeDir)
}

func TestTenantIdentityResolvedAtRoundTripsInUTC(t *testing.T) {
	store := newTestStore(t)
	local := time.FixedZone("tenant-local", 2*60*60)
	resolvedAt := time.Date(2026, 5, 24, 12, 34, 56, 0, local)

	require.NoError(t, store.SaveTenantIdentity(TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice",
		HomeDir:    "/home/alice",
		UID:        1001,
		GID:        1001,
		ResolvedAt: resolvedAt,
	}))

	raw, err := store.Get(TenantIdentityBucket, "tenant-1")
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"resolved_at":"2026-05-24T10:34:56Z"`)

	got, err := store.LoadTenantIdentity("tenant-1", "alice")
	require.NoError(t, err)
	assert.True(t, got.ResolvedAt.Equal(resolvedAt.UTC()))
	assert.Equal(t, time.UTC, got.ResolvedAt.Location())
}

func TestLoadTenantIdentityMissing(t *testing.T) {
	store := newTestStore(t)
	_, err := store.LoadTenantIdentity("missing", "alice")
	assert.ErrorIs(t, err, ErrTenantIdentityNotFound)
}

func TestLoadTenantIdentityRejectsUsernameMismatch(t *testing.T) {
	for _, tc := range []struct {
		name             string
		storedUsername   string
		expectedUsername string
	}{
		{name: "different username", storedUsername: "alice", expectedUsername: "bob"},
		{name: "case-only mismatch", storedUsername: "Alice", expectedUsername: "alice"},
		{name: "whitespace mismatch", storedUsername: "alice", expectedUsername: " alice "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestStore(t)
			require.NoError(t, store.SaveTenantIdentity(TenantIdentity{
				TenantID: "tenant-1", Username: tc.storedUsername, HomeDir: "/home/alice",
				UID: 1001, GID: 1001, ResolvedAt: time.Now().UTC(),
			}))

			_, err := store.LoadTenantIdentity("tenant-1", tc.expectedUsername)
			assert.ErrorIs(t, err, ErrTenantIdentityInvalid)
		})
	}
}

func TestLoadTenantIdentityRejectsTenantIDKeyMismatch(t *testing.T) {
	store := newTestStore(t)
	body, err := json.Marshal(TenantIdentity{
		TenantID: "tenant-2", Username: "alice", HomeDir: "/home/alice",
		UID: 1001, GID: 1001, ResolvedAt: time.Now().UTC(),
	})
	require.NoError(t, err)
	require.NoError(t, store.Set(TenantIdentityBucket, "tenant-1", body))

	_, err = store.LoadTenantIdentity("tenant-1", "alice")
	assert.ErrorIs(t, err, ErrTenantIdentityInvalid)
}

func TestSaveRejectsZeroUID(t *testing.T) {
	store := newTestStore(t)
	err := store.SaveTenantIdentity(TenantIdentity{
		TenantID: "tenant-1", Username: "root", HomeDir: "/root",
		UID: 0, GID: 1001, ResolvedAt: time.Now().UTC(),
	})
	assert.ErrorIs(t, err, ErrTenantIdentityInvalid)
}

func TestSaveRejectsZeroGID(t *testing.T) {
	store := newTestStore(t)
	err := store.SaveTenantIdentity(TenantIdentity{
		TenantID: "tenant-1", Username: "alice", HomeDir: "/home/alice",
		UID: 1001, GID: 0, ResolvedAt: time.Now().UTC(),
	})
	assert.ErrorIs(t, err, ErrTenantIdentityInvalid)
}

func TestSaveRejectsEmptyHomeDir(t *testing.T) {
	store := newTestStore(t)
	err := store.SaveTenantIdentity(TenantIdentity{
		TenantID: "tenant-1", Username: "alice", HomeDir: "",
		UID: 1001, GID: 1001, ResolvedAt: time.Now().UTC(),
	})
	assert.ErrorIs(t, err, ErrTenantIdentityInvalid)
}

func TestSaveRejectsEmptyTenantID(t *testing.T) {
	store := newTestStore(t)
	err := store.SaveTenantIdentity(TenantIdentity{
		TenantID: "", Username: "alice", HomeDir: "/home/alice",
		UID: 1001, GID: 1001, ResolvedAt: time.Now().UTC(),
	})
	assert.ErrorIs(t, err, ErrTenantIdentityInvalid)
}

func TestDeleteTenantIdentityIsIdempotent(t *testing.T) {
	store := newTestStore(t)
	require.NoError(t, store.SaveTenantIdentity(TenantIdentity{
		TenantID: "tenant-1", Username: "alice", HomeDir: "/home/alice",
		UID: 1001, GID: 1001, ResolvedAt: time.Now().UTC(),
	}))
	require.NoError(t, store.DeleteTenantIdentity("tenant-1"))
	require.NoError(t, store.DeleteTenantIdentity("tenant-1"))
	_, err := store.LoadTenantIdentity("tenant-1", "alice")
	assert.ErrorIs(t, err, ErrTenantIdentityNotFound)
}

func TestForEachTenantIdentity(t *testing.T) {
	store := newTestStore(t)
	rows := []TenantIdentity{
		{TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: 1001, ResolvedAt: time.Now().UTC()},
		{TenantID: "t2", Username: "bob", HomeDir: "/home/bob", UID: 1002, GID: 1002, ResolvedAt: time.Now().UTC()},
	}
	for _, row := range rows {
		require.NoError(t, store.SaveTenantIdentity(row))
	}

	seen := map[string]TenantIdentity{}
	require.NoError(t, store.ForEachTenantIdentity(func(id TenantIdentity) error {
		seen[id.TenantID] = id
		return nil
	}))
	assert.Len(t, seen, 2)
	assert.Equal(t, "alice", seen["t1"].Username)
	assert.Equal(t, "bob", seen["t2"].Username)
}

func TestForEachTenantIdentityPropagatesError(t *testing.T) {
	store := newTestStore(t)
	require.NoError(t, store.SaveTenantIdentity(TenantIdentity{
		TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: 1001,
	}))
	sentinel := errors.New("callback failed")
	err := store.ForEachTenantIdentity(func(_ TenantIdentity) error { return sentinel })
	assert.ErrorIs(t, err, sentinel)
}

func TestForEachTenantIdentityRejectsTenantIDKeyMismatch(t *testing.T) {
	store := newTestStore(t)
	body, err := json.Marshal(TenantIdentity{
		TenantID: "tenant-2", Username: "alice", HomeDir: "/home/alice",
		UID: 1001, GID: 1001, ResolvedAt: time.Now().UTC(),
	})
	require.NoError(t, err)
	require.NoError(t, store.Set(TenantIdentityBucket, "tenant-1", body))

	err = store.ForEachTenantIdentity(func(_ TenantIdentity) error { return nil })
	assert.ErrorIs(t, err, ErrTenantIdentityInvalid)
}
