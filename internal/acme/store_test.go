package acme_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func openTestStore(t *testing.T) *state.Store {
	t.Helper()
	s, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func TestBundleID(t *testing.T) {
	id1 := acme.BundleID("t-1", "http-01", "", []string{"b.com", "a.com"})
	id2 := acme.BundleID("t-1", "http-01", "", []string{"a.com", "b.com"})
	assert.Equal(t, id1, id2, "BundleID must be order-independent")
	assert.Len(t, id1, 64, "BundleID is hex-encoded SHA-256")

	id3 := acme.BundleID("t-1", "dns-01", "knot", []string{"a.com", "b.com"})
	assert.NotEqual(t, id1, id3, "different challenge class produces different ID")
}

func TestBundleStorePutGetDelete(t *testing.T) {
	bs := acme.NewBundleStore(openTestStore(t))

	rec := &acme.BundleRecord{
		BundleID:       "abc123",
		TenantID:       "t-1",
		TenantUsername: "alice",
		Domains:        []string{"example.com", "www.example.com"},
		ChallengeType:  "http-01",
		IssuedAt:       time.Now().Truncate(time.Second),
		ExpiresAt:      time.Now().Add(90 * 24 * time.Hour).Truncate(time.Second),
	}
	require.NoError(t, bs.Put(rec))

	got, err := bs.Get("abc123")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, rec.TenantID, got.TenantID)
	assert.Equal(t, rec.Domains, got.Domains)

	got, err = bs.Get("nonexistent")
	require.NoError(t, err)
	assert.Nil(t, got)

	require.NoError(t, bs.Delete("abc123"))
	got, err = bs.Get("abc123")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestBundleStoreAll(t *testing.T) {
	bs := acme.NewBundleStore(openTestStore(t))

	require.NoError(t, bs.Put(&acme.BundleRecord{BundleID: "b1", TenantID: "t-1"}))
	require.NoError(t, bs.Put(&acme.BundleRecord{BundleID: "b2", TenantID: "t-2"}))

	all, err := bs.All()
	require.NoError(t, err)
	assert.Len(t, all, 2)
}

func TestBundleStoreListByTenant(t *testing.T) {
	bs := acme.NewBundleStore(openTestStore(t))

	require.NoError(t, bs.Put(&acme.BundleRecord{BundleID: "b1", TenantID: "t-1"}))
	require.NoError(t, bs.Put(&acme.BundleRecord{BundleID: "b2", TenantID: "t-1"}))
	require.NoError(t, bs.Put(&acme.BundleRecord{BundleID: "b3", TenantID: "t-2"}))

	list, err := bs.ListByTenant("t-1")
	require.NoError(t, err)
	assert.Len(t, list, 2)

	list, err = bs.ListByTenant("t-99")
	require.NoError(t, err)
	assert.Empty(t, list)
}
