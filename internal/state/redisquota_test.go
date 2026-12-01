package state

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPutAndGetRedisQuota(t *testing.T) {
	store := newTestStore(t)
	const mb256 = uint64(256 * 1024 * 1024)

	require.NoError(t, store.PutRedisQuota("alice", mb256))

	got, found, err := store.GetRedisQuota("alice")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, mb256, got)
}

func TestGetRedisQuotaMissingReturnsNotFound(t *testing.T) {
	store := newTestStore(t)

	got, found, err := store.GetRedisQuota("bob")
	require.NoError(t, err)
	assert.False(t, found)
	assert.Zero(t, got)
}

func TestDeleteRedisQuota(t *testing.T) {
	store := newTestStore(t)
	const mb256 = uint64(256 * 1024 * 1024)

	require.NoError(t, store.PutRedisQuota("alice", mb256))
	require.NoError(t, store.DeleteRedisQuota("alice"))

	got, found, err := store.GetRedisQuota("alice")
	require.NoError(t, err)
	assert.False(t, found)
	assert.Zero(t, got)
}

func TestDeleteRedisQuotaIsIdempotent(t *testing.T) {
	store := newTestStore(t)
	// Delete a key that was never written — must not error.
	require.NoError(t, store.DeleteRedisQuota("alice"))
	require.NoError(t, store.DeleteRedisQuota("alice"))
}

func TestPutRedisQuotaRejectsEmptyUsername(t *testing.T) {
	store := newTestStore(t)
	err := store.PutRedisQuota("", 1024)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "username")
}

func TestGetRedisQuotaRejectsEmptyUsername(t *testing.T) {
	store := newTestStore(t)
	_, _, err := store.GetRedisQuota("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "username")
}

func TestPutRedisQuotaZeroValueIsValid(t *testing.T) {
	store := newTestStore(t)

	require.NoError(t, store.PutRedisQuota("alice", 0))

	got, found, err := store.GetRedisQuota("alice")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Zero(t, got)
}
