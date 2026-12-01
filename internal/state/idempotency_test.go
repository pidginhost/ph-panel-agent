package state

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openIdempotencyStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "idempotency.state")
	s, err := Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestNewIdempotency_RejectsNilStore(t *testing.T) {
	t.Parallel()
	_, err := NewIdempotency(nil, time.Hour)
	require.Error(t, err)
}

func TestNewIdempotency_RejectsNonPositiveTTL(t *testing.T) {
	t.Parallel()
	s := openIdempotencyStore(t)
	for _, ttl := range []time.Duration{0, -time.Second} {
		_, err := NewIdempotency(s, ttl)
		require.Errorf(t, err, "ttl %s must be rejected", ttl)
	}
}

func TestIdempotency_GetOnMissReturnsNilNil(t *testing.T) {
	t.Parallel()
	cache, err := NewIdempotency(openIdempotencyStore(t), time.Hour)
	require.NoError(t, err)

	data, err := cache.Get("op-missing")
	require.NoError(t, err)
	assert.Nil(t, data)
}

func TestIdempotency_PutThenGetRoundTrips(t *testing.T) {
	t.Parallel()
	cache, err := NewIdempotency(openIdempotencyStore(t), time.Hour)
	require.NoError(t, err)

	payload := []byte(`{"success":true,"message":"domain created"}`)
	require.NoError(t, cache.Put("op-1", payload))

	got, err := cache.Get("op-1")
	require.NoError(t, err)
	assert.Equal(t, payload, got)
}

func TestIdempotency_GetReturnsCopyNotAlias(t *testing.T) {
	t.Parallel()
	cache, err := NewIdempotency(openIdempotencyStore(t), time.Hour)
	require.NoError(t, err)

	original := []byte("hello")
	require.NoError(t, cache.Put("op-1", original))

	got, err := cache.Get("op-1")
	require.NoError(t, err)

	// Mutating the returned slice must not corrupt the stored entry.
	got[0] = 'X'
	again, err := cache.Get("op-1")
	require.NoError(t, err)
	assert.Equal(t, original, again, "cache entry must be isolated from caller mutation")
}

func TestIdempotency_OverwriteReplacesEntry(t *testing.T) {
	t.Parallel()
	cache, err := NewIdempotency(openIdempotencyStore(t), time.Hour)
	require.NoError(t, err)

	require.NoError(t, cache.Put("op-1", []byte("first")))
	require.NoError(t, cache.Put("op-1", []byte("second")))

	got, err := cache.Get("op-1")
	require.NoError(t, err)
	assert.Equal(t, []byte("second"), got)
}

func TestIdempotency_EmptyOpIDRejected(t *testing.T) {
	t.Parallel()
	cache, err := NewIdempotency(openIdempotencyStore(t), time.Hour)
	require.NoError(t, err)

	_, err = cache.Get("")
	require.Error(t, err)

	err = cache.Put("", []byte("x"))
	require.Error(t, err)
}

func TestIdempotency_ExpiredEntryReadsAsMiss(t *testing.T) {
	t.Parallel()
	store := openIdempotencyStore(t)
	cache, err := NewIdempotency(store, time.Hour)
	require.NoError(t, err)

	// Inject a fake clock so we can jump past TTL without sleeping.
	fixed := time.Unix(1_700_000_000, 0)
	cache.now = func() time.Time { return fixed }

	require.NoError(t, cache.Put("op-1", []byte("cached")))

	// Advance past TTL.
	cache.now = func() time.Time { return fixed.Add(time.Hour + time.Second) }

	got, err := cache.Get("op-1")
	require.NoError(t, err)
	assert.Nil(t, got, "expired entry must read as a miss")
}

func TestIdempotency_GetDeletesExpiredEntry(t *testing.T) {
	t.Parallel()
	store := openIdempotencyStore(t)
	cache, err := NewIdempotency(store, time.Minute)
	require.NoError(t, err)

	fixed := time.Unix(1_700_000_000, 0)
	cache.now = func() time.Time { return fixed }
	require.NoError(t, cache.Put("op-1", []byte("cached")))

	cache.now = func() time.Time { return fixed.Add(2 * time.Minute) }
	_, err = cache.Get("op-1")
	require.NoError(t, err)

	// Verify the raw bucket no longer contains the entry.
	raw, err := store.Get("operations", "op-1")
	require.NoError(t, err)
	assert.Nil(t, raw, "expired entry must be deleted from the bucket on read")
}

func TestIdempotency_PersistsAcrossReopen(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "persist.state")

	s1, err := Open(path)
	require.NoError(t, err)
	cache1, err := NewIdempotency(s1, time.Hour)
	require.NoError(t, err)
	require.NoError(t, cache1.Put("op-1", []byte("persisted")))
	require.NoError(t, s1.Close())

	s2, err := Open(path)
	require.NoError(t, err)
	defer s2.Close()
	cache2, err := NewIdempotency(s2, time.Hour)
	require.NoError(t, err)

	got, err := cache2.Get("op-1")
	require.NoError(t, err)
	assert.Equal(t, []byte("persisted"), got)
}

func TestIdempotency_Sweep_DeletesOnlyExpiredEntries(t *testing.T) {
	t.Parallel()
	store := openIdempotencyStore(t)
	cache, err := NewIdempotency(store, time.Hour)
	require.NoError(t, err)

	t0 := time.Unix(1_700_000_000, 0)
	cache.now = func() time.Time { return t0 }

	// "fresh" will still be valid at sweep time; "stale-1" and "stale-2" won't.
	require.NoError(t, cache.Put("fresh", []byte("keep me")))

	cache.now = func() time.Time { return t0.Add(-30 * time.Minute) }
	require.NoError(t, cache.Put("stale-1", []byte("expire me")))
	require.NoError(t, cache.Put("stale-2", []byte("me too")))

	// Advance clock so "stale-*" are past TTL but "fresh" (written at t0
	// with hour-TTL) is still valid.
	cache.now = func() time.Time { return t0.Add(45 * time.Minute) }

	require.NoError(t, cache.Sweep())

	fresh, err := store.Get("operations", "fresh")
	require.NoError(t, err)
	assert.NotNil(t, fresh, "fresh entry must survive sweep")

	for _, k := range []string{"stale-1", "stale-2"} {
		v, err := store.Get("operations", k)
		require.NoError(t, err)
		assert.Nilf(t, v, "entry %q must be swept", k)
	}
}

func TestIdempotency_Sweep_EmptyBucketIsNoOp(t *testing.T) {
	t.Parallel()
	cache, err := NewIdempotency(openIdempotencyStore(t), time.Hour)
	require.NoError(t, err)
	require.NoError(t, cache.Sweep(), "sweep on empty cache must succeed silently")
}

func TestIdempotency_Sweep_PurgesCorruptEntries(t *testing.T) {
	t.Parallel()
	store := openIdempotencyStore(t)
	cache, err := NewIdempotency(store, time.Hour)
	require.NoError(t, err)

	// Inject a too-short value directly. Sweep must remove it so bad data
	// does not accumulate.
	require.NoError(t, store.Set("operations", "corrupt", []byte{0x01}))
	require.NoError(t, cache.Sweep())

	v, err := store.Get("operations", "corrupt")
	require.NoError(t, err)
	assert.Nil(t, v, "corrupt entry must be swept")
}

func TestIdempotency_GetReadsCorruptEntryAsMiss(t *testing.T) {
	t.Parallel()
	store := openIdempotencyStore(t)
	cache, err := NewIdempotency(store, time.Hour)
	require.NoError(t, err)

	require.NoError(t, store.Set("operations", "corrupt", []byte{0x01, 0x02}))
	got, err := cache.Get("corrupt")
	require.NoError(t, err)
	assert.Nil(t, got, "corrupt cache entry must surface as a miss, not an error")

	// And it should be cleaned up as a side effect.
	raw, err := store.Get("operations", "corrupt")
	require.NoError(t, err)
	assert.Nil(t, raw)
}

func TestIdempotency_ConcurrentPutGet(t *testing.T) {
	t.Parallel()
	cache, err := NewIdempotency(openIdempotencyStore(t), time.Hour)
	require.NoError(t, err)

	const writers = 8
	const ops = 50
	var wg sync.WaitGroup
	wg.Add(writers * 2)

	for w := range writers {
		go func(w int) {
			defer wg.Done()
			for i := range ops {
				op := opIDFor(w, i)
				_ = cache.Put(op, []byte(op))
			}
		}(w)
		go func(w int) {
			defer wg.Done()
			for i := range ops {
				op := opIDFor(w, i)
				_, _ = cache.Get(op)
			}
		}(w)
	}
	wg.Wait()
}

func opIDFor(worker, i int) string {
	return "op-" + string(rune('a'+worker)) + "-" + string(rune('0'+(i%10)))
}
