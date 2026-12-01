package state_test

import (
	"errors"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestStoreGetSetDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := state.Open(path)
	require.NoError(t, err)
	defer s.Close()

	require.NoError(t, s.Set("identity", "agent_id", []byte("agent-123")))

	val, err := s.Get("identity", "agent_id")
	require.NoError(t, err)
	assert.Equal(t, []byte("agent-123"), val)

	val, err = s.Get("identity", "missing")
	require.NoError(t, err)
	assert.Nil(t, val)

	require.NoError(t, s.Delete("identity", "agent_id"))
	val, err = s.Get("identity", "agent_id")
	require.NoError(t, err)
	assert.Nil(t, val)
}

func TestStoreReopenPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")

	s, err := state.Open(path)
	require.NoError(t, err)
	require.NoError(t, s.Set("identity", "agent_id", []byte("agent-456")))
	require.NoError(t, s.Close())

	s2, err := state.Open(path)
	require.NoError(t, err)
	defer s2.Close()

	val, err := s2.Get("identity", "agent_id")
	require.NoError(t, err)
	assert.Equal(t, []byte("agent-456"), val)
}

// TestStoreUpdateSerialisesReadModifyWrite pins that Update runs the read,
// the caller's change and the write as one step. With a separate Get and Set
// concurrent increments overwrite each other and the count comes up short.
func TestStoreUpdateSerialisesReadModifyWrite(t *testing.T) {
	s, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer s.Close()

	const writers = 64
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			assert.NoError(t, s.Update("counters", "n", func(old []byte) ([]byte, error) {
				n := 0
				if old != nil {
					var err error
					if n, err = strconv.Atoi(string(old)); err != nil {
						return nil, err
					}
				}
				return []byte(strconv.Itoa(n + 1)), nil
			}))
		})
	}
	wg.Wait()

	val, err := s.Get("counters", "n")
	require.NoError(t, err)
	assert.Equal(t, strconv.Itoa(writers), string(val))
}

func TestStoreUpdateMissingKeyIsNil(t *testing.T) {
	s, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer s.Close()

	var sawNil bool
	require.NoError(t, s.Update("fresh", "k", func(old []byte) ([]byte, error) {
		sawNil = old == nil
		return []byte("v"), nil
	}))
	assert.True(t, sawNil, "a missing key must reach fn as nil")

	val, err := s.Get("fresh", "k")
	require.NoError(t, err)
	assert.Equal(t, []byte("v"), val)
}

func TestStoreUpdateErrorLeavesValueUnchanged(t *testing.T) {
	s, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("b", "k", []byte("before")))

	boom := errors.New("boom")
	err = s.Update("b", "k", func([]byte) ([]byte, error) { return []byte("after"), boom })
	require.ErrorIs(t, err, boom)

	val, err := s.Get("b", "k")
	require.NoError(t, err)
	assert.Equal(t, []byte("before"), val)
}

// TestStoreUpdateOldValueIsACopy pins that fn owns the slice it is given.
// bbolt maps its pages read-only, so handing fn the page itself would crash
// the agent the first time a caller edited it in place.
func TestStoreUpdateOldValueIsACopy(t *testing.T) {
	s, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("b", "k", []byte("abc")))

	require.NoError(t, s.Update("b", "k", func(old []byte) ([]byte, error) {
		old[0] = 'x'
		return old, nil
	}))

	val, err := s.Get("b", "k")
	require.NoError(t, err)
	assert.Equal(t, []byte("xbc"), val)
}

// TestStoreTransactSerialisesMultiKeyReadModifyWrite pins that Transact runs
// reads and writes of several keys as one step: concurrent writers moving
// two counters together never see or leave them apart.
func TestStoreTransactSerialisesMultiKeyReadModifyWrite(t *testing.T) {
	s, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer s.Close()

	incr := func(tx *state.Tx, bucket, key string) error {
		old, err := tx.Get(bucket, key)
		if err != nil {
			return err
		}
		n := 0
		if old != nil {
			if n, err = strconv.Atoi(string(old)); err != nil {
				return err
			}
		}
		return tx.Put(bucket, key, []byte(strconv.Itoa(n+1)))
	}
	const writers = 32
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			assert.NoError(t, s.Transact(func(tx *state.Tx) error {
				if err := incr(tx, "a", "n"); err != nil {
					return err
				}
				return incr(tx, "b", "n")
			}))
		})
	}
	wg.Wait()

	for _, bucket := range []string{"a", "b"} {
		val, err := s.Get(bucket, "n")
		require.NoError(t, err)
		assert.Equal(t, strconv.Itoa(writers), string(val), bucket)
	}
}

func TestStoreTransactErrorWritesNothing(t *testing.T) {
	s, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("a", "k", []byte("before")))

	boom := errors.New("boom")
	err = s.Transact(func(tx *state.Tx) error {
		require.NoError(t, tx.Put("a", "k", []byte("after")))
		require.NoError(t, tx.Put("b", "k", []byte("new")))
		return boom
	})
	require.ErrorIs(t, err, boom)

	val, err := s.Get("a", "k")
	require.NoError(t, err)
	assert.Equal(t, []byte("before"), val)
	val, err = s.Get("b", "k")
	require.NoError(t, err)
	assert.Nil(t, val)
}

func TestStoreTransactReads(t *testing.T) {
	s, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("rows", "x", []byte("1")))
	require.NoError(t, s.Set("rows", "y", []byte("2")))

	require.NoError(t, s.Transact(func(tx *state.Tx) error {
		missing, err := tx.Get("absent", "k")
		require.NoError(t, err)
		assert.Nil(t, missing)

		got := map[string]string{}
		require.NoError(t, tx.ForEach("rows", func(k, v []byte) error {
			got[string(k)] = string(v)
			return nil
		}))
		assert.Equal(t, map[string]string{"x": "1", "y": "2"}, got)
		require.NoError(t, tx.ForEach("absent", func([]byte, []byte) error {
			t.Fatal("a missing bucket has no rows")
			return nil
		}))

		// Values handed out are copies the caller may keep and edit.
		v, err := tx.Get("rows", "x")
		require.NoError(t, err)
		v[0] = '9'
		return tx.Put("rows", "z", v)
	}))
	val, err := s.Get("rows", "x")
	require.NoError(t, err)
	assert.Equal(t, []byte("1"), val)
	val, err = s.Get("rows", "z")
	require.NoError(t, err)
	assert.Equal(t, []byte("9"), val)
}

func TestTxDeleteAndDeleteBucket(t *testing.T) {
	s, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("a", "one", []byte("1")))
	require.NoError(t, s.Set("a", "two", []byte("2")))
	require.NoError(t, s.Set("b", "x", []byte("x")))

	require.NoError(t, s.Transact(func(tx *state.Tx) error {
		if err := tx.Delete("a", "one"); err != nil {
			return err
		}
		if err := tx.Delete("missing", "key"); err != nil {
			return err
		}
		if err := tx.DeleteBucket("b"); err != nil {
			return err
		}
		return tx.DeleteBucket("missing")
	}))

	got, err := s.Get("a", "one")
	require.NoError(t, err)
	assert.Nil(t, got)
	got, err = s.Get("a", "two")
	require.NoError(t, err)
	assert.Equal(t, []byte("2"), got)
	got, err = s.Get("b", "x")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestStoreViewReadsAndRefusesWrites(t *testing.T) {
	s, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("rows", "x", []byte("1")))

	require.NoError(t, s.View(func(tx *state.Tx) error {
		v, err := tx.Get("rows", "x")
		require.NoError(t, err)
		assert.Equal(t, []byte("1"), v)
		assert.Error(t, tx.Put("rows", "y", []byte("2")))
		assert.Error(t, tx.Delete("rows", "x"))
		return nil
	}))
	val, err := s.Get("rows", "x")
	require.NoError(t, err)
	assert.Equal(t, []byte("1"), val)
}
