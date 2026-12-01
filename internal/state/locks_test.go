package state_test

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestTenantLocks_SameTenantIsExclusive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var locks state.TenantLocks
		ctx := context.Background()

		unlock, err := locks.Lock(ctx, "t1")
		require.NoError(t, err)

		var acquired atomic.Bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			u, err := locks.Lock(ctx, "t1")
			if !assert.NoError(t, err) {
				return
			}
			acquired.Store(true)
			u()
		}()

		synctest.Wait()
		assert.False(t, acquired.Load(), "a second holder must wait while the tenant is locked")

		unlock()
		<-done
		assert.True(t, acquired.Load(), "the waiter must acquire the tenant once it is released")
	})
}

func TestTenantLocks_DifferentTenantsDoNotBlock(t *testing.T) {
	var locks state.TenantLocks
	ctx := context.Background()

	unlockA, err := locks.Lock(ctx, "a")
	require.NoError(t, err)
	unlockB, err := locks.Lock(ctx, "b")
	require.NoError(t, err, "holding tenant a must not block tenant b")
	unlockB()
	unlockA()
}

func TestTenantLocks_WaitHonoursContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var locks state.TenantLocks

		unlock, err := locks.Lock(context.Background(), "t1")
		require.NoError(t, err)

		waitCtx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			u, err := locks.Lock(waitCtx, "t1")
			if err == nil {
				u()
			}
			errCh <- err
		}()

		synctest.Wait()
		cancel()
		err = <-errCh
		require.ErrorIs(t, err, context.Canceled, "a canceled waiter must give up instead of blocking")

		unlock()

		// The canceled waiter must not leave the tenant wedged.
		again, err := locks.Lock(context.Background(), "t1")
		require.NoError(t, err)
		again()
	})
}

func TestTenantLocks_CanceledContextDoesNotAcquire(t *testing.T) {
	var locks state.TenantLocks
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	unlock, err := locks.Lock(ctx, "t1")
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, unlock)

	unlockAll, err := locks.LockAll(ctx, []string{"t1", "t2"})
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, unlockAll)
}

// cancellationAtWaitContext cancels between Lock's initial Err check and
// its select. Both an available semaphore and cancellation are then ready,
// exercising the handoff race without sleeps or scheduler assumptions.
type cancellationAtWaitContext struct {
	context.Context
	cancel context.CancelFunc
}

func (c cancellationAtWaitContext) Done() <-chan struct{} {
	c.cancel()
	return c.Context.Done()
}

func TestTenantLocks_CancellationAtAcquisition(t *testing.T) {
	for _, tc := range []struct {
		name string
		lock func(*state.TenantLocks, context.Context) (func(), error)
	}{
		{"single", func(l *state.TenantLocks, ctx context.Context) (func(), error) {
			return l.Lock(ctx, "t1")
		}},
		{"set", func(l *state.TenantLocks, ctx context.Context) (func(), error) {
			return l.LockAll(ctx, []string{"t1"})
		}},
		{"empty set", func(l *state.TenantLocks, ctx context.Context) (func(), error) {
			return l.LockAll(ctx, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var locks state.TenantLocks
			// Exercise both select outcomes; neither may return ownership
			// when the context has already ended.
			for range 64 {
				ctx, cancel := context.WithCancel(context.Background())
				if tc.name == "empty set" {
					cancel()
				}
				unlock, err := tc.lock(&locks, cancellationAtWaitContext{ctx, cancel})
				cancel()
				if unlock != nil {
					unlock()
				}
				require.ErrorIs(t, err, context.Canceled)
				assert.Nil(t, unlock)

				// Cancellation must release both ownership and bookkeeping.
				again, err := locks.Lock(context.Background(), "t1")
				require.NoError(t, err)
				again()
			}
		})
	}
}

func TestTenantLocks_UnlockIsIdempotent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var locks state.TenantLocks
		ctx := context.Background()

		first, err := locks.Lock(ctx, "t1")
		require.NoError(t, err)
		first()

		second, err := locks.Lock(ctx, "t1")
		require.NoError(t, err)

		// A stale second call of the first release must not hand the
		// tenant to a third caller while the second holder still owns it.
		first()

		var acquired atomic.Bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			u, err := locks.Lock(ctx, "t1")
			if !assert.NoError(t, err) {
				return
			}
			acquired.Store(true)
			u()
		}()
		synctest.Wait()
		assert.False(t, acquired.Load(), "a repeated unlock released a lock it no longer held")

		second()
		<-done
		assert.True(t, acquired.Load())
	})
}

func TestTenantLocks_LockAllAcquiresInSortedOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var locks state.TenantLocks
		ctx := context.Background()

		unlockA, err := locks.Lock(ctx, "a")
		require.NoError(t, err)

		// LockAll must take "a" before "b" whatever the caller's order, so
		// while it waits for "a" it holds nothing.
		allDone := make(chan struct{})
		go func() {
			defer close(allDone)
			u, err := locks.LockAll(ctx, []string{"b", "a"})
			if assert.NoError(t, err) {
				u()
			}
		}()
		synctest.Wait()

		var gotB atomic.Bool
		bDone := make(chan struct{})
		go func() {
			defer close(bDone)
			u, err := locks.Lock(ctx, "b")
			if !assert.NoError(t, err) {
				return
			}
			gotB.Store(true)
			u()
		}()
		synctest.Wait()
		assert.True(t, gotB.Load(), "LockAll held b while waiting for a: lock order is not sorted")

		unlockA()
		<-allDone
		<-bDone
	})
}

func TestTenantLocks_LockAllDeduplicates(t *testing.T) {
	// Inside a bubble a self-deadlock fails the test instead of hanging it.
	synctest.Test(t, func(t *testing.T) {
		var locks state.TenantLocks

		unlock, err := locks.LockAll(context.Background(), []string{"t1", "t1", "t2", "t1"})
		require.NoError(t, err, "a repeated id must not deadlock against itself")
		unlock()
		unlock() // idempotent

		again, err := locks.LockAll(context.Background(), []string{"t2", "t1"})
		require.NoError(t, err)
		again()
	})
}

func TestTenantLocks_LockAllReleasesPartialSetOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var locks state.TenantLocks

		unlockB, err := locks.Lock(context.Background(), "b")
		require.NoError(t, err)

		waitCtx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			u, err := locks.LockAll(waitCtx, []string{"a", "b"})
			if err == nil {
				u()
			}
			errCh <- err
		}()

		synctest.Wait() // LockAll holds "a" and waits for "b"
		cancel()
		require.ErrorIs(t, <-errCh, context.Canceled)

		// "a" must have been released when LockAll gave up.
		unlockA, err := locks.Lock(context.Background(), "a")
		require.NoError(t, err)
		unlockA()
		unlockB()
	})
}

func TestTenantLocks_ConcurrentLockAllDoesNotDeadlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var locks state.TenantLocks
		ctx := context.Background()
		sets := [][]string{{"a", "b", "c"}, {"c", "b", "a"}, {"b", "c"}, {"a"}, {"c"}}

		done := make(chan struct{})
		for _, ids := range sets {
			go func() {
				defer func() { done <- struct{}{} }()
				for range 200 {
					u, err := locks.LockAll(ctx, ids)
					if !assert.NoError(t, err) {
						return
					}
					u()
				}
			}()
		}
		// A deadlock leaves every goroutine durably blocked, which makes
		// synctest fail the test instead of hanging it.
		for range sets {
			<-done
		}
	})
}

func TestStoreSharesOneTenantLockSet(t *testing.T) {
	s, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer s.Close()
	require.NotNil(t, s.TenantLocks())
	assert.Same(t, s.TenantLocks(), s.TenantLocks(),
		"every caller must see the same lock set or tenant work is not serialised")
}
