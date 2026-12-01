package state

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTenantLocksDropReleasedEntries pins that the lock set only holds
// entries for tenants with a current holder or waiter, so it stays bounded
// by in-flight work rather than by every tenant id the agent ever saw.
func TestTenantLocksDropReleasedEntries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var locks TenantLocks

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
		require.Error(t, <-errCh)

		unlockAll, err := locks.LockAll(context.Background(), []string{"t2", "t3"})
		require.NoError(t, err)
		unlockAll()
		unlock()

		locks.mu.Lock()
		defer locks.mu.Unlock()
		assert.Empty(t, locks.tenants)
	})
}
