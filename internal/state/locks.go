package state

import (
	"context"
	"fmt"
	"slices"
	"sync"
)

// TenantLocks serialises every read-provision-persist sequence for one
// tenant. ApplyChange, SyncState and the drift reconciler take the tenant's
// lock before they read the tenant's desired state and hold it until the
// provisioners have run and the result is persisted, so none of them can
// provision the same tenant from a snapshot another is changing or persist
// a stale copy of it. Tenant backups and restores, shared app database
// creation and cluster migration hold it around their work too; the mailbox
// export, import, usage and cleanup RPCs hold it while they open the mailbox.
//
// Invariants:
//   - A caller holds at most one tenant lock at a time, except LockAll,
//     which takes its set in sorted order. That fixed order is what rules out
//     lock-order deadlocks between concurrent holders.
//   - Different tenants never wait on each other. Nothing here is node-wide.
//   - Waiting honours ctx, so a shutdown or a caller that gave up stops
//     queueing instead of wedging the tenant.
//
// The zero value is ready to use. The Store owns the single instance every
// caller shares (see Store.TenantLocks).
type TenantLocks struct {
	mu      sync.Mutex
	tenants map[string]*tenantLock
}

// tenantLock is a one-slot semaphore: whoever has put the token in sem owns
// the tenant. refs counts holders plus waiters so the entry is dropped once
// nobody references it, keeping the map bounded by in-flight work.
type tenantLock struct {
	sem  chan struct{}
	refs int
}

// Lock blocks until the caller owns tenantID or ctx is done. On success it
// returns the release function; calling it more than once is safe and only
// the first call releases. An error means the lock was not acquired.
func (l *TenantLocks) Lock(ctx context.Context, tenantID string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("wait for tenant %s lock: %w", tenantID, err)
	}
	e := l.ref(tenantID)
	select {
	case e.sem <- struct{}{}:
		// A ready semaphore and a canceled context can both win select.
		// Do not hand ownership to a caller that stopped while acquiring.
		if err := ctx.Err(); err != nil {
			<-e.sem
			l.unref(tenantID)
			return nil, fmt.Errorf("wait for tenant %s lock: %w", tenantID, err)
		}
	case <-ctx.Done():
		l.unref(tenantID)
		return nil, fmt.Errorf("wait for tenant %s lock: %w", tenantID, ctx.Err())
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			<-e.sem
			l.unref(tenantID)
		})
	}, nil
}

// LockAll acquires every tenant in tenantIDs, deduplicated and in sorted
// order, and returns one release function for the whole set. If ctx ends
// while it waits, the tenants already acquired are released and the error
// is returned.
func (l *TenantLocks) LockAll(ctx context.Context, tenantIDs []string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("wait for tenant locks: %w", err)
	}
	ids := slices.Clone(tenantIDs)
	slices.Sort(ids)
	ids = slices.Compact(ids)

	unlocks := make([]func(), 0, len(ids))
	releaseAll := func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
	for _, id := range ids {
		unlock, err := l.Lock(ctx, id)
		if err != nil {
			releaseAll()
			return nil, err
		}
		unlocks = append(unlocks, unlock)
	}
	var once sync.Once
	return func() { once.Do(releaseAll) }, nil
}

func (l *TenantLocks) ref(tenantID string) *tenantLock {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.tenants == nil {
		l.tenants = make(map[string]*tenantLock)
	}
	e, ok := l.tenants[tenantID]
	if !ok {
		e = &tenantLock{sem: make(chan struct{}, 1)}
		l.tenants[tenantID] = e
	}
	e.refs++
	return e
}

func (l *TenantLocks) unref(tenantID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.tenants[tenantID]
	if !ok {
		return
	}
	e.refs--
	if e.refs == 0 {
		delete(l.tenants, tenantID)
	}
}
