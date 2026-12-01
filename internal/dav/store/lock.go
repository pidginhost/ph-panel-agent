package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// LockContext acquires mu or returns the context error without owning it.
// DAV operations hold these mutexes while waiting on tenant-controlled file
// locks; queued requests must be able to cancel independently of the holder.
func LockContext(ctx context.Context, mu *sync.Mutex) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if mu.TryLock() {
		if err := ctx.Err(); err != nil {
			mu.Unlock()
			return err
		}
		return nil
	}
	retry := time.NewTicker(10 * time.Millisecond)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-retry.C:
			if err := ctx.Err(); err != nil {
				return err
			}
			if mu.TryLock() {
				if err := ctx.Err(); err != nil {
					mu.Unlock()
					return err
				}
				return nil
			}
		}
	}
}

// lockFile locks a regular sidecar through dir, never following a link or
// blocking on a FIFO, and stops waiting for the lock when ctx ends.
// initialize may hand a newly created lock to the tenant; it must never
// change an existing inode, which could be a foreign hard link.
func lockFile(ctx context.Context, dir *tenantfs.Dir, name string, lockType int, initialize func(*os.File) error) (*os.File, error) {
	f, _, created, err := dir.OpenOrCreate(name, 0o600)
	if err != nil {
		return nil, fmt.Errorf("dav/store: open lock: %w", err)
	}
	if created && initialize != nil {
		if err := initialize(f); err != nil {
			return nil, errors.Join(fmt.Errorf("dav/store: initialize lock %s: %w", f.Name(), err), f.Close())
		}
	}
	fd, err := lockFileDescriptor(f)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if err := FlockContext(ctx, fd, lockType); err != nil {
		return nil, errors.Join(fmt.Errorf("dav/store: flock %s: %w", f.Name(), err), f.Close())
	}
	return f, nil
}

// FlockContext takes the flock in mode on fd, waiting until it is free or
// ctx ends. It never leaves a blocked syscall behind on cancellation: a
// tenant can hold a lock in its own tree for as long as it likes. Closing
// the file releases a lock acquired just as ctx was cancelled.
func FlockContext(ctx context.Context, fd, mode int) error {
	retry := time.NewTicker(10 * time.Millisecond)
	defer retry.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(fd, mode|syscall.LOCK_NB)
		if err == nil {
			return ctx.Err()
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-retry.C:
		}
	}
}

func closeFileLock(f *os.File) error {
	fd, err := lockFileDescriptor(f)
	if err != nil {
		return errors.Join(err, f.Close())
	}
	if err := syscall.Flock(fd, syscall.LOCK_UN); err != nil {
		return errors.Join(fmt.Errorf("dav/store: unlock %s: %w", f.Name(), err), f.Close())
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("dav/store: close lock %s: %w", f.Name(), err)
	}
	return nil
}

func lockFileDescriptor(f *os.File) (int, error) {
	fd := f.Fd()
	if fd > uintptr(^uint(0)>>1) {
		return 0, fmt.Errorf("dav/store: lock fd for %s overflows int", f.Name())
	}
	return int(fd), nil
}
