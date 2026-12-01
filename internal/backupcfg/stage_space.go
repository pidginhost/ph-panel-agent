package backupcfg

import (
	"context"
	"fmt"

	"golang.org/x/sys/unix"
)

// StageHeadroomBytes is the free space a restore must leave on the
// filesystem that holds its stage. The stage shares that filesystem with
// the rest of the node, so a restore allowed to fill it takes down every
// tenant there; migration staging keeps the same reserve.
const StageHeadroomBytes = 1 << 30

var restoreStage = make(chan struct{}, 1)

// WithRestoreStage serializes free-space admission through materialization
// across whole and granular restores. Otherwise concurrent restores can each
// admit the same free blocks. Once materialized, statfs accounts for the stage
// until its caller removes it. Waiting for admission honors cancellation.
func WithRestoreStage(ctx context.Context, restore func() error) error {
	select {
	case restoreStage <- struct{}{}:
		defer func() { <-restoreStage }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return restore()
}

// CheckStageSpace refuses a restore that writes need bytes into dir unless
// StageHeadroomBytes stay free afterwards. freeBytes measures dir's
// filesystem; production passes FreeBytes.
func CheckStageSpace(dir string, need uint64, freeBytes func(string) (uint64, error)) error {
	free, err := freeBytes(dir)
	if err != nil {
		return fmt.Errorf("measure restore stage space: %w", err)
	}
	if free < StageHeadroomBytes || need > free-StageHeadroomBytes {
		return fmt.Errorf("restore needs %d bytes, but the stage filesystem has %d free and must keep %d free", need, free, uint64(StageHeadroomBytes))
	}
	return nil
}

// FreeBytes reports what the filesystem holding dir has left. Bavail rather
// than Bfree: the reserved blocks exist so a full filesystem can still be
// repaired, and a root restore must not use them either.
func FreeBytes(dir string) (uint64, error) {
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", dir, err)
	}
	// Bsize is int64 on Linux and uint32 on darwin; widen through int64 and
	// reject a non-positive block size.
	bsize := int64(fs.Bsize)
	if bsize <= 0 {
		return 0, fmt.Errorf("statfs %s: block size %d", dir, bsize)
	}
	return fs.Bavail * uint64(bsize), nil // #nosec G115 -- bsize is positive, checked above
}
