package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
)

const (
	// maxFlushes is how many files a settling puts on disk at a time. A file
	// system ends the waits of all of them with the same few writes of its
	// journal, so many small files take a fraction of the time. Each holds a
	// file open and a thread, of which the worker has the agent's limits.
	maxFlushes = 16
	// maxWaiting is how many new files wait under temporary names before they
	// are put on disk and get their names.
	maxWaiting = 4 * maxFlushes
)

// copyNames are all names a copy waits under before it gets its own: a single
// one under copyName, those made together under the others.
var copyNames = func() []string {
	names := []string{copyName}
	for i := range maxWaiting {
		names = append(names, copyName+"-"+strconv.Itoa(i))
	}
	return names
}()

// syncVersion puts these files and folders of a version on disk. One that the
// customer removed or took the right to read meanwhile is no reason to stop.
func syncVersion(v *os.Root, files, dirs []string) error {
	err := atOnce(files, func(p string) error {
		if err := syncFile(v, p); err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	return atOnce(dirs, func(d string) error {
		if err := syncDirectory(v, d); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("sync folder %s of the version: %w", d, err)
		}
		return nil
	})
}

// waitingFile is a new file that is to get the name to once it is on disk.
// Both are paths in the folder of the site. No two wait for the same name: the
// path of a file is part of its key.
type waitingFile struct{ tmp, to string }

// atOnce calls do with each of names, a few at a time and in no order, and
// returns when all calls have. After a failure it starts no more. It returns the
// first, but any other before a full quota: that one is mended and the step
// repeated, and the system reports a write it lost only once.
func atOnce(names []string, do func(name string) error) error {
	var (
		next   atomic.Int64
		failed atomic.Bool
		mu     sync.Mutex
		first  error
		wg     sync.WaitGroup
	)
	for range min(len(names), maxFlushes) {
		wg.Go(func() {
			for !failed.Load() {
				i := int(next.Add(1)) - 1
				if i >= len(names) {
					return
				}
				if err := do(names[i]); err != nil {
					failed.Store(true)
					mu.Lock()
					if first == nil || outOfQuota(first) && !outOfQuota(err) {
						first = err
					}
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	return first
}

// together runs do, whose calls of linkFile share their waits for the disk.
// When it returns without an error every file has its name. After one none is
// left under a temporary name.
func (r *settling) together(do func() error) error {
	err := do()
	if err == nil {
		err = r.nameWaiting()
	}
	for _, w := range slices.Backward(r.waiting) {
		err = errors.Join(err, removeFile(r.s.dir, w.tmp))
	}
	r.waiting = nil
	return err
}

// nameWaiting puts the waiting files on disk, and only then gives them their
// names: a repeated settling takes a file with its name for whole. After an
// error those without their name go on waiting.
func (r *settling) nameWaiting() error {
	names := make([]string, len(r.waiting))
	for i, w := range r.waiting {
		names[i] = w.tmp
	}
	if err := atOnce(names, func(name string) error { return syncFile(r.s.dir, name) }); err != nil {
		return err
	}
	for len(r.waiting) > 0 {
		w := r.waiting[0]
		if err := rename(r.s.dir, w.tmp, w.to); err != nil {
			return fmt.Errorf("name %s: %w", w.to, err)
		}
		r.waiting = r.waiting[1:]
	}
	return nil
}
