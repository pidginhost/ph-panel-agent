package provisioner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// WriteFileIfChanged writes content to path only when the file does not
// already hold exactly that content at exactly that mode, and reports
// whether it wrote.
//
// The reconciler re-applies desired state on every tick by design, so
// "did this provisioner change anything" is the signal that separates
// real drift from a no-op pass. That signal gates both the service
// reload and the drift_fixed event, so a provisioner that writes
// unconditionally makes every node rewrite its config, reload nginx,
// Postfix and Knot, and emit an event every reconcile interval forever.
//
// The write itself stays atomic: content lands in a temp file in the
// destination directory and is renamed over the target, so a reader
// never observes a partial config, and a crash mid-write leaves the
// previous version intact.
func WriteFileIfChanged(path string, content []byte, mode os.FileMode) (changed bool, err error) {
	return writeFileIfChanged(path, content, mode, -1, nil)
}

// WriteGroupFileIfChanged publishes a single-link, agent-owned file in
// group gid. Set ownership before granting access and renaming the file.
// A negative gid uses WriteFileIfChanged without ownership checks.
func WriteGroupFileIfChanged(path string, content []byte, mode os.FileMode, gid int) (bool, error) {
	if gid < 0 {
		return WriteFileIfChanged(path, content, mode)
	}
	return writeFileIfChanged(path, content, mode, gid, func(tmp *os.File) error {
		return tmp.Chown(-1, gid)
	})
}

// writeFileIfChanged also replaces a matching file outside group gid unless
// gid is negative.
func writeFileIfChanged(path string, content []byte, mode os.FileMode, gid int, prepare func(*os.File) error) (changed bool, err error) {
	// Compare through an open file descriptor and verify that the path still
	// names that same regular file after the read. A plain Lstat+ReadFile pair
	// can follow a symlink swapped into place between those calls and falsely
	// classify it as a safe no-op.
	matches, err := managedFileMatchesGroup(path, content, mode.Perm(), gid)
	if err != nil {
		return false, err
	}
	if matches {
		return false, nil
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".phpanel-write-*")
	if err != nil {
		return false, fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	installed := false
	defer func() {
		if installed {
			return
		}
		// Best effort: the write already failed, so a leftover temp file
		// is the lesser problem, but do not leave one behind silently.
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("remove temp file %s: %w", tmpPath, rmErr))
		}
	}()

	if _, err = tmp.Write(content); err != nil {
		return false, errors.Join(
			fmt.Errorf("write temp file for %s: %w", path, err),
			closeManagedFile(tmp, path),
		)
	}
	// Host metadata must replace inherited access before chmod can grant it.
	if prepare != nil {
		if err = prepare(tmp); err != nil {
			return false, errors.Join(
				fmt.Errorf("prepare temp file for %s: %w", path, err),
				closeManagedFile(tmp, path),
			)
		}
	}
	// CreateTemp is subject to umask. Apply only the requested permission
	// bits through the open descriptor, before Sync, so both content and mode
	// are durable before the atomic rename.
	if err = tmp.Chmod(mode.Perm()); err != nil { // #nosec G302 -- callers pass fixed, reviewed modes for managed files
		return false, errors.Join(
			fmt.Errorf("chmod temp file for %s: %w", path, err),
			closeManagedFile(tmp, path),
		)
	}
	// Flush to disk before the rename so a crash cannot leave a zero-length
	// config where a valid one used to be.
	if err = tmp.Sync(); err != nil {
		return false, errors.Join(
			fmt.Errorf("sync temp file for %s: %w", path, err),
			closeManagedFile(tmp, path),
		)
	}
	if err = closeManagedFile(tmp, path); err != nil {
		return false, err
	}
	// Rename replaces the destination entry itself, so a symlink sitting
	// where a managed file belongs is removed rather than followed.
	if err = os.Rename(tmpPath, path); err != nil {
		return false, fmt.Errorf("install %s: %w", path, err)
	}
	installed = true

	return true, nil
}

func managedFileMatches(path string, content []byte, mode os.FileMode) (bool, error) {
	return managedFileMatchesGroup(path, content, mode, -1)
}

func managedFileMatchesGroup(path string, content []byte, mode os.FileMode, gid int) (bool, error) {
	pathInfo, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
	if !managedMetadataMatches(pathInfo, mode, gid) {
		return false, nil
	}

	file, err := os.Open(path) // #nosec G304 -- caller supplies the agent-managed destination path
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open %s for comparison: %w", path, err)
	}
	openedInfo, statErr := file.Stat()
	if statErr != nil {
		return false, errors.Join(
			fmt.Errorf("stat opened file %s: %w", path, statErr),
			closeManagedFile(file, path),
		)
	}
	if !managedMetadataMatches(openedInfo, mode, gid) {
		return false, closeManagedFile(file, path)
	}

	existing, readErr := io.ReadAll(file)
	afterReadInfo, afterReadStatErr := file.Stat()
	closeErr := closeManagedFile(file, path)
	if err := errors.Join(readErr, afterReadStatErr, closeErr); err != nil {
		return false, fmt.Errorf("read %s for comparison: %w", path, err)
	}
	if !bytes.Equal(existing, content) || openedInfo.Size() != afterReadInfo.Size() ||
		!openedInfo.ModTime().Equal(afterReadInfo.ModTime()) {
		return false, nil
	}

	currentInfo, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("restat %s after comparison: %w", path, err)
	}
	return os.SameFile(openedInfo, currentInfo) && managedMetadataMatches(currentInfo, mode, gid), nil
}

func managedMetadataMatches(info os.FileInfo, mode os.FileMode, gid int) bool {
	if !info.Mode().IsRegular() || info.Mode().Perm() != mode.Perm() {
		return false
	}
	if gid < 0 {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && int(st.Gid) == gid && st.Nlink == 1
}

func closeManagedFile(file *os.File, path string) error {
	if err := file.Close(); err != nil {
		return fmt.Errorf("close file for %s: %w", path, err)
	}
	return nil
}
