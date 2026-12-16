package provisioner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ReplaceSystemFile keeps host configuration access and operator links intact
// while avoiding partial writes. Use it only for trusted host paths.
func ReplaceSystemFile(path string, content []byte, mode os.FileMode) (bool, error) {
	return replaceSystemFile(path, content, mode, syncSystemFileDir)
}

func replaceSystemFile(path string, content []byte, mode os.FileMode, syncDir func(string) error) (changed bool, retErr error) {
	target, err := resolveSystemFile(path)
	if err != nil {
		return false, fmt.Errorf("resolve %s: %w", path, err)
	}
	var prepare func(*os.File) error
	// Refuse a swapped link or special file without blocking on a FIFO.
	file, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) // #nosec G304 -- resolved operator-controlled host configuration path
	switch {
	case err == nil:
		defer func() { retErr = errors.Join(retErr, closeManagedFile(file, target)) }()
		info, err := file.Stat()
		if err != nil {
			return false, fmt.Errorf("stat %s: %w", target, err)
		}
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("host configuration %s is not a regular file", target)
		}
		mode = info.Mode().Perm()
		prepare = func(tmp *os.File) error {
			// Ownership transfer must not grant access before the original ACL applies.
			if err := tmp.Chmod(0); err != nil {
				return fmt.Errorf("restrict temporary host configuration: %w", err)
			}
			if err := preserveSystemFileOwner(tmp, info); err != nil {
				return err
			}
			return copySystemFileAccess(file, tmp)
		}
	case !errors.Is(err, os.ErrNotExist):
		return false, fmt.Errorf("open %s: %w", target, err)
	}
	changed, err = writeFileIfChanged(target, content, mode, -1, prepare)
	if err != nil {
		return changed, err
	}
	// Rename needs a directory sync. Repeat it on no-ops to finish failed syncs.
	if err := syncDir(filepath.Dir(target)); err != nil {
		return changed, fmt.Errorf("persist host configuration %s: %w", target, err)
	}
	return changed, nil
}

func resolveSystemFile(path string) (string, error) {
	for range 255 {
		target, err := filepath.EvalSymlinks(path)
		if err == nil {
			return target, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			// Only a missing leaf may be created. Keep symlink/.. traversal intact.
			dir, base := filepath.Split(path)
			if dir == "" {
				dir = "."
			}
			parent, err := filepath.EvalSymlinks(dir)
			if err != nil {
				return "", err
			}
			return filepath.Join(parent, base), nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return "", fmt.Errorf("host configuration changed during resolution")
		}
		next, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(next) {
			path = next
		} else {
			dir, _ := filepath.Split(path)
			path = dir + next
		}
	}
	return "", fmt.Errorf("too many host configuration links")
}

func preserveSystemFileOwner(tmp *os.File, original os.FileInfo) error {
	want, ok := original.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("host configuration ownership is unavailable")
	}
	info, err := tmp.Stat()
	if err != nil {
		return fmt.Errorf("stat temporary host configuration: %w", err)
	}
	got, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("temporary host configuration ownership is unavailable")
	}
	// A setgid directory can give the temporary file a different group.
	if want.Uid != got.Uid || want.Gid != got.Gid {
		if err := tmp.Chown(int(want.Uid), int(want.Gid)); err != nil {
			return fmt.Errorf("preserve host configuration owner: %w", err)
		}
	}
	return nil
}

func syncSystemFileDir(path string) error {
	dir, err := os.Open(path) // #nosec G304 -- parent of the resolved host configuration path
	if err != nil {
		return fmt.Errorf("open host configuration directory: %w", err)
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return fmt.Errorf("sync host configuration directory: %w", err)
	}
	return nil
}
