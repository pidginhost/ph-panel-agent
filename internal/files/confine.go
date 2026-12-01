package files

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ConfinePath validates that relativePath stays within baseDir.
// This is a pre-check. On Linux, OpenConfined uses openat2 for kernel-level enforcement.
func ConfinePath(baseDir, relativePath string) (string, error) {
	if filepath.IsAbs(relativePath) {
		return "", fmt.Errorf("absolute paths not allowed: %s", relativePath)
	}

	cleanBase := filepath.Clean(baseDir)
	resolved := filepath.Clean(filepath.Join(baseDir, relativePath))

	// Prevent prefix bug: /home/alice-evil must not pass /home/alice check
	if resolved != cleanBase && !strings.HasPrefix(resolved, cleanBase+string(filepath.Separator)) {
		return "", fmt.Errorf("path traversal detected: %s", relativePath)
	}

	return resolved, nil
}

// ErrNotRegularFile reports that a confined read target is a FIFO, device,
// socket, or directory rather than a regular file.
var ErrNotRegularFile = errors.New("not a regular file")

// OpenConfinedRegular opens relativePath beneath baseDir read-only for a
// privileged reader of a file a tenant may influence. The final component
// is never followed if it is a symlink, the open does not block on a FIFO
// (O_NONBLOCK), and anything but a regular file is rejected with
// ErrNotRegularFile after an fstat on the opened descriptor. The returned
// FileInfo describes that descriptor, so size-bounded reads stay consistent
// with what was checked.
func OpenConfinedRegular(baseDir, relativePath string) (*os.File, os.FileInfo, error) {
	f, err := OpenConfined(baseDir, relativePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat %s: %w", relativePath, err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s: %w", relativePath, ErrNotRegularFile)
	}
	return f, info, nil
}
