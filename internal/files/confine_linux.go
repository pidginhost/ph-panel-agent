//go:build linux

package files

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// OpenConfined opens a file within baseDir using openat2 with RESOLVE_BENEATH.
// This provides kernel-level path confinement that prevents symlink escape and TOCTOU races.
func OpenConfined(baseDir, relativePath string, flags int, mode uint32) (*os.File, error) {
	// Pre-validate (catches obvious issues before syscall)
	if _, err := ConfinePath(baseDir, relativePath); err != nil {
		return nil, err
	}

	// Open the base directory to get a dirfd
	dirFd, err := unix.Open(baseDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open base dir %s: %w", baseDir, err)
	}
	defer func() { _ = unix.Close(dirFd) }()

	// Use openat2 with RESOLVE_BENEATH
	how := unix.OpenHow{
		// #nosec G115 -- syscall flag/mode bitfields; widening int -> uint64 is the canonical Go-syscall pattern
		Flags:   uint64(flags),
		Mode:    uint64(mode),
		Resolve: unix.RESOLVE_BENEATH,
	}

	// Any rename on the server during the lookup of a ".." fails it with
	// EAGAIN, and the kernel leaves the retry to the caller.
	fd, err := unix.Openat2(dirFd, relativePath, &how)
	for tries := 0; (errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR)) && tries < 128; tries++ {
		fd, err = unix.Openat2(dirFd, relativePath, &how)
	}
	if err != nil {
		return nil, fmt.Errorf("openat2 %s beneath %s: %w", relativePath, baseDir, err)
	}

	return os.NewFile(uintptr(fd), relativePath), nil // #nosec G115 -- fd is a non-negative kernel-returned int from openat2
}
