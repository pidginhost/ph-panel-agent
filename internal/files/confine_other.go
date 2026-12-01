//go:build !linux

package files

import (
	"log/slog"
	"os"
	"sync"
)

var warnOnce sync.Once

// OpenConfined falls back to string-based ConfinePath + os.OpenFile
// on non-Linux. The string-based check is TOCTOU-vulnerable: a
// symlink swap between ConfinePath's path resolution and os.OpenFile
// can let a path outside baseDir be opened. Linux uses
// `openat2(RESOLVE_BENEATH)` which closes the race in the kernel.
//
// PRODUCTION SAFETY: this build is dev-only. The agent ships as a
// Linux amd64/arm64 binary (`make build-linux` / `make build-all`)
// and the deb package targets Linux. Non-Linux builds exist only so
// developers on macOS can compile and run the test suite. Do NOT
// run a non-Linux build against tenant-controlled paths.
//
// We log at WARN on first use so operators see the message; a
// hard refusal would also break the test harness for `internal/files`
// itself, which exercises this path explicitly.
func OpenConfined(baseDir, relativePath string, flags int, mode uint32) (*os.File, error) {
	warnOnce.Do(func() {
		slog.Warn("openat2 unavailable; using TOCTOU-vulnerable string-based path confinement — DEV BUILDS ONLY, not safe for tenant paths")
	})

	resolved, err := ConfinePath(baseDir, relativePath)
	if err != nil {
		return nil, err
	}

	return os.OpenFile(resolved, flags, os.FileMode(mode)) // #nosec G304 -- resolved path is confined to baseDir; non-Linux is dev-only per package doc
}
