//go:build !linux

package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// sunPathMax is the BSD sockaddr_un path capacity, terminating NUL included.
const sunPathMax = 104

// bindInDir binds fd to name inside dir by path. Without /proc this is the
// development path; dir is agent-owned, so nothing else can rename it. A path
// too long for sockaddr_un is bound in a private directory under /tmp and
// renamed into place.
func bindInDir(fd int, dir *tenantfs.Dir, name string) (err error) {
	path := filepath.Join(dir.Path(), name)
	if len(path) < sunPathMax {
		return syscall.Bind(fd, &syscall.SockaddrUnix{Name: path})
	}
	// shortcut: needs /tmp on the socket dir's filesystem; development only, Linux binds through /proc.
	stage, err := os.MkdirTemp("/tmp", "phpanel-sock-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(stage)) }()
	staged := filepath.Join(stage, "s")
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: staged}); err != nil {
		return err
	}
	return os.Rename(staged, path)
}
