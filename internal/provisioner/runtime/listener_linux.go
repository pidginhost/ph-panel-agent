package runtime

import (
	"errors"
	"fmt"
	"syscall"

	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// bindInDir binds fd to name inside dir. The address names the directory
// through its descriptor, so the bind lands in the directory that was
// checked whatever happens to the path above it, and the address stays
// within sun_path however deep the socket dir is.
func bindInDir(fd int, dir *tenantfs.Dir, name string) (err error) {
	f, err := dir.File()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return syscall.Bind(fd, &syscall.SockaddrUnix{Name: fmt.Sprintf("/proc/self/fd/%d/%s", f.Fd(), name)})
}
