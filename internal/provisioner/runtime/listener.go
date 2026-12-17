package runtime

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// ListenFD is the descriptor number a unix-socket runtime finds its listening
// socket on: the first entry of LaunchRequest.ExtraFiles. Runtime definitions
// reach it as {{.ListenFD}}; php-fpm gets it through FPM_SOCKETS and every
// unix runtime through PHPANEL_LISTEN_FD.
const ListenFD = 3

// poolSocketMode lets the agent and the tenant group connect. nginx reaches
// the socket as a member of every tenant group; no one else can traverse the
// tenant socket directory.
const poolSocketMode fs.FileMode = 0o660

// listenBacklog asks for the largest accept queue; the kernel clamps it to
// net.core.somaxconn. A runtime that restarts keeps this socket, so its
// clients wait in the queue instead of failing.
const listenBacklog = 4096

// poolListener is a pool's listening socket. The agent binds it at the name
// nginx proxies to and hands the descriptor to the runtime, so the tenant
// never owns the name or the directory that holds it, and every runtime
// restart reuses the same socket.
type poolListener struct {
	file *os.File
	gid  int
	info fs.FileInfo
}

// openPoolListener replaces whatever sits at the pool's socket name with a
// new listening socket owned by the agent and the tenant group. The
// descriptor stays in blocking mode: php-fpm workers treat EAGAIN from
// accept as fatal, and the open file description is shared with them.
func openPoolListener(socketDir, username, path string, gid int) (listener *poolListener, err error) {
	// A directory close can fail after a successful bind. The caller only
	// takes ownership on success, so release the descriptor on that path too.
	defer func() {
		if err != nil && listener != nil {
			err = errors.Join(err, listener.Close())
			listener = nil
		}
	}()
	dir, err := provisioner.TenantSocketDir(socketDir, username)
	if err != nil {
		return nil, err
	}
	if filepath.Dir(path) != dir {
		return nil, fmt.Errorf("socket %s is outside the tenant socket dir %s", path, dir)
	}
	name := filepath.Base(path)
	shared, err := openSharedSocketDir(socketDir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, shared.Close()) }()
	tenantDir, err := shared.OpenDir(username)
	if err != nil {
		return nil, fmt.Errorf("open tenant socket dir %s: %w", dir, err)
	}
	defer func() { err = errors.Join(err, tenantDir.Close()) }()
	if err := checkAgentOwnedSocketDir(tenantDir); err != nil {
		return nil, err
	}
	// A killed runtime of an earlier agent can leave its socket inode, and
	// an older layout let the tenant leave anything at the name.
	if err := tenantDir.RemoveAll(name); err != nil {
		return nil, fmt.Errorf("clear socket name %s: %w", path, err)
	}

	syscall.ForkLock.RLock()
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("create socket for %s: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path) // #nosec G115 -- a live descriptor fits in uintptr
	defer func() {
		if err != nil {
			err = errors.Join(err, file.Close(), ignoreNotExist(tenantDir.Remove(name)))
		}
	}()
	if err := bindInDir(fd, tenantDir, name); err != nil {
		return nil, fmt.Errorf("bind %s: %w", path, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect socket %s: %w", path, err)
	}
	if info.Mode().Type() != fs.ModeSocket {
		return nil, fmt.Errorf("%s is not a unix socket after bind", path)
	}
	// Only the agent can create entries in the tenant socket directory, so
	// the name still refers to the socket just bound.
	if err := os.Lchown(path, os.Geteuid(), gid); err != nil {
		return nil, fmt.Errorf("chown socket %s: %w", path, err)
	}
	// #nosec G302 -- connecting needs write access on the socket; the web server connects through the tenant group.
	if err := os.Chmod(path, poolSocketMode); err != nil {
		return nil, fmt.Errorf("chmod socket %s: %w", path, err)
	}
	if err := syscall.Listen(fd, listenBacklog); err != nil {
		return nil, fmt.Errorf("listen on %s: %w", path, err)
	}
	return &poolListener{file: file, gid: gid, info: info}, nil
}

// checkAgentOwnedSocketDir refuses a tenant socket directory anyone but the
// agent can add names to.
func checkAgentOwnedSocketDir(dir *tenantfs.Dir) error {
	info, err := dir.Stat()
	if err != nil {
		return fmt.Errorf("inspect tenant socket dir %s: %w", dir.Path(), err)
	}
	if info.UID != os.Geteuid() || info.Mode.Perm()&0o022 != 0 {
		return fmt.Errorf("tenant socket dir %s must be owned by the agent and writable by nobody else (uid %d, mode %s)",
			dir.Path(), info.UID, info.Mode)
	}
	return nil
}

// verify proves that path is still this listener: the same socket inode,
// owned by the agent. nginx resolves the name on every request, so an entry
// that is anything else would hand the tenant's requests to another listener.
func (l *poolListener) verify(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect socket %s: %w", path, err)
	}
	if info.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%s is not a unix socket", path)
	}
	if !os.SameFile(info, l.info) {
		return fmt.Errorf("socket %s is not the pool's listener", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || int(stat.Gid) != l.gid {
		return fmt.Errorf("socket %s must have the agent owner and group %d", path, l.gid)
	}
	if info.Mode().Perm() != poolSocketMode {
		return fmt.Errorf("socket %s must have mode %04o", path, poolSocketMode)
	}
	return nil
}

// Close releases the agent's descriptor. The runtime's inherited copies are
// gone once its supervisor has stopped.
func (l *poolListener) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

func ignoreNotExist(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
