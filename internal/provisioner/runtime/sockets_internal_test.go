package runtime

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

func openTestSharedDir(t *testing.T, path string) *tenantfs.Dir {
	t.Helper()
	dir, err := tenantfs.OpenRoot(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, dir.Close()) })
	return dir
}

// shortSocketTestDir returns a directory whose paths fit in sun_path. macOS
// caps unix socket paths at 104 bytes and t.TempDir lives far deeper.
func shortSocketTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "phpanel-rt-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	return dir
}

func listenUnix(t *testing.T, path string) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// testPoolListener opens a pool listener for alice under a fresh agent-owned
// socket dir and returns it with its socket path.
func testPoolListener(t *testing.T) (*poolListener, string) {
	t.Helper()
	socketDir := filepath.Join(shortSocketTestDir(t), "run")
	require.NoError(t, os.Mkdir(socketDir, 0o755))
	require.NoError(t, os.Chmod(socketDir, 0o755))
	require.NoError(t, createOwnedTenantSocketDir(openTestSharedDir(t, socketDir), "alice", os.Geteuid(), os.Getegid()))
	path := filepath.Join(socketDir, "alice", "alice.sock")
	l, err := openPoolListener(socketDir, "alice", path, os.Getegid())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, l.Close()) })
	return l, path
}

// serveReplies answers every connection on ln with reply after reading what
// the client sent, the way a runtime answers a readiness probe.
func serveReplies(t *testing.T, ln net.Listener, reply []byte) {
	t.Helper()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 64)
			_, _ = conn.Read(buf)
			_, _ = conn.Write(reply)
			_ = conn.Close()
		}
	}()
}

// runtimeServing serves reply on the descriptor the agent hands a runtime.
func runtimeServing(t *testing.T, l *poolListener, reply []byte) {
	t.Helper()
	ln, err := net.FileListener(l.file)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	serveReplies(t, ln, reply)
}

var httpBadRequest = []byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")

func TestWaitForPoolAcceptsTheRuntimeServingThePoolListener(t *testing.T) {
	l, path := testPoolListener(t)
	runtimeServing(t, l, httpBadRequest)

	require.NoError(t, waitForPool(context.Background(), path, time.Second, httpProbe, l))
}

func TestWaitForPoolRejectsAnotherListenerAtTheName(t *testing.T) {
	l, path := testPoolListener(t)
	require.NoError(t, os.Remove(path))
	serveReplies(t, listenUnix(t, path), httpBadRequest)

	start := time.Now()
	err := waitForPool(context.Background(), path, 5*time.Second, httpProbe, l)
	require.ErrorContains(t, err, "not the pool's listener")
	assert.Less(t, time.Since(start), 2*time.Second,
		"another listener at the name is a hijack, not a slow start: fail without waiting out the timeout")
}

func TestWaitForPoolRejectsSymlinkToListener(t *testing.T) {
	l, path := testPoolListener(t)
	target := filepath.Join(filepath.Dir(filepath.Dir(path)), "target.sock")
	serveReplies(t, listenUnix(t, target), httpBadRequest)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Symlink(target, path))

	err := waitForPool(context.Background(), path, 5*time.Second, httpProbe, l)
	require.ErrorContains(t, err, "not a unix socket")
}

func TestWaitForPoolFailsWhileTheRuntimeNeverAnswers(t *testing.T) {
	l, path := testPoolListener(t)

	start := time.Now()
	err := waitForPool(context.Background(), path, 300*time.Millisecond, fastCGIProbe, l)
	require.ErrorContains(t, err, "not ready")
	assert.Less(t, time.Since(start), 2*time.Second)
}

func TestOpenPoolListenerIsBlockingAndAgentOwned(t *testing.T) {
	l, path := testPoolListener(t)
	info, err := os.Lstat(path)
	require.NoError(t, err)
	assert.Equal(t, os.ModeSocket, info.Mode().Type())
	assert.Equal(t, poolSocketMode, info.Mode().Perm())
	assert.Equal(t, os.Geteuid(), int(info.Sys().(*syscall.Stat_t).Uid))
	raw, err := l.file.SyscallConn()
	require.NoError(t, err)
	var flags int
	var flagsErr error
	require.NoError(t, raw.Control(func(fd uintptr) { flags, flagsErr = unix.FcntlInt(fd, unix.F_GETFL, 0) }))
	require.NoError(t, flagsErr)
	assert.Zero(t, flags&unix.O_NONBLOCK)
	require.NoError(t, l.verify(path))
}

func TestOpenPoolListenerRefusesTenantWritableDir(t *testing.T) {
	socketDir := filepath.Join(shortSocketTestDir(t), "run")
	require.NoError(t, os.Mkdir(socketDir, 0o755))
	require.NoError(t, os.Chmod(socketDir, 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(socketDir, "alice"), 0o770))
	require.NoError(t, os.Chmod(filepath.Join(socketDir, "alice"), 0o770))

	_, err := openPoolListener(socketDir, "alice", filepath.Join(socketDir, "alice", "alice.sock"), os.Getegid())
	require.ErrorContains(t, err, "writable by nobody else")
}

func TestOpenPoolListenerReplacesLeftoverEntries(t *testing.T) {
	socketDir := filepath.Join(shortSocketTestDir(t), "run")
	require.NoError(t, os.Mkdir(socketDir, 0o755))
	require.NoError(t, os.Chmod(socketDir, 0o755))
	require.NoError(t, createOwnedTenantSocketDir(openTestSharedDir(t, socketDir), "alice", os.Geteuid(), os.Getegid()))
	path := filepath.Join(socketDir, "alice", "alice.sock")
	victim := filepath.Join(filepath.Dir(socketDir), "victim")
	require.NoError(t, os.Mkdir(victim, 0o700))
	require.NoError(t, os.Symlink(victim, path))

	l, err := openPoolListener(socketDir, "alice", path, os.Getegid())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, l.Close()) })
	require.NoError(t, l.verify(path))
	assert.DirExists(t, victim, "the link is removed, never followed")
}

func TestFastCGIProbeNeedsAGetValuesResult(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reply   []byte
		wantErr string
	}{
		{name: "get values result", reply: []byte{1, fcgiGetValuesResult, 0, 0, 0, 0, 0, 0}},
		{name: "http reply", reply: httpBadRequest, wantErr: "unexpected FastCGI reply"},
		{name: "closed", reply: nil, wantErr: "read FastCGI probe reply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(shortSocketTestDir(t), "p.sock")
			ln := listenUnix(t, path)
			got := make(chan []byte, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				buf := make([]byte, 64)
				n, _ := conn.Read(buf)
				got <- buf[:n]
				_, _ = conn.Write(tc.reply)
				_ = conn.Close()
			}()
			conn, err := net.Dial("unix", path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
			err = fastCGIProbe(conn)
			sent := <-got
			require.GreaterOrEqual(t, len(sent), fcgiHeaderLen)
			assert.Equal(t, []byte{1, fcgiGetValues, 0, 0}, sent[:4], "a management record, request id 0")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestHTTPProbeNeedsAnHTTPStatusLine(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reply   []byte
		wantErr string
	}{
		{name: "bad request", reply: httpBadRequest},
		{name: "not http", reply: []byte("SSH-2.0-x\r\n"), wantErr: "unexpected HTTP probe reply"},
		{name: "closed", reply: nil, wantErr: "read HTTP probe reply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(shortSocketTestDir(t), "p.sock")
			serveReplies(t, listenUnix(t, path), tc.reply)
			conn, err := net.Dial("unix", path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
			err = httpProbe(conn)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestRemoveForeignTenantSocketDir(t *testing.T) {
	euid := os.Geteuid()
	tests := []struct {
		name        string
		prepare     func(t *testing.T, path string)
		owner       int
		wantRemoved bool
	}{
		{
			name:    "missing entry",
			prepare: func(*testing.T, string) {},
			owner:   euid,
		},
		{
			name: "directory owned by the tenant is kept",
			prepare: func(t *testing.T, path string) {
				require.NoError(t, os.Mkdir(path, 0o750))
				require.NoError(t, os.WriteFile(filepath.Join(path, "alice.sock"), nil, 0o600))
			},
			owner: euid,
		},
		{
			name: "directory owned by another uid is removed",
			prepare: func(t *testing.T, path string) {
				require.NoError(t, os.Mkdir(path, 0o777))
				require.NoError(t, os.WriteFile(filepath.Join(path, "alice.sock"), nil, 0o600))
			},
			owner:       euid + 1,
			wantRemoved: true,
		},
		{
			name: "regular file is removed",
			prepare: func(t *testing.T, path string) {
				require.NoError(t, os.WriteFile(path, nil, 0o600))
			},
			owner:       euid,
			wantRemoved: true,
		},
		{
			name: "symlink is removed without touching its target",
			prepare: func(t *testing.T, path string) {
				target := filepath.Join(filepath.Dir(path), "elsewhere")
				require.NoError(t, os.Mkdir(target, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(target, "keep"), []byte("x"), 0o600))
				require.NoError(t, os.Symlink(target, path))
			},
			owner:       euid,
			wantRemoved: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parent := t.TempDir()
			path := filepath.Join(parent, "alice")
			tt.prepare(t, path)

			require.NoError(t, removeForeignTenantSocketDir(openTestSharedDir(t, parent), "alice", tt.owner))
			if tt.wantRemoved {
				_, err := os.Lstat(path)
				require.ErrorIs(t, err, os.ErrNotExist)
			}
			if tt.name == "directory owned by the tenant is kept" {
				assert.FileExists(t, filepath.Join(path, "alice.sock"))
			}
			if tt.name == "symlink is removed without touching its target" {
				assert.FileExists(t, filepath.Join(parent, "elsewhere", "keep"))
			}
		})
	}
}

func TestCreateOwnedTenantSocketDir(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()

	t.Run("creates a private directory", func(t *testing.T) {
		parent := t.TempDir()
		path := filepath.Join(parent, "alice")
		require.NoError(t, createOwnedTenantSocketDir(openTestSharedDir(t, parent), "alice", uid, gid))
		assertTenantSocketDir(t, path, uid, gid)
	})

	t.Run("repairs the mode of an existing directory in place", func(t *testing.T) {
		parent := t.TempDir()
		path := filepath.Join(parent, "alice")
		require.NoError(t, os.Mkdir(path, 0o700))
		require.NoError(t, os.Chmod(path, 0o777))
		require.NoError(t, os.WriteFile(filepath.Join(path, "alice.sock"), nil, 0o600))

		require.NoError(t, createOwnedTenantSocketDir(openTestSharedDir(t, parent), "alice", uid, gid))
		assertTenantSocketDir(t, path, uid, gid)
		assert.FileExists(t, filepath.Join(path, "alice.sock"), "a live socket in the tenant's own directory must survive")
	})

	t.Run("refuses a symlink", func(t *testing.T) {
		parent := t.TempDir()
		target := filepath.Join(parent, "elsewhere")
		require.NoError(t, os.Mkdir(target, 0o700))
		path := filepath.Join(parent, "alice")
		require.NoError(t, os.Symlink(target, path))

		require.ErrorIs(t, createOwnedTenantSocketDir(openTestSharedDir(t, parent), "alice", uid, gid), tenantfs.ErrSymlink)
		info, err := os.Stat(target)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "the symlink target must not be chmodded")
	})
}

func assertTenantSocketDir(t *testing.T, path string, uid, gid int) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.IsDir())
	assert.Equal(t, TenantSocketDirMode, info.Mode().Perm())
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, uid, int(stat.Uid))
	assert.Equal(t, gid, int(stat.Gid))
}

func TestOpenSharedSocketDir(t *testing.T) {
	t.Run("private directory is accepted", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o755))
		shared, err := openSharedSocketDir(dir)
		require.NoError(t, err)
		require.NoError(t, shared.Close())
	})
	for _, mode := range []os.FileMode{0o777, 0o775, 0o757, 0o777 | os.ModeSticky} {
		t.Run("writable by others "+mode.String(), func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Chmod(dir, mode))
			_, err := openSharedSocketDir(dir)
			require.ErrorContains(t, err, "writable")
		})
	}
	t.Run("symlink is refused", func(t *testing.T) {
		parent := t.TempDir()
		link := filepath.Join(parent, "sockets")
		require.NoError(t, os.Symlink(t.TempDir(), link))
		_, err := openSharedSocketDir(link)
		require.ErrorIs(t, err, tenantfs.ErrSymlink)
	})
	t.Run("missing directory is refused", func(t *testing.T) {
		_, err := openSharedSocketDir(filepath.Join(t.TempDir(), "missing"))
		require.Error(t, err)
	})
}

func TestReadJailHostFilesFollowsLinksAndBoundsSize(t *testing.T) {
	etc := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(etc, "hosts"), []byte("127.0.0.1 localhost\n"), 0o644))
	real := filepath.Join(t.TempDir(), "stub-resolv.conf")
	require.NoError(t, os.WriteFile(real, []byte("nameserver 192.0.2.53\n"), 0o644))
	require.NoError(t, os.Symlink(real, filepath.Join(etc, "resolv.conf")))

	files, err := readJailHostFiles(etc)
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1 localhost\n", string(files.Hosts))
	assert.Equal(t, "nameserver 192.0.2.53\n", string(files.Resolv), "resolv.conf is usually a link to the resolver's stub file")

	require.NoError(t, os.Remove(filepath.Join(etc, "resolv.conf")))
	files, err = readJailHostFiles(etc)
	require.NoError(t, err)
	assert.Empty(t, files.Resolv, "a host without resolv.conf gives the jail none either")

	require.NoError(t, os.WriteFile(filepath.Join(etc, "hosts"), make([]byte, maxJailHostFile+1), 0o644))
	_, err = readJailHostFiles(etc)
	require.Error(t, err)
}
