//go:build knotlive

// Live checks against a real knotd. Run through scripts/knot-lab/run.sh,
// which installs a pinned Knot release in a Linux container. The tests skip
// when knotd, knotc or kdig is absent.
package knot_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/host"
)

type liveKnot struct {
	dir     string
	socket  string
	confdb  string
	tlsPort int
	log     *syncBuffer
	cmd     *exec.Cmd
	done    chan error
}

// syncBuffer collects knotd output while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func knotIDs(t *testing.T) (int, int) {
	t.Helper()
	u, err := user.Lookup("knot")
	require.NoError(t, err, "the knot package creates the knot user")
	uid, err := strconv.Atoi(u.Uid)
	require.NoError(t, err)
	gid, err := strconv.Atoi(u.Gid)
	require.NoError(t, err)
	return uid, gid
}

func requireKnotBinaries(t *testing.T) {
	t.Helper()
	for _, bin := range []string{"knotd", "knotc", "kdig"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed; run scripts/knot-lab/run.sh", bin)
		}
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// newLiveKnot imports a minimal config into a confdb, as host bootstrap does,
// with a loopback TLS listener so knotd loads its credentials. knotd runs as
// the knot user like the packaged service; it drops root's file access.
func newLiveKnot(t *testing.T, uid, gid int) *liveKnot {
	t.Helper()
	dir, err := os.MkdirTemp("", "knot-lab-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	k := &liveKnot{
		dir:     dir,
		socket:  filepath.Join(dir, "run", "knot.sock"),
		confdb:  filepath.Join(dir, "confdb"),
		tlsPort: freeTCPPort(t),
	}
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "run"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "db"), 0o700))
	conf := fmt.Sprintf(`server:
    user: knot:knot
    rundir: "%[1]s/run"
    listen: 127.0.0.1@%[2]d
    listen-tls: 127.0.0.1@%[3]d
database:
    storage: "%[1]s/db"
control:
    listen: "%[4]s"
log:
  - target: stderr
    any: info
`, dir, freeTCPPort(t), k.tlsPort, k.socket)
	confPath := filepath.Join(dir, "knot.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(conf), 0o600))
	out, err := exec.Command("knotc", "-C", k.confdb, "conf-import", confPath).CombinedOutput()
	require.NoError(t, err, "conf-import: %s", out)
	require.NoError(t, filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, uid, gid)
	}))
	t.Cleanup(func() { k.stop(t) })
	k.start(t)
	return k
}

func (k *liveKnot) start(t *testing.T) {
	t.Helper()
	k.log = &syncBuffer{}
	k.cmd = exec.Command("knotd", "-C", k.confdb)
	k.cmd.Stdout = k.log
	k.cmd.Stderr = k.log
	require.NoError(t, k.cmd.Start())
	k.done = make(chan error, 1)
	go func(cmd *exec.Cmd, done chan<- error) { done <- cmd.Wait() }(k.cmd, k.done)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if out, err := k.run(context.Background(), "status"); err == nil && strings.Contains(string(out), "Running") {
			return
		}
		select {
		case err := <-k.done:
			k.cmd = nil
			t.Fatalf("knotd exited: %v\n%s", err, k.log)
		default:
		}
		require.True(t, time.Now().Before(deadline), "knotd did not start:\n%s", k.log)
		time.Sleep(50 * time.Millisecond)
	}
}

func (k *liveKnot) stop(t *testing.T) {
	t.Helper()
	if k.cmd == nil {
		return
	}
	_ = k.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-k.done:
	case <-time.After(10 * time.Second):
		_ = k.cmd.Process.Kill()
		<-k.done
	}
	k.cmd = nil
}

func (k *liveKnot) run(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "knotc", append([]string{"-s", k.socket}, args...)...).CombinedOutput()
}

func (k *liveKnot) certKey(t *testing.T) string {
	t.Helper()
	out, err := k.run(context.Background(), "status", "cert-key")
	require.NoError(t, err, "status cert-key: %s", out)
	return strings.TrimSpace(string(out))
}

// queryTLS asks version.server over TLS, authenticating the server by pin.
func (k *liveKnot) queryTLS(pin string) error {
	out, err := exec.Command("kdig", "@127.0.0.1", "-p", fmt.Sprint(k.tlsPort),
		"+tls", "+tls-pin="+pin, "+timeout=3", "+retry=0", "version.server", "CH", "TXT").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	if !strings.Contains(string(out), "status: NOERROR") {
		return fmt.Errorf("unexpected answer: %s", out)
	}
	return nil
}

type recordingRunner struct {
	mu    sync.Mutex
	knot  *liveKnot
	calls [][]string
}

func (r *recordingRunner) run(ctx context.Context, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string(nil), args...))
	r.mu.Unlock()
	return r.knot.run(ctx, args...)
}

func (r *recordingRunner) sets() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.calls {
		if c[0] == "conf-set" {
			n++
		}
	}
	return n
}

func TestLiveKnotPinMatchesKnotc(t *testing.T) {
	requireKnotBinaries(t)
	ctx := context.Background()
	knotUID, knotGID := knotIDs(t)
	chownToKnot := func(p string) error { return os.Lchown(p, knotUID, knotGID) }
	requireKnotOwned := func(p string) {
		info, err := os.Lstat(p)
		require.NoError(t, err)
		st := info.Sys().(*syscall.Stat_t)
		assert.Equal(t, uint32(knotUID), st.Uid, "%s owner", p)
	}

	pins := map[string]string{}
	knots := map[string]*liveKnot{}
	for _, name := range []string{"a", "b"} {
		k := newLiveKnot(t, knotUID, knotGID)
		knots[name] = k
		keyPath := filepath.Join(k.dir, "phpanel-tls.key")
		runner := &recordingRunner{knot: k}

		pin, created, err := host.EnsureKnotTLSIdentity(ctx, keyPath, runner.run, chownToKnot)
		require.NoError(t, err, "knotd log:\n%s", k.log)
		require.True(t, created)
		requireKnotOwned(keyPath)
		requireKnotOwned(strings.TrimSuffix(keyPath, ".key") + ".crt")
		encoded := base64.StdEncoding.EncodeToString(pin)
		// conf-commit reloads the server, which loads the new credentials.
		assert.Equal(t, encoded, k.certKey(t), "knotd log:\n%s", k.log)
		readPin, err := host.ReadKnotTLSPin(keyPath)
		require.NoError(t, err)
		assert.Equal(t, pin, readPin)

		// A restore made as root is handed back to knot without a new key.
		require.NoError(t, os.Chown(keyPath, 0, 0))
		again, created, err := host.EnsureKnotTLSIdentity(ctx, keyPath, runner.run, chownToKnot)
		require.NoError(t, err)
		assert.False(t, created)
		assert.Equal(t, pin, again)
		assert.Equal(t, 2, runner.sets(), "a configured identity is not set again")
		requireKnotOwned(keyPath)

		for _, repair := range []string{"root restore", "missing certificate", "unsafe certificate mode"} {
			k.stop(t)
			certPath := strings.TrimSuffix(keyPath, ".key") + ".crt"
			switch repair {
			case "root restore":
				require.NoError(t, os.Chown(keyPath, 0, 0))
				require.NoError(t, os.Chown(certPath, 0, 0))
				require.NoError(t, os.Chmod(certPath, 0o600))
			case "missing certificate":
				require.NoError(t, os.Remove(certPath))
			case "unsafe certificate mode":
				require.NoError(t, os.Chmod(certPath, 0o200))
			}
			// Like bootstrap, start only once the credentials are prepared.
			started := false
			run := func(ctx context.Context, args ...string) ([]byte, error) {
				if !started {
					k.start(t)
					started = true
				}
				return runner.run(ctx, args...)
			}
			again, created, err = host.EnsureKnotTLSIdentity(ctx, keyPath, run, chownToKnot)
			require.NoError(t, err, repair)
			assert.False(t, created, repair)
			assert.Equal(t, pin, again, repair)
			assert.Equal(t, encoded, k.certKey(t), "pin changed across restart: %s", repair)
			require.NoError(t, k.queryTLS(encoded), "TLS query after %s", repair)
		}
		pins[name] = encoded
	}
	require.NotEqual(t, pins["a"], pins["b"])
	require.Error(t, knots["a"].queryTLS(pins["b"]), "a wrong pin must fail the TLS handshake")
}
