package knot

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// listenerKnot models the server section of Knot's confdb, the running
// daemon's TCP listeners and its cert-key status.
type listenerKnot struct {
	mu        sync.Mutex
	conf      map[string][]string // server item to values
	txn       map[string][]string
	running   []string // listen-tls the daemon bound at its last start
	certKey   string
	restarts  int
	commitErr bool
	procDir   string
	extra     []string        // other 853 listeners in /proc, as addr@port
	unbound   map[string]bool // listen-tls values a restart fails to bind
}

func newListenerKnot(t *testing.T) *listenerKnot {
	k := &listenerKnot{conf: map[string][]string{"listen": {"192.0.2.1@53", "2001:db8::1@53"}}, certKey: "-", procDir: t.TempDir()}
	k.writeProc(t)
	return k
}

func (k *listenerKnot) run(args []string) (platform.CmdResult, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	ok := platform.CmdResult{Stdout: "OK"}
	switch strings.Join(args[:min(2, len(args))], " ") {
	case "conf-begin":
		k.txn = map[string][]string{}
		for i, v := range k.conf {
			k.txn[i] = slices.Clone(v)
		}
		return ok, nil
	case "conf-commit":
		if k.commitErr {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (commit failed)"}, nil
		}
		k.conf, k.txn = k.txn, nil
		return ok, nil
	case "conf-abort":
		k.txn = nil
		return ok, nil
	case "status cert-key":
		return platform.CmdResult{Stdout: k.certKey + "\n"}, nil
	}
	item := strings.TrimPrefix(args[1], "server.")
	switch args[0] {
	case "conf-read":
		if v := k.conf[item]; len(v) > 0 {
			return platform.CmdResult{Stdout: "server." + item + " = " + strings.Join(v, " ") + "\n"}, nil
		}
		return platform.CmdResult{}, nil
	case "conf-set":
		k.txn[item] = append(k.txn[item], args[2:]...)
		return ok, nil
	case "conf-unset":
		delete(k.txn, item)
		return ok, nil
	}
	return platform.CmdResult{ExitCode: 1, Stdout: "unexpected"}, nil
}

// restart rebinds the configured TLS listeners and loads the key.
func (k *listenerKnot) restart(t *testing.T) func(context.Context) error {
	return func(context.Context) error {
		k.mu.Lock()
		k.restarts++
		k.running = slices.DeleteFunc(slices.Clone(k.conf["listen-tls"]), func(v string) bool { return k.unbound[v] })
		k.certKey = "-"
		if len(k.running) > 0 {
			k.certKey = base64.StdEncoding.EncodeToString(testPin)
		}
		k.mu.Unlock()
		k.writeProc(t)
		return nil
	}
}

// writeProc renders /proc/net/tcp and tcp6 for the running listeners, with
// an unrelated port 53 listener and a connected 853 socket as noise.
func (k *listenerKnot) writeProc(t *testing.T) {
	t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 010200C0:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 1 1\n" +
		"   1: 010200C0:0355 0A0200C0:D431 01 00000000:00000000 00:00000000 00000000   101        0 2 1\n"
	tcp6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	for _, l := range slices.Concat(k.running, k.extra) {
		host, port, _ := strings.Cut(l, "@")
		p, err := strconv.ParseUint(port, 10, 16)
		require.NoError(t, err)
		ap := netip.AddrPortFrom(netip.MustParseAddr(host), uint16(p))
		line := procLine(ap)
		if ap.Addr().Is4() {
			tcp += line
		} else {
			tcp6 += line
		}
	}
	require.NoError(t, os.WriteFile(filepath.Join(k.procDir, "tcp"), []byte(tcp), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(k.procDir, "tcp6"), []byte(tcp6), 0o600))
}

// procLine encodes a LISTEN socket the way the kernel prints it: each
// 32-bit word of the address in host (little-endian) order.
func procLine(ap netip.AddrPort) string {
	b := ap.Addr().AsSlice()
	var hex strings.Builder
	for i := 0; i < len(b); i += 4 {
		for j := 3; j >= 0; j-- {
			hex.WriteString(base16(b[i+j]))
		}
	}
	return "   9: " + hex.String() + ":" + base16(byte(ap.Port()>>8)) + base16(byte(ap.Port())) +
		" 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 3 1\n"
}

func base16(b byte) string {
	const digits = "0123456789ABCDEF"
	return string([]byte{digits[b>>4], digits[b&0xf]})
}

var testPin = func() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i + 7)
	}
	return b
}()

// listenerOwnership is an in-memory ownership store.
type listenerOwnership struct {
	mu  sync.Mutex
	cur dnscluster.OwnedObjects
}

func (o *listenerOwnership) Owned() (dnscluster.OwnedObjects, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.cur, nil
}

func (o *listenerOwnership) SetOwned(v dnscluster.OwnedObjects) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cur = normalizeOwned(v)
	return nil
}

func (o *listenerOwnership) listen() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.cur.Listen
}

func newTestListener(t *testing.T, k *listenerKnot) (*Listener, *listenerOwnership, *[]netip.AddrPort) {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", k.run)
	owned := &listenerOwnership{}
	l := NewListener(NewProvisioner(exec).WithOwnershipStore(owned), k.restart(t), func() ([]byte, error) { return testPin, nil })
	l.procNet = k.procDir
	var dialed []netip.AddrPort
	l.dial = func(_ context.Context, target netip.AddrPort, pins [][]byte) error {
		dialed = append(dialed, target)
		if len(pins) != 1 || string(pins[0]) != string(testPin) {
			return errors.New("wrong pin")
		}
		return nil
	}
	return l, owned, &dialed
}

var (
	local4 = netip.MustParseAddr("192.0.2.1")
	local6 = netip.MustParseAddr("2001:db8::1")
)

func TestEnsureListenerSetsExactlyTheLocalAddresses(t *testing.T) {
	k := newListenerKnot(t)
	l, owned, dialed := newTestListener(t, k)
	ctx := context.Background()

	require.Error(t, l.VerifyListener(ctx, []netip.Addr{local4, local6}), "nothing listens yet")

	changed, err := l.EnsureListener(ctx, []netip.Addr{local6, local4})
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, []string{"192.0.2.1@853", "2001:db8::1@853"}, k.conf["listen-tls"])
	assert.Equal(t, []string{"192.0.2.1@853", "2001:db8::1@853"}, owned.listen(), "the agent records what it set")
	assert.Equal(t, 1, k.restarts)
	require.NoError(t, l.VerifyListener(ctx, []netip.Addr{local4, local6}))
	assert.Equal(t, []netip.AddrPort{netip.AddrPortFrom(local4, 853), netip.AddrPortFrom(local6, 853)}, *dialed)

	changed, err = l.EnsureListener(ctx, []netip.Addr{local4, local6})
	require.NoError(t, err)
	assert.False(t, changed, "an unchanged listener is not restarted")
	assert.Equal(t, 1, k.restarts)

	changed, err = l.EnsureListener(ctx, nil)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Empty(t, k.conf["listen-tls"])
	assert.Empty(t, owned.listen())
	assert.Equal(t, 2, k.restarts)
	require.NoError(t, l.VerifyListener(ctx, nil))
}

func TestEnsureListenerLeavesOperatorValuesAlone(t *testing.T) {
	ctx := context.Background()
	t.Run("refuses to enable next to an operator value", func(t *testing.T) {
		k := newListenerKnot(t)
		l, owned, _ := newTestListener(t, k)
		k.conf["listen-tls"] = []string{"198.51.100.5@853"}
		_, err := l.EnsureListener(ctx, []netip.Addr{local4})
		require.ErrorIs(t, err, dnscluster.ErrOperatorListener)
		assert.ErrorContains(t, err, "198.51.100.5@853")
		assert.Equal(t, []string{"198.51.100.5@853"}, k.conf["listen-tls"], "nothing is removed")
		assert.Zero(t, k.restarts)
		assert.Empty(t, owned.listen())
	})
	t.Run("an operator value added after enrollment blocks too", func(t *testing.T) {
		k := newListenerKnot(t)
		l, _, _ := newTestListener(t, k)
		_, err := l.EnsureListener(ctx, []netip.Addr{local4})
		require.NoError(t, err)
		k.conf["listen-tls"] = append(k.conf["listen-tls"], "192.0.2.1@8853")
		_, err = l.EnsureListener(ctx, []netip.Addr{local4})
		require.ErrorIs(t, err, dnscluster.ErrOperatorListener)
		assert.ErrorContains(t, err, "192.0.2.1@8853")
		assert.Equal(t, []string{"192.0.2.1@853", "192.0.2.1@8853"}, k.conf["listen-tls"])
		assert.Equal(t, 1, k.restarts)
	})
	t.Run("withdrawal removes only the agent's values", func(t *testing.T) {
		k := newListenerKnot(t)
		l, owned, _ := newTestListener(t, k)
		_, err := l.EnsureListener(ctx, []netip.Addr{local4})
		require.NoError(t, err)
		k.conf["listen-tls"] = append(k.conf["listen-tls"], "2001:db8::1@853")
		changed, err := l.EnsureListener(ctx, nil)
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Equal(t, []string{"2001:db8::1@853"}, k.conf["listen-tls"])
		assert.Empty(t, owned.listen())
		assert.Equal(t, 2, k.restarts)
		require.NoError(t, l.VerifyListener(ctx, nil), "the operator's listener on a Knot address is expected")
	})
	t.Run("a failed commit keeps the intent", func(t *testing.T) {
		k := newListenerKnot(t)
		l, owned, _ := newTestListener(t, k)
		k.commitErr = true
		_, err := l.EnsureListener(ctx, []netip.Addr{local4})
		require.Error(t, err)
		assert.Equal(t, []string{"192.0.2.1@853"}, owned.listen(), "a value the commit may have written stays recorded")
		k.commitErr = false
		_, err = l.EnsureListener(ctx, []netip.Addr{local4})
		require.NoError(t, err)
		assert.Equal(t, []string{"192.0.2.1@853"}, owned.listen())
	})
}

func TestEnsureListenerRestartsADaemonThatMissedItsRestart(t *testing.T) {
	k := newListenerKnot(t)
	l, owned, _ := newTestListener(t, k)
	ctx := context.Background()
	// The configuration was committed, then the agent crashed before the
	// restart; the intent recorded before the commit names the value and
	// marks the restart as owed.
	k.conf["listen-tls"] = []string{"192.0.2.1@853"}
	owned.cur.Listen = []string{"192.0.2.1@853"}
	owned.cur.ListenRestart = true
	changed, err := l.EnsureListener(ctx, []netip.Addr{local4})
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, 1, k.restarts)

	assert.False(t, owned.cur.ListenRestart, "the owed restart happened")

	// Withdrawn in confdb, still listening in the daemon.
	k.conf["listen-tls"] = nil
	owned.cur.ListenRestart = true
	changed, err = l.EnsureListener(ctx, nil)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, 2, k.restarts)
	assert.Empty(t, k.running)
}

// Sockets that do not match a committed value never earn another restart:
// knotd restarts once per committed listen-tls value, and a later pass
// reports the mismatch as blocking without touching the daemon.
func TestEnsureListenerRestartsOncePerValue(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		setup func(k *listenerKnot)
		want  string
	}{
		{"another daemon on the wildcard", func(k *listenerKnot) { k.extra = []string{"0.0.0.0@853"} }, "0.0.0.0:853"},
		{"a server.listen address at 853", func(k *listenerKnot) {
			k.conf["listen"] = append(k.conf["listen"], "2001:db8::1@853")
			k.extra = []string{"2001:db8::1@853"}
		}, "[2001:db8::1]:853"},
		{"an address knot cannot bind", func(k *listenerKnot) { k.unbound = map[string]bool{"192.0.2.1@853": true} }, "not listening on 192.0.2.1:853"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newListenerKnot(t)
			tc.setup(k)
			k.writeProc(t)
			l, owned, _ := newTestListener(t, k)
			_, err := l.EnsureListener(ctx, []netip.Addr{local4})
			require.ErrorContains(t, err, tc.want)
			require.ErrorIs(t, err, dnscluster.ErrListenerMismatch, "the first failed restart must report the blocking mismatch")
			assert.Equal(t, 1, k.restarts, "the committed value is restarted for once")
			assert.False(t, owned.cur.ListenRestart)
			for range 3 {
				changed, err := l.EnsureListener(ctx, []netip.Addr{local4})
				require.ErrorIs(t, err, dnscluster.ErrListenerMismatch)
				assert.ErrorContains(t, err, tc.want)
				assert.False(t, changed)
			}
			assert.Equal(t, 1, k.restarts, "retries never restart knotd again")

			// A crash before the restart left nothing owed: the mismatch
			// blocks without a restart either.
			k2 := newListenerKnot(t)
			tc.setup(k2)
			k2.conf["listen-tls"] = []string{"192.0.2.1@853"}
			k2.writeProc(t)
			l2, owned2, _ := newTestListener(t, k2)
			owned2.cur.Listen = []string{"192.0.2.1@853"}
			_, err = l2.EnsureListener(ctx, []netip.Addr{local4})
			require.ErrorIs(t, err, dnscluster.ErrListenerMismatch)
			assert.Zero(t, k2.restarts)
		})
	}
}

func TestEnsureListenerReadFailureIsNotSocketMismatch(t *testing.T) {
	k := newListenerKnot(t)
	l, _, _ := newTestListener(t, k)
	_, err := l.EnsureListener(t.Context(), []netip.Addr{local4})
	require.NoError(t, err)
	exec := platform.NewMockExecutor()
	readErr := errors.New("knot control socket unavailable")
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if slices.Equal(args, []string{"conf-read", "server.listen"}) {
			return platform.CmdResult{}, readErr
		}
		return k.run(args)
	})
	l.p.exec = exec
	_, err = l.EnsureListener(t.Context(), []netip.Addr{local4})
	require.ErrorIs(t, err, readErr)
	assert.NotErrorIs(t, err, dnscluster.ErrListenerMismatch, "an unavailable control socket does not prove a listener mismatch")
	assert.Equal(t, 1, k.restarts)
}

func TestVerifyListenerChecksDaemonAndKey(t *testing.T) {
	ctx := context.Background()
	t.Run("wrong cert-key", func(t *testing.T) {
		k := newListenerKnot(t)
		l, _, _ := newTestListener(t, k)
		_, err := l.EnsureListener(ctx, []netip.Addr{local4})
		require.NoError(t, err)
		k.certKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
		assert.ErrorContains(t, l.VerifyListener(ctx, []netip.Addr{local4}), "cert-key")
	})
	t.Run("no TLS credentials loaded", func(t *testing.T) {
		k := newListenerKnot(t)
		l, _, _ := newTestListener(t, k)
		_, err := l.EnsureListener(ctx, []netip.Addr{local4})
		require.NoError(t, err)
		k.certKey = "-"
		assert.ErrorContains(t, l.VerifyListener(ctx, []netip.Addr{local4}), "cert-key")
	})
	t.Run("missing address", func(t *testing.T) {
		k := newListenerKnot(t)
		l, _, _ := newTestListener(t, k)
		_, err := l.EnsureListener(ctx, []netip.Addr{local4})
		require.NoError(t, err)
		assert.ErrorContains(t, l.VerifyListener(ctx, []netip.Addr{local4, local6}), "2001:db8::1")
	})
	t.Run("stray listener on a Knot address", func(t *testing.T) {
		k := newListenerKnot(t)
		l, _, _ := newTestListener(t, k)
		k.extra = []string{"2001:db8::1@853"}
		_, err := l.EnsureListener(ctx, []netip.Addr{local4})
		require.ErrorContains(t, err, "2001:db8::1", "a restart that leaves the wrong sockets cannot complete")
		assert.ErrorContains(t, l.VerifyListener(ctx, []netip.Addr{local4}), "2001:db8::1")
	})
	t.Run("wildcard listener", func(t *testing.T) {
		k := newListenerKnot(t)
		l, _, _ := newTestListener(t, k)
		k.extra = []string{"0.0.0.0@853"}
		k.writeProc(t)
		assert.ErrorContains(t, l.VerifyListener(ctx, nil), "0.0.0.0")
	})
	t.Run("another daemon's address is not ours", func(t *testing.T) {
		k := newListenerKnot(t)
		l, _, _ := newTestListener(t, k)
		k.extra = []string{"198.51.100.7@853"}
		_, err := l.EnsureListener(ctx, []netip.Addr{local4})
		require.NoError(t, err)
		assert.NoError(t, l.VerifyListener(ctx, []netip.Addr{local4}))
	})
	t.Run("unreadable proc", func(t *testing.T) {
		k := newListenerKnot(t)
		l, _, _ := newTestListener(t, k)
		_, err := l.EnsureListener(ctx, []netip.Addr{local4})
		require.NoError(t, err)
		l.procNet = filepath.Join(t.TempDir(), "missing")
		_, err = l.EnsureListener(ctx, []netip.Addr{local4})
		assert.Error(t, err, "an unchanged listener whose sockets cannot be read is not assumed fine")
		assert.Equal(t, 1, k.restarts, "nor restarted blindly")
		assert.Error(t, l.VerifyListener(ctx, []netip.Addr{local4}))
	})
}

func TestEnsureListenerFailedCommitDoesNotRestart(t *testing.T) {
	k := newListenerKnot(t)
	l, _, _ := newTestListener(t, k)
	k.commitErr = true
	_, err := l.EnsureListener(context.Background(), []netip.Addr{local4})
	require.Error(t, err)
	assert.Zero(t, k.restarts)
	assert.Empty(t, k.conf["listen-tls"])
}

func TestListenerRetriesRemovalOnDedicatedTransferAddress(t *testing.T) {
	for _, next := range [][]netip.Addr{nil, {local4}} {
		t.Run(fmt.Sprint(next), func(t *testing.T) {
			k := newListenerKnot(t)
			l, owned, _ := newTestListener(t, k)
			ctx := context.Background()
			old := netip.MustParseAddr("198.51.100.8") // absent from server.listen
			_, err := l.EnsureListener(ctx, []netip.Addr{old})
			require.NoError(t, err)
			l.restart = func(context.Context) error { return errors.New("restart failed") }
			_, err = l.EnsureListener(ctx, next)
			require.ErrorContains(t, err, "restart failed")
			assert.Contains(t, owned.listen(), old.String()+"@853", "retain the running listener until restart succeeds")

			// A fresh listener instance must recover using durable ownership.
			l = NewListener(l.p, k.restart(t), func() ([]byte, error) { return testPin, nil })
			l.procNet = k.procDir
			changed, err := l.EnsureListener(ctx, next)
			require.NoError(t, err)
			assert.True(t, changed)
			assert.ElementsMatch(t, listenValues(next), k.running)
			assert.ElementsMatch(t, listenValues(next), owned.listen())
		})
	}
}
