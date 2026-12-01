package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dnstemplate"
)

// knotBootstrapLab is a converged Knot host in a temporary tree: confdb mode,
// an active listener and the default template, with knotd running on confdb.
type knotBootstrapLab struct {
	host    knotHost
	conf    *fakeKnotConf
	mu      sync.Mutex
	units   [][]string
	args    []string // running knotd argv; nil when knotd is not running
	argsErr error
}

func newKnotBootstrapLab(t *testing.T) *knotBootstrapLab {
	t.Helper()
	dir := t.TempDir()
	l := &knotBootstrapLab{conf: newFakeKnotConf()}
	l.host = knotHost{
		configPath:   filepath.Join(dir, "knot.conf"),
		defaultsPath: filepath.Join(dir, "default-knot"),
		confdbPath:   filepath.Join(dir, "confdb"),
		listenAddrs:  func() ([]string, error) { return []string{"192.0.2.10"}, nil },
		owner:        func() (int, int, error) { return os.Getuid(), os.Getgid(), nil },
		knotc: func(ctx context.Context, args ...string) ([]byte, error) {
			if args[0] == "conf-import" {
				// knotc creates the database the import fills.
				if err := os.Mkdir(filepath.Join(dir, "confdb"), 0o755); err != nil {
					return nil, err
				}
			}
			return l.conf.run(ctx, args...)
		},
		systemctl: func(_ context.Context, args ...string) error {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.units = append(l.units, slices.Clone(args))
			return nil
		},
		daemonArgs: func(context.Context) ([]string, error) {
			l.mu.Lock()
			defer l.mu.Unlock()
			return l.args, l.argsErr
		},
	}
	require.NoError(t, os.WriteFile(l.host.configPath, []byte("server:\n    listen: [ 192.0.2.10@53 ]\n"), 0o644))
	require.NoError(t, os.WriteFile(l.host.defaultsPath, []byte(`KNOTD_ARGS="-C `+l.host.confdbPath+`"`+"\n"), 0o644))
	require.NoError(t, os.Mkdir(l.host.confdbPath, 0o700))
	l.conf.items["server.listen"] = "192.0.2.10@53"
	for _, s := range dnstemplate.Common {
		l.conf.items["template[default]."+s.Item] = s.Value
	}
	l.args = []string{"/usr/sbin/knotd", "-C", l.host.confdbPath}
	return l
}

// bootstrap runs one Knot bootstrap and returns the systemctl calls it made.
func (l *knotBootstrapLab) bootstrap(t *testing.T, identityChanged bool) [][]string {
	t.Helper()
	l.mu.Lock()
	l.units = nil
	l.mu.Unlock()
	require.NoError(t, l.host.ensureConfdbMode(context.Background(), identityChanged))
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.units
}

func restarts(units [][]string) int {
	n := 0
	for _, u := range units {
		if u[0] == "restart" {
			n++
		}
	}
	return n
}

// An agent start on a converged node must not cut transfers or race the
// cluster resume: knotd keeps running.
func TestKnotBootstrapUnchangedDoesNotRestart(t *testing.T) {
	l := newKnotBootstrapLab(t)
	for range 2 {
		assert.Equal(t, [][]string{{"start", "knot"}}, l.bootstrap(t, false))
	}
	assert.Zero(t, l.conf.commands("conf-begin"), "nothing to change in confdb")
}

// A knot.conf repair alone needs no restart once knotd runs on confdb: the
// daemon does not read the text file.
func TestKnotBootstrapTextConfigChangeDoesNotRestart(t *testing.T) {
	l := newKnotBootstrapLab(t)
	require.NoError(t, os.WriteFile(l.host.configPath, []byte("server:\n#    listen: 0.0.0.0@53\n"), 0o644))
	assert.Equal(t, [][]string{{"start", "knot"}}, l.bootstrap(t, false))
	patched, err := os.ReadFile(l.host.configPath)
	require.NoError(t, err)
	assert.Contains(t, string(patched), "listen: [ 192.0.2.10@53 ]")
}

func TestKnotBootstrapRestartsOnceForEachChange(t *testing.T) {
	for _, tc := range []struct {
		name     string
		identity bool
		prepare  func(t *testing.T, l *knotBootstrapLab)
		want     [][]string
	}{
		{
			name: "KNOTD_ARGS switched to confdb",
			prepare: func(t *testing.T, l *knotBootstrapLab) {
				require.NoError(t, os.WriteFile(l.host.defaultsPath, []byte("KNOTD_ARGS=\"\"\n"), 0o644))
			},
			want: [][]string{{"restart", "knot"}},
		},
		{
			name: "confdb freshly imported",
			prepare: func(t *testing.T, l *knotBootstrapLab) {
				require.NoError(t, os.Remove(l.host.confdbPath))
			},
			want: [][]string{{"stop", "knot"}, {"restart", "knot"}},
		},
		{
			name: "confdb access repaired",
			prepare: func(t *testing.T, l *knotBootstrapLab) {
				require.NoError(t, os.Chmod(l.host.confdbPath, 0o755))
			},
			want: [][]string{{"restart", "knot"}},
		},
		{
			name:     "transfer identity files changed",
			identity: true,
			want:     [][]string{{"restart", "knot"}},
		},
		{
			name: "running knotd is not on confdb",
			prepare: func(_ *testing.T, l *knotBootstrapLab) {
				// An earlier start wrote KNOTD_ARGS and stopped before the restart.
				l.args = []string{"/usr/sbin/knotd"}
			},
			want: [][]string{{"restart", "knot"}},
		},
		{
			name: "running knotd cannot be inspected",
			prepare: func(_ *testing.T, l *knotBootstrapLab) {
				l.argsErr = errors.New("systemctl show: exit status 1")
			},
			want: [][]string{{"restart", "knot"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newKnotBootstrapLab(t)
			if tc.prepare != nil {
				tc.prepare(t, l)
			}
			assert.Equal(t, tc.want, l.bootstrap(t, tc.identity))
			assert.Equal(t, 1, restarts(tc.want))

			l.args, l.argsErr = []string{"/usr/sbin/knotd", "-C", l.host.confdbPath}, nil
			assert.Equal(t, [][]string{{"start", "knot"}}, l.bootstrap(t, false), "the next start changes nothing")
		})
	}
}

// A stopped knotd is started, not left down, and without a restart.
func TestKnotBootstrapStartsInactiveKnot(t *testing.T) {
	l := newKnotBootstrapLab(t)
	l.args = nil
	assert.Equal(t, [][]string{{"start", "knot"}}, l.bootstrap(t, false))
}

// The listener repair still restarts: a dynamic server.listen change only
// takes effect then.
func TestKnotBootstrapListenRepairRestarts(t *testing.T) {
	l := newKnotBootstrapLab(t)
	delete(l.conf.items, "server.listen")
	assert.Equal(t, [][]string{{"start", "knot"}, {"restart", "knot"}}, l.bootstrap(t, false))
}

func TestKnotBootstrapStartFailure(t *testing.T) {
	l := newKnotBootstrapLab(t)
	l.host.systemctl = func(context.Context, ...string) error { return errors.New("exit status 1") }
	err := l.host.ensureConfdbMode(context.Background(), false)
	require.ErrorContains(t, err, "systemctl start knot")
	assert.Empty(t, l.conf.calls, "no confdb change against a daemon that did not start")
}

func TestKnotBootstrapRetriesListenerRestart(t *testing.T) {
	for _, failure := range []string{"restart", "commit reply"} {
		t.Run(failure, func(t *testing.T) {
			l := newKnotBootstrapLab(t)
			delete(l.conf.items, "server.listen")
			systemctl, knotc := l.host.systemctl, l.host.knotc
			l.host.systemctl = func(ctx context.Context, args ...string) error {
				if failure == "restart" && args[0] == "restart" {
					return errors.New("restart interrupted")
				}
				return systemctl(ctx, args...)
			}
			l.host.knotc = func(ctx context.Context, args ...string) ([]byte, error) {
				out, err := knotc(ctx, args...)
				if failure == "commit reply" && args[0] == "conf-commit" && err == nil {
					return nil, errors.New("reply lost after commit")
				}
				return out, err
			}
			require.Error(t, l.host.ensureConfdbMode(t.Context(), false))
			require.Equal(t, "192.0.2.10@53", l.conf.items["server.listen"])
			l.host.systemctl, l.host.knotc = systemctl, knotc
			assert.Equal(t, [][]string{{"restart", "knot"}}, l.bootstrap(t, false), "committed listeners still need activation")
			assert.Equal(t, [][]string{{"start", "knot"}}, l.bootstrap(t, false))
		})
	}
}

func TestKnotBootstrapRequiresListenerRestartRecord(t *testing.T) {
	l := newKnotBootstrapLab(t)
	delete(l.conf.items, "server.listen")
	// An unusable record must stop publication, not lose the restart intent.
	marker := l.host.confdbPath + ".listen-restart-pending"
	knotc := l.host.knotc
	l.host.knotc = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "conf-begin" {
			require.NoError(t, os.Mkdir(marker, 0o700))
		}
		return knotc(ctx, args...)
	}
	err := l.host.ensureConfdbMode(t.Context(), false)
	require.ErrorContains(t, err, "record pending Knot restart")
	assert.Empty(t, l.conf.items["server.listen"])
}

func TestKnotdUsesConfdb(t *testing.T) {
	const confdb = "/var/lib/knot/confdb"
	assert.True(t, knotdUsesConfdb([]string{"/usr/sbin/knotd", "-C", confdb}, confdb))
	assert.True(t, knotdUsesConfdb([]string{"/usr/sbin/knotd", "--confdb=" + confdb}, confdb))
	assert.False(t, knotdUsesConfdb([]string{"/usr/sbin/knotd"}, confdb))
	assert.False(t, knotdUsesConfdb([]string{"/usr/sbin/knotd", "-C", confdb + "-old"}, confdb))
}
