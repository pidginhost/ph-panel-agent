package host

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/config"
)

const knotLimitsBody = "[Service]\nRestart=on-abnormal\nRestartSec=5\nMemoryMax=1G\nCPUQuota=100%\n"

// limitsLab is a running knotd's confdb and a unit directory. It answers
// knotc as 3.4 does, or as 3.3 does with noTimeLimit set, and logs every
// command that changes something.
type limitsLab struct {
	unitDir     string
	items       map[string]string // "section[id].item" to value, "section[id]" for a section
	txn         map[string]string
	noTimeLimit bool
	events      []string
	fail        map[string]error // by conf command or systemctl verb
}

func newLimitsLab(t *testing.T) *limitsLab {
	t.Helper()
	return &limitsLab{unitDir: t.TempDir(), items: map[string]string{}, fail: map[string]error{}}
}

func (l *limitsLab) knotc(_ context.Context, args ...string) ([]byte, error) {
	refuse := func(reason string) ([]byte, error) {
		return []byte("error: (" + reason + ") " + strings.Join(args[1:], " ") + "\n"), errors.New("exit status 1")
	}
	if args[0] != "conf-read" {
		l.events = append(l.events, strings.Join(args, " "))
	}
	if err := l.fail[args[0]]; err != nil {
		return refuse(err.Error())
	}
	switch args[0] {
	case "conf-read", "conf-set":
		section, item, _ := strings.Cut(args[1], "].")
		if item != "" {
			section += "]"
		}
		if l.noTimeLimit && item == "time-rate-limit" {
			return refuse("invalid item")
		}
		current := l.items
		if args[0] == "conf-set" {
			current = l.txn
		}
		_, known := current[section]
		switch {
		case item == "" && args[0] == "conf-set":
			if known {
				return refuse("duplicate identifier")
			}
			current[section] = ""
		case !known:
			return refuse("invalid identifier")
		case args[0] == "conf-set":
			current[args[1]] = args[2]
		case current[args[1]] != "":
			return []byte(args[1] + " = " + current[args[1]] + "\n"), nil
		default:
			return nil, nil
		}
	case "conf-begin":
		l.txn = maps.Clone(l.items)
	case "conf-commit":
		l.items, l.txn = l.txn, nil
	case "conf-abort":
		l.txn = nil
	}
	return []byte("OK\n"), nil
}

func (l *limitsLab) systemctl(_ context.Context, args ...string) error {
	l.events = append(l.events, "systemctl "+strings.Join(args, " "))
	return l.fail[args[0]]
}

// ensure runs one pass and returns what it changed.
func (l *limitsLab) ensure(t *testing.T) ([]string, error) {
	t.Helper()
	l.events = nil
	err := ensureKnotLimits(t.Context(), l.unitDir, l.knotc, l.systemctl)
	assert.Nil(t, l.txn, "no confdb transaction stays open")
	return l.events, err
}

func (l *limitsLab) dropIn() string {
	return filepath.Join(l.unitDir, "knot.service.d", "50-phpanel-static.conf")
}

func (l *limitsLab) assertDropIn(t *testing.T) {
	t.Helper()
	got, err := os.ReadFile(l.dropIn())
	require.NoError(t, err)
	assert.Equal(t, knotLimitsBody, string(got))
}

var restartEvents = []string{"systemctl daemon-reload", "systemctl try-restart knot"}

func TestKnotLimitsFirstRun(t *testing.T) {
	l := newLimitsLab(t)
	events, err := l.ensure(t)
	require.NoError(t, err)
	assert.Equal(t, append([]string{
		"conf-begin",
		"conf-set mod-rrl[static]",
		"conf-set mod-rrl[static].rate-limit 200",
		"conf-set mod-rrl[static].time-rate-limit 0",
		"conf-set template[default]",
		"conf-set template[default].global-module mod-rrl/static",
		"conf-commit",
	}, restartEvents...), events)
	l.assertDropIn(t)
}

func TestKnotLimitsSecondRun(t *testing.T) {
	for name, noTimeLimit := range map[string]bool{"Knot 3.4": false, "Knot 3.3": true} {
		t.Run(name, func(t *testing.T) {
			l := newLimitsLab(t)
			l.noTimeLimit = noTimeLimit
			_, err := l.ensure(t)
			require.NoError(t, err)
			events, err := l.ensure(t)
			require.NoError(t, err)
			assert.Empty(t, events)
		})
	}
}

// Knot 3.3 has no time limit: the rest is committed and nothing tries to
// write the item.
func TestKnotLimitsWithoutTimeItem(t *testing.T) {
	l := newLimitsLab(t)
	l.noTimeLimit = true
	l.items["template[default]"] = ""
	events, err := l.ensure(t)
	require.NoError(t, err)
	assert.Equal(t, append([]string{
		"conf-begin",
		"conf-set mod-rrl[static]",
		"conf-set mod-rrl[static].rate-limit 200",
		"conf-set template[default].global-module mod-rrl/static",
		"conf-commit",
	}, restartEvents...), events)
}

func TestKnotLimitsKeepOperatorValues(t *testing.T) {
	set := map[string]string{
		"mod-rrl[static]":                 "",
		"mod-rrl[static].rate-limit":      "500",
		"mod-rrl[static].time-rate-limit": "1000",
		"template[default]":               "",
		"template[default].global-module": "mod-cookies/op",
	}
	l := newLimitsLab(t)
	l.items = maps.Clone(set)
	events, err := l.ensure(t)
	require.NoError(t, err)
	assert.Equal(t, restartEvents, events, "no confdb transaction")
	assert.Equal(t, set, l.items)

	// Only what is missing is set.
	l = newLimitsLab(t)
	l.items = map[string]string{"mod-rrl[static]": "", "mod-rrl[static].rate-limit": "500", "template[default]": ""}
	events, err = l.ensure(t)
	require.NoError(t, err)
	assert.Equal(t, append([]string{
		"conf-begin",
		"conf-set mod-rrl[static].time-rate-limit 0",
		"conf-set template[default].global-module mod-rrl/static",
		"conf-commit",
	}, restartEvents...), events)
}

// An operator's global module is kept. Without ours among them the node
// answers without our rate limit, which the log must say.
func TestKnotLimitsWarnsWithoutRateLimitModule(t *testing.T) {
	for value, warns := range map[string]bool{
		"mod-cookies/op":                true,
		"mod-cookies/op mod-stats/op":   true,
		"mod-rrl/static":                false,
		"mod-cookies/op mod-rrl/static": false,
		"":                              false, // ours is about to be set
	} {
		t.Run(value, func(t *testing.T) {
			logs := captureLogs(t)
			l := newLimitsLab(t)
			l.items = map[string]string{"template[default]": "", "template[default].global-module": value}
			_, err := l.ensure(t)
			require.NoError(t, err)
			if warns {
				assert.Contains(t, logs.String(), "not rate limited")
				assert.Contains(t, logs.String(), value)
			} else {
				assert.NotContains(t, logs.String(), "not rate limited")
			}
		})
	}
}

// A confdb failure must not cost the node its systemd limits.
func TestKnotLimitsFailedTransaction(t *testing.T) {
	for _, step := range []string{"conf-set", "conf-commit"} {
		t.Run(step, func(t *testing.T) {
			l := newLimitsLab(t)
			l.fail[step] = errors.New("refused")
			events, err := l.ensure(t)
			require.ErrorContains(t, err, "rate limit")
			assert.Contains(t, events, "conf-abort")
			assert.Empty(t, l.items)
			assert.Equal(t, restartEvents, events[len(events)-2:])
			l.assertDropIn(t)
		})
	}
	t.Run("unreadable configuration", func(t *testing.T) {
		l := newLimitsLab(t)
		l.fail["conf-read"] = errors.New("failed to connect to socket")
		events, err := l.ensure(t)
		require.ErrorContains(t, err, "failed to connect to socket")
		assert.Equal(t, restartEvents, events)
		l.assertDropIn(t)
	})
}

func TestKnotLimitsRetriesFailedRestart(t *testing.T) {
	for _, verb := range []string{"daemon-reload", "try-restart"} {
		t.Run(verb, func(t *testing.T) {
			l := newLimitsLab(t)
			l.fail[verb] = errors.New("exit status 1")
			_, err := l.ensure(t)
			require.ErrorContains(t, err, verb)

			delete(l.fail, verb)
			events, err := l.ensure(t)
			require.NoError(t, err)
			assert.Equal(t, restartEvents, events, "the next start retries")

			events, err = l.ensure(t)
			require.NoError(t, err)
			assert.Empty(t, events)
		})
	}
}

// A drop-in an older agent or a hand edit left is rewritten and loaded; the
// operator's own drop-in, which systemd orders after ours, stays.
func TestKnotLimitsChangedDropIn(t *testing.T) {
	l := newLimitsLab(t)
	_, err := l.ensure(t)
	require.NoError(t, err)
	override := filepath.Join(filepath.Dir(l.dropIn()), "override.conf")
	require.NoError(t, os.WriteFile(override, []byte("[Service]\nMemoryMax=2G\n"), 0o644))
	require.NoError(t, os.WriteFile(l.dropIn(), []byte("[Service]\nMemoryMax=512M\n"), 0o644))

	events, err := l.ensure(t)
	require.NoError(t, err)
	assert.Equal(t, restartEvents, events)
	l.assertDropIn(t)
	got, err := os.ReadFile(override)
	require.NoError(t, err)
	assert.Equal(t, "[Service]\nMemoryMax=2G\n", string(got))
}

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

func TestBootstrapKnotLimitsFailureIsOnlyAWarning(t *testing.T) {
	logs := captureLogs(t)
	dir := t.TempDir()
	cfg := nodeConfig("static")
	cfg.Provisioners.DNS = "knot"
	cfg.Tenants.SocketDir = filepath.Join(dir, "run")

	// recordBootstrap requires Bootstrap to succeed.
	calls := recordBootstrap(t, cfg, nodeRuntimeDefs(t, "static"), func() {
		bootstrapSteps.knotLimits = func(context.Context, string, knotCommandRunner,
			func(context.Context, ...string) error,
		) error {
			return errors.New("knotc refused")
		}
	})

	assert.Contains(t, logs.String(), "level=WARN")
	assert.Contains(t, logs.String(), "knotc refused")
	assert.Contains(t, calls, "systemctl start nginx", "the later steps still run")
}

func TestBootstrapLimitsKnotOnStaticDNSNodes(t *testing.T) {
	staticDNS := nodeConfig("static")
	staticDNS.Provisioners.DNS = "knot"
	for _, tc := range []struct {
		name  string
		cfg   *config.Config
		kind  string
		limit bool
	}{
		{"static with DNS", staticDNS, "static", true},
		{"static without DNS", nodeConfig("static"), "static", false},
		{"hosting", nodeConfig("hosting"), "hosting", false},
		{"DNS-only", nodeConfig("DNS-only"), "DNS-only", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.cfg.Tenants.SocketDir = filepath.Join(dir, "run")
			tc.cfg.Runtimes.DefinitionsDir = filepath.Join(dir, "runtimes")
			tc.cfg.Runtimes.NsjailProfilesDir = filepath.Join(dir, "nsjail")
			calls := recordBootstrap(t, tc.cfg, nodeRuntimeDefs(t, tc.kind))
			at := slices.Index(calls, "knot limits /etc/systemd/system")
			if !tc.limit {
				assert.Equal(t, -1, at, "%v", calls)
				return
			}
			require.Positive(t, at, "%v", calls)
			assert.Equal(t, "knot", calls[at-1], "right after Knot is configured")
		})
	}
}
