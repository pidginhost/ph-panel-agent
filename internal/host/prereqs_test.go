package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestEnsureCronRunning(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rhel       bool
		system     string
		failAction string
		execErr    error
		cancel     bool
		wantCalls  []string
	}{
		{name: "debian starts and enables", wantCalls: []string{"enable cron", "start cron"}},
		{name: "rhel starts and enables crond", rhel: true, wantCalls: []string{"enable crond", "start crond"}},
		{name: "system disabled", system: " NoNe "},
		{name: "enable failure", failAction: "enable", wantCalls: []string{"enable cron"}},
		{name: "start failure", failAction: "start", wantCalls: []string{"enable cron", "start cron"}},
		{name: "execution error", failAction: "start", execErr: errors.New("systemctl unavailable"), wantCalls: []string{"enable cron", "start cron"}},
		{name: "cancellation after enable", cancel: true, wantCalls: []string{"enable cron"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			exec := platform.NewMockExecutor()
			var calls []string
			exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
				calls = append(calls, strings.Join(args, " "))
				if tc.cancel {
					cancel()
				}
				if args[0] == tc.failAction {
					return platform.CmdResult{ExitCode: 1, Stderr: "unit failed"}, tc.execErr
				}
				return platform.CmdResult{}, nil
			})
			var plat platform.Platform = platform.NewDebianProvider("debian", "13", exec)
			if tc.rhel {
				plat = platform.NewRHELProvider("almalinux", "10", exec)
			}
			cfg := &config.Config{}
			cfg.Provisioners.System = tc.system
			err := ensureCronRunning(ctx, plat, cfg)
			switch {
			case tc.cancel:
				require.ErrorIs(t, err, context.Canceled)
			case tc.execErr != nil:
				require.ErrorIs(t, err, tc.execErr)
			case tc.failAction != "":
				require.ErrorContains(t, err, tc.failAction+" cron")
			default:
				require.NoError(t, err)
			}
			assert.Equal(t, tc.wantCalls, calls)
		})
	}
	assert.NoError(t, ensureCronRunning(context.Background(), nil, &config.Config{}))
}

// registerAptInstall makes every package in known installable through the
// real Debian provider: none installed, all with a candidate.
func registerAptInstall(exec *platform.MockExecutor, known ...string) {
	var policy strings.Builder
	for _, pkg := range known {
		policy.WriteString(pkg + ":\n  Installed: (none)\n  Candidate: 1\n")
	}
	exec.Register("dpkg-query", platform.CmdResult{ExitCode: 1}, nil)
	exec.Register("apt-cache", platform.CmdResult{Stdout: policy.String()}, nil)
	exec.Register("apt-get", platform.CmdResult{}, nil)
}

func aptInstallArgs(exec *platform.MockExecutor) []string {
	var args []string
	for _, rec := range exec.History() {
		if rec.Command == "apt-get" && len(rec.Args) > 0 && rec.Args[0] == "install" {
			args = append(args, rec.Args...)
		}
	}
	return args
}

func TestEnsureRepoToolsInstallsKeyFetchTools(t *testing.T) {
	exec := platform.NewMockExecutor()
	registerAptInstall(exec, "ca-certificates", "curl", "gnupg")

	require.NoError(t, ensureRepoTools(context.Background(), platform.NewDebianProvider("debian", "13", exec)))

	args := aptInstallArgs(exec)
	for _, pkg := range []string{"ca-certificates", "curl", "gnupg"} {
		assert.Contains(t, args, pkg)
	}
}

func TestEnsureRepoToolsSkipsRHEL(t *testing.T) {
	exec := platform.NewMockExecutor()
	require.NoError(t, ensureRepoTools(context.Background(), platform.NewRHELProvider("almalinux", "10", exec)))
	assert.Empty(t, exec.History())
}

func TestEnsureQuotaFormatModule(t *testing.T) {
	release := filepath.Join(t.TempDir(), "osrelease")
	require.NoError(t, os.WriteFile(release, []byte("6.8.0-146-generic\n"), 0o600))
	old := kernelReleasePath
	kernelReleasePath = release
	t.Cleanup(func() { kernelReleasePath = old })

	for _, tc := range []struct {
		name        string
		plat        func(platform.Executor) platform.Platform
		loads       []error
		wantErr     bool
		wantInstall bool
	}{
		{
			name:  "module already loadable",
			plat:  func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("ubuntu", "24.04", e) },
			loads: []error{nil},
		},
		{
			name:        "ubuntu virtual kernel installs modules-extra",
			plat:        func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("ubuntu", "24.04", e) },
			loads:       []error{errors.New("exit status 1"), nil},
			wantInstall: true,
		},
		{
			name:        "still missing after install",
			plat:        func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("ubuntu", "24.04", e) },
			loads:       []error{errors.New("exit status 1"), errors.New("exit status 1")},
			wantErr:     true,
			wantInstall: true,
		},
		{
			name:    "debian reports the failure without guessing a package",
			plat:    func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("debian", "13", e) },
			loads:   []error{errors.New("exit status 1")},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			registerAptInstall(exec, "linux-modules-extra-6.8.0-146-generic")
			calls := 0
			restore := stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
				require.Equal(t, "modprobe", name)
				require.Equal(t, []string{"quota_v2"}, args)
				err := tc.loads[calls]
				calls++
				if err != nil {
					return []byte("modprobe: FATAL: Module quota_v2 not found"), err
				}
				return nil, nil
			})
			t.Cleanup(restore)

			err := ensureQuotaFormatModule(context.Background(), tc.plat(exec))
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "modprobe quota_v2")
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, len(tc.loads), calls)
			if tc.wantInstall {
				assert.Contains(t, aptInstallArgs(exec), "linux-modules-extra-6.8.0-146-generic")
			} else {
				assert.Empty(t, aptInstallArgs(exec))
			}
		})
	}
}
