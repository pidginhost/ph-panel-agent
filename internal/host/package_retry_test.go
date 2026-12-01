package host

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

type scriptedInstaller struct {
	results []error
	calls   int
	onCall  func()
}

func (s *scriptedInstaller) InstallPackages(context.Context, ...string) error {
	s.calls++
	if s.onCall != nil {
		s.onCall()
	}
	if s.calls > len(s.results) {
		return nil
	}
	return s.results[s.calls-1]
}

func withPackageRetryDelays(t *testing.T, delays ...time.Duration) {
	t.Helper()
	old := hostPackageRetryDelays
	hostPackageRetryDelays = delays
	t.Cleanup(func() { hostPackageRetryDelays = old })
}

func TestInstallHostPackagesRetries(t *testing.T) {
	failedRun := fmt.Errorf("apt-get install: %w: exit 100", platform.ErrPackageInstall)
	unavailable := errors.New("packages not available from any configured source: php8.1-fpm")
	for _, tc := range []struct {
		name      string
		results   []error
		wantCalls int
		wantErr   error
	}{
		{"succeeds first time", nil, 1, nil},
		{"failed run then success", []error{failedRun}, 2, nil},
		{"unavailable packages are final", []error{unavailable, nil}, 1, unavailable},
		{"failed run plus unavailable package", []error{errors.Join(failedRun, unavailable), unavailable}, 2, unavailable},
		{"gives up after the last delay", []error{failedRun, failedRun, failedRun, nil}, 3, platform.ErrPackageInstall},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withPackageRetryDelays(t, time.Millisecond, time.Millisecond)
			inst := &scriptedInstaller{results: tc.results}
			err := installHostPackages(context.Background(), inst, []string{"knot", "php8.1-fpm"})
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
			assert.Equal(t, tc.wantCalls, inst.calls)
		})
	}
}

func TestInstallHostPackagesStopsWaitingOnCancel(t *testing.T) {
	withPackageRetryDelays(t, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inst := &scriptedInstaller{
		results: []error{fmt.Errorf("apt-get install: %w", platform.ErrPackageInstall)},
		onCall:  cancel,
	}

	done := make(chan error, 1)
	go func() { done <- installHostPackages(ctx, inst, []string{"knot"}) }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, platform.ErrPackageInstall)
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(10 * time.Second):
		t.Fatal("a stop request must end the wait between attempts")
	}
	assert.Equal(t, 1, inst.calls)
}

func TestInstallHostPackagesCancellationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cancelAt int
		result   error
	}{
		{"before first attempt", 0, nil},
		{"after successful attempt", 1, nil},
		{"after final failed attempt", 3, platform.ErrPackageInstall},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				inst := &scriptedInstaller{results: []error{platform.ErrPackageInstall, platform.ErrPackageInstall, tc.result}}
				inst.onCall = func() {
					if inst.calls == tc.cancelAt {
						cancel()
						inst.results[inst.calls-1] = tc.result
					}
				}
				if tc.cancelAt == 0 {
					cancel()
				}
				err := installHostPackages(ctx, inst, []string{"knot"})
				assert.ErrorIs(t, err, context.Canceled)
				assert.Equal(t, tc.cancelAt, inst.calls)
				if tc.result != nil {
					assert.ErrorIs(t, err, tc.result)
				}
			})
		})
	}
}

func TestInstallHostPackagesCancelDuringWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		inst := &scriptedInstaller{results: []error{platform.ErrPackageInstall}}
		done := make(chan error, 1)
		go func() { done <- installHostPackages(ctx, inst, []string{"knot"}) }()
		synctest.Wait()
		assert.Equal(t, 1, inst.calls)
		cancel()
		err := <-done
		assert.ErrorIs(t, err, context.Canceled)
		assert.ErrorIs(t, err, platform.ErrPackageInstall)
		assert.Equal(t, 1, inst.calls)
	})
}

func TestInstallHostPackagesWithDebianProvider(t *testing.T) {
	for _, tc := range []struct {
		name     string
		packages []string
		failures int
		attempts []time.Duration
	}{
		{"unavailable only", []string{"missing-runtime"}, 0, nil},
		{"mixed packages recover", []string{"nginx", "missing-runtime"}, 2, []time.Duration{0, 30 * time.Second, 150 * time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				exec := platform.NewMockExecutor()
				exec.Register("dpkg-query", platform.CmdResult{ExitCode: 1}, nil)
				exec.Register("apt-cache", platform.CmdResult{Stdout: "nginx:\n  Candidate: 1\n"}, nil)
				start := time.Now()
				var attempts []time.Duration
				exec.RegisterFunc("apt-get", func(args []string) (platform.CmdResult, error) {
					assert.Equal(t, []string{"install", "-y", "-o", "Acquire::Retries=3", "nginx"}, args)
					attempts = append(attempts, time.Since(start))
					if len(attempts) <= tc.failures {
						return platform.CmdResult{ExitCode: 100, Stderr: "OpenSSL error: unexpected eof while reading"}, nil
					}
					return platform.CmdResult{}, nil
				})
				plat := platform.NewDebianProvider("ubuntu", "26.04", exec)
				err := installHostPackages(context.Background(), plat, tc.packages)
				require.ErrorContains(t, err, "missing-runtime")
				assert.NotErrorIs(t, err, platform.ErrPackageInstall)
				assert.Equal(t, tc.attempts, attempts)
			})
		})
	}
}
