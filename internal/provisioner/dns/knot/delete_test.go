package knot_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

type deleteExecutor func(context.Context, ...string) (platform.CmdResult, error)

func (f deleteExecutor) Run(ctx context.Context, _ string, args ...string) (platform.CmdResult, error) {
	return f(ctx, args...)
}

func TestZoneLifecycleRejectsUnknownConfiguration(t *testing.T) {
	for _, probe := range []platform.CmdResult{
		{ExitCode: 1, Stderr: "error: connection refused"},
		{ExitCode: 1, Stderr: "error: socket not found"},
		{ExitCode: 1, Stderr: "error: (permission denied)"},
		{ExitCode: -1},
	} {
		for _, action := range []string{"create", "delete"} {
			t.Run(action+"/"+probe.Stderr, func(t *testing.T) {
				var calls []string
				exec := deleteExecutor(func(_ context.Context, args ...string) (platform.CmdResult, error) {
					calls = append(calls, strings.Join(args, " "))
					if args[0] == "conf-read" {
						return probe, nil
					}
					return platform.CmdResult{}, nil
				})
				p := knot.NewProvisioner(exec)
				var err error
				if action == "create" {
					_, err = p.CreateZone(context.Background(), "example.com")
				} else {
					err = p.DeleteZone(context.Background(), "example.com")
				}
				require.ErrorContains(t, err, "conf-read")
				for _, call := range calls {
					assert.NotContains(t, call, "conf-unset")
					assert.NotContains(t, call, "conf-set")
					assert.NotContains(t, call, "zone-purge")
				}
			})
		}
	}
}

func TestDeleteZoneRecognizesMissingConfiguration(t *testing.T) {
	for _, diagnostic := range []string{
		"error: (invalid identifier) zone[example.com]",
		"error: (item not found)",
	} {
		t.Run(diagnostic, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
				if args[0] == "conf-read" {
					return platform.CmdResult{ExitCode: 1, Stdout: diagnostic}, nil
				}
				if args[0] == "conf-unset" {
					return platform.CmdResult{ExitCode: 1, Stdout: "error: (not exists)"}, nil
				}
				return platform.CmdResult{}, nil
			})
			require.NoError(t, knot.NewProvisioner(exec).DeleteZone(context.Background(), "example.com"))
			assert.NotContains(t, strings.Join(knotcCalls(exec.History()), "\n"), "zone-purge")
			assert.NotContains(t, strings.Join(knotcCalls(exec.History()), "\n"), "conf-unset")
		})
	}
}

func TestDeleteZoneThawsAfterInterruptedCommand(t *testing.T) {
	for _, step := range []string{"zone-freeze", "zone-purge"} {
		for _, thawFails := range []bool{false, true} {
			t.Run(step+map[bool]string{false: "/thawed", true: "/thaw-failed"}[thawFails], func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				thawErr := errors.New("thaw failed")
				frozen, removed, thawAttempted := false, false, false
				exec := deleteExecutor(func(cmdCtx context.Context, args ...string) (platform.CmdResult, error) {
					if err := cmdCtx.Err(); err != nil {
						return platform.CmdResult{}, err
					}
					command := strings.Join(args, " ")
					if strings.Contains(command, "zone-freeze") {
						frozen = true // The daemon may act before the client loses its reply.
					}
					if strings.Contains(command, step) {
						cancel()
						return platform.CmdResult{}, context.Canceled
					}
					if strings.Contains(command, "zone-thaw") {
						thawAttempted = true
						deadline, bounded := cmdCtx.Deadline()
						assert.True(t, bounded)
						assert.WithinDuration(t, time.Now(), deadline, 6*time.Second)
						if thawFails {
							return platform.CmdResult{}, thawErr
						}
						frozen = false
					}
					if args[0] == "conf-unset" {
						removed = true
					}
					return platform.CmdResult{}, nil
				})
				err := knot.NewProvisioner(exec).DeleteZone(ctx, "example.com")
				require.ErrorIs(t, err, context.Canceled)
				assert.True(t, thawAttempted)
				assert.Equal(t, thawFails, frozen)
				assert.False(t, removed, "an interrupted purge must remain retryable")
				if thawFails {
					assert.ErrorIs(t, err, thawErr)
				}
			})
		}
	}
}

func TestDeleteZoneWaitsForConfigurationBeforePurging(t *testing.T) {
	for _, cancelWaiting := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "canceled"}[cancelWaiting], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				entered, release := make(chan struct{}), make(chan struct{})
				var deletedCalls []string
				exec := deleteExecutor(func(_ context.Context, args ...string) (platform.CmdResult, error) {
					if args[0] == "conf-unset" && args[1] == "zone[held.test]" {
						close(entered)
						<-release
					}
					if strings.Contains(strings.Join(args, " "), "example.com") {
						deletedCalls = append(deletedCalls, strings.Join(args, " "))
					}
					return platform.CmdResult{}, nil
				})
				p := knot.NewProvisioner(exec)
				first := make(chan error, 1)
				go func() { first <- p.DeleteZone(context.Background(), "held.test") }()
				<-entered
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				second := make(chan error, 1)
				go func() { second <- p.DeleteZone(ctx, "example.com") }()
				synctest.Wait()
				assert.Empty(t, deletedCalls, "probe and purge must share the configuration lock")
				if cancelWaiting {
					cancel()
					require.ErrorIs(t, <-second, context.Canceled)
				}
				close(release)
				require.NoError(t, <-first)
				if !cancelWaiting {
					require.NoError(t, <-second)
					assert.Contains(t, strings.Join(deletedCalls, "\n"), "zone-purge")
				} else {
					assert.Empty(t, deletedCalls)
				}
			})
		})
	}
}
