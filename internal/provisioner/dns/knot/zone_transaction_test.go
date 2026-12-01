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

	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

// A failed mutation or commit leaves the daemon transaction open. Subsequent
// configuration writes must not see it after the caller releases its gate.
type zoneFailureExecutor struct {
	active      bool
	legacySOA   bool
	fail        string
	failErr     error
	abortErr    error
	cancel      context.CancelFunc
	aborts      int
	duringAbort func(context.Context)
}

func (e *zoneFailureExecutor) Run(ctx context.Context, _ string, args ...string) (platform.CmdResult, error) {
	if err := ctx.Err(); err != nil {
		return platform.CmdResult{}, err
	}
	if args[0] == e.fail {
		e.fail = ""
		if e.cancel != nil {
			e.cancel()
		}
		if e.failErr != nil {
			return platform.CmdResult{}, e.failErr
		}
		return platform.CmdResult{ExitCode: 1, Stdout: "injected command failure"}, nil
	}
	switch args[0] {
	case "zone-begin", "conf-begin":
		if e.active {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (too many transactions)"}, nil
		}
		e.active = true
	case "zone-commit", "conf-commit", "conf-abort":
		e.active = false
	case "zone-abort":
		e.aborts++
		if e.duringAbort != nil {
			e.duringAbort(ctx)
		}
		if e.abortErr != nil {
			return platform.CmdResult{}, e.abortErr
		}
		e.active = false
	case "conf-read":
		if strings.HasSuffix(args[1], ".master") {
			return platform.CmdResult{ExitCode: 1, Stdout: "not found"}, nil
		}
		return platform.CmdResult{Stdout: args[1]}, nil
	case "zone-read", "zone-get":
		if e.legacySOA {
			return platform.CmdResult{Stdout: "[example.com.] example.com. 3600 SOA example.com. hostmaster.example.com. 1 3600 600 604800 3600"}, nil
		}
		if len(args) == 2 {
			return platform.CmdResult{Stdout: "[example.com.] example.com. 300 A 192.0.2.1"}, nil
		}
	case "zone-status":
		return platform.CmdResult{Stdout: "[example.com.] role: master"}, nil
	}
	return platform.CmdResult{}, nil
}

func TestZoneFailuresReleaseDaemonTransaction(t *testing.T) {
	for _, op := range []struct {
		name   string
		legacy bool
		steps  []string
		run    func(context.Context, *zoneFailureExecutor) error
	}{
		{"sync", false, []string{"zone-begin", "zone-unset", "zone-set", "zone-commit"}, func(ctx context.Context, exec *zoneFailureExecutor) error {
			return knot.NewProvisioner(exec).SyncRecords(ctx, "example.com", []provisioner.DNSRecord{{Name: "@", Type: "A", Data: "192.0.2.2", TTL: 300}})
		}},
		{"seed", false, []string{"zone-begin", "zone-set", "zone-commit"}, func(ctx context.Context, exec *zoneFailureExecutor) error {
			_, err := knot.NewProvisioner(exec).CreateZone(ctx, "example.com")
			return err
		}},
		{"migrate", true, []string{"zone-begin", "zone-get", "zone-unset", "zone-set", "zone-commit"}, func(ctx context.Context, exec *zoneFailureExecutor) error {
			_, err := knot.NewProvisioner(exec).CreateZone(ctx, "example.com")
			return err
		}},
		{"acme-add", false, []string{"zone-begin", "zone-set", "zone-commit"}, func(ctx context.Context, exec *zoneFailureExecutor) error {
			return solver.NewKnot(exec).AddTXTRecord(ctx, "_acme-challenge.example.com.", "test-value")
		}},
		{"acme-remove", false, []string{"zone-begin", "zone-unset", "zone-commit"}, func(ctx context.Context, exec *zoneFailureExecutor) error {
			return solver.NewKnot(exec).RemoveTXTRecord(ctx, "_acme-challenge.example.com.", "test-value")
		}},
	} {
		for _, step := range op.steps {
			for _, failure := range []string{"exit", "canceled", "abort-failure"} {
				t.Run(op.name+"/"+step+"/"+failure, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						ctx, cancel := context.WithCancel(t.Context())
						defer cancel()
						boom, abortErr := errors.New("mutation failed"), errors.New("abort failed")
						exec := &zoneFailureExecutor{legacySOA: op.legacy, fail: step}
						switch failure {
						case "canceled":
							exec.cancel, exec.failErr = cancel, context.Canceled
						case "abort-failure":
							exec.failErr, exec.abortErr = boom, abortErr
						}
						exec.duringAbort = func(cleanupCtx context.Context) {
							assert.NoError(t, cleanupCtx.Err())
							deadline, ok := cleanupCtx.Deadline()
							assert.True(t, ok, "cleanup must be bounded")
							assert.Positive(t, time.Until(deadline))
							assert.LessOrEqual(t, time.Until(deadline), 5*time.Second)
							waitCtx, stop := context.WithTimeout(t.Context(), time.Millisecond)
							defer stop()
							release, err := knotctl.Transactions.Conf(waitCtx)
							if release != nil {
								release()
							}
							assert.ErrorIs(t, err, context.DeadlineExceeded, "hold the zone slot through abort")
						}
						err := op.run(ctx, exec)
						require.Error(t, err)
						switch failure {
						case "canceled":
							assert.ErrorIs(t, err, context.Canceled)
						case "exit":
							assert.ErrorContains(t, err, "injected command failure")
						default:
							assert.ErrorIs(t, err, boom)
						}
						if step == "zone-begin" && failure == "exit" {
							assert.Zero(t, exec.aborts, "do not abort a transaction Knot refused to open")
						} else {
							// A begin knotc did not answer may have opened the
							// transaction: it is aborted like a failed mutation.
							assert.Equal(t, 1, exec.aborts)
							if failure == "abort-failure" {
								assert.ErrorIs(t, err, abortErr)
								return
							}
						}
						assert.False(t, exec.active)
						require.NoError(t, knot.NewProvisioner(exec).DeleteZone(t.Context(), "next.example.com"))
						require.NoError(t, op.run(t.Context(), exec), "retry must converge")
					})
				})
			}
		}
	}
}
