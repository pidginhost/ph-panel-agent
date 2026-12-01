package knotctl

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// zoneKnot models one Knot zone's transaction as knotc reports it.
type zoneKnot struct {
	open bool
	// lostBegin makes zone-begin open the transaction and then fail the
	// knotc call, as a caller canceled after knotd received the begin.
	lostBegin  error
	beginFails int // refuse this many begins with "too many transactions" while closed
	calls      []string
	abortErr   error         // the abort context's state when knotc ran
	abortLeft  time.Duration // time left on the abort context
	abortBound bool
}

func (k *zoneKnot) Run(ctx context.Context, _ string, args ...string) (platform.CmdResult, error) {
	k.calls = append(k.calls, args[0])
	switch args[0] {
	case "zone-begin":
		if k.lostBegin != nil {
			err := k.lostBegin
			k.lostBegin, k.open = nil, true
			return platform.CmdResult{}, err
		}
		if k.open || k.beginFails > 0 {
			k.beginFails--
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (too many transactions)"}, nil
		}
		k.open = true
	case "zone-abort":
		k.abortErr = ctx.Err()
		deadline, ok := ctx.Deadline()
		k.abortLeft, k.abortBound = time.Until(deadline), ok
		if err := ctx.Err(); err != nil {
			return platform.CmdResult{}, err
		}
		if !k.open {
			return platform.CmdResult{ExitCode: 1, Stdout: "error: (no active transaction)"}, nil
		}
		k.open = false
	}
	return platform.CmdResult{}, nil
}

func TestBeginZoneAbortsAnAmbiguousBegin(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	k := &zoneKnot{lostBegin: context.Canceled}
	exec := runFunc(func(ctx context.Context, name string, args ...string) (platform.CmdResult, error) {
		if args[0] == "zone-begin" {
			cancel()
		}
		return k.Run(ctx, name, args...)
	})

	err := BeginZone(ctx, exec, "example.com.", nil)

	require.ErrorIs(t, err, context.Canceled)
	assert.False(t, k.open, "the transaction knotd opened must not outlive the canceled call")
	assert.Equal(t, []string{"zone-begin", "zone-abort"}, k.calls)
	assert.NoError(t, k.abortErr, "cleanup is independent of the caller's cancellation")
	assert.True(t, k.abortBound, "cleanup must be bounded")
	assert.LessOrEqual(t, k.abortLeft, 5*time.Second)
}

// A begin that never reached knotd leaves nothing to abort; Knot's answer to
// the abort is not an error of the caller's.
func TestBeginZoneAmbiguousBeginWithoutTransaction(t *testing.T) {
	boom := errors.New("knotc did not start")
	k := &zoneKnot{}
	exec := runFunc(func(ctx context.Context, name string, args ...string) (platform.CmdResult, error) {
		if args[0] == "zone-begin" {
			k.calls = append(k.calls, args[0])
			return platform.CmdResult{}, boom
		}
		return k.Run(ctx, name, args...)
	})

	err := BeginZone(t.Context(), exec, "example.com.", nil)

	require.ErrorIs(t, err, boom)
	assert.NotContains(t, err.Error(), "zone-abort")
	assert.Equal(t, []string{"zone-begin", "zone-abort"}, k.calls)
}

func TestBeginZoneStaleTransaction(t *testing.T) {
	for _, tc := range []struct {
		name      string
		stale     func(string) bool
		wantCalls []string
		wantErr   string
	}{
		{"managed zone recovers", func(z string) bool { return z == "example.com." },
			[]string{"zone-begin", "zone-abort", "zone-begin"}, ""},
		{"operator zone untouched", func(string) bool { return false },
			[]string{"zone-begin"}, "too many transactions"},
		{"no ownership check", nil, []string{"zone-begin"}, "too many transactions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &zoneKnot{open: true}
			err := BeginZone(t.Context(), k, "example.com.", tc.stale)
			assert.Equal(t, tc.wantCalls, k.calls)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				assert.True(t, k.open, "a transaction the agent does not manage stays open")
				return
			}
			require.NoError(t, err)
			assert.True(t, k.open, "the retried begin holds the transaction")
		})
	}
}

// "too many transactions" also answers a begin beside a configuration
// transaction. The abort then finds no zone transaction, and the begin is
// not repeated.
func TestBeginZoneBusyWithoutZoneTransaction(t *testing.T) {
	k := &zoneKnot{beginFails: 2}
	err := BeginZone(t.Context(), k, "example.com.", func(string) bool { return true })
	require.ErrorContains(t, err, "too many transactions")
	assert.NotContains(t, err.Error(), "zone-abort")
	assert.Equal(t, []string{"zone-begin", "zone-abort"}, k.calls)
}

// The retry happens once.
func TestBeginZoneRetriesOnce(t *testing.T) {
	k := &zoneKnot{open: true, beginFails: 2}
	err := BeginZone(t.Context(), k, "example.com.", func(string) bool { return true })
	require.ErrorContains(t, err, "too many transactions")
	assert.Equal(t, []string{"zone-begin", "zone-abort", "zone-begin"}, k.calls)
}

type runFunc func(context.Context, string, ...string) (platform.CmdResult, error)

func (f runFunc) Run(ctx context.Context, name string, args ...string) (platform.CmdResult, error) {
	return f(ctx, name, args...)
}

func TestBeginZoneKilledProcess(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprint(canceled), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			k := &zoneKnot{}
			runner := runFunc(func(ctx context.Context, name string, args ...string) (platform.CmdResult, error) {
				if args[0] == "zone-begin" {
					k.open = true
					if canceled {
						cancel()
					}
					// RealExecutor returns a negative exit code, with no Go error,
					// for a process terminated by a signal.
					return platform.CmdResult{ExitCode: -1}, nil
				}
				return k.Run(ctx, name, args...)
			})
			err := BeginZone(ctx, runner, "example.com.", nil)
			require.Error(t, err)
			if canceled {
				require.ErrorIs(t, err, context.Canceled)
			}
			assert.False(t, k.open)
			assert.NoError(t, k.abortErr)
			assert.True(t, k.abortBound)
		})
	}
}

func TestBeginZoneAlreadyCanceledLeavesOperatorAlone(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	k := &zoneKnot{open: true, lostBegin: context.Canceled}
	require.ErrorIs(t, BeginZone(ctx, k, "operator.example.", nil), context.Canceled)
	assert.Empty(t, k.calls)
	assert.True(t, k.open)
}
