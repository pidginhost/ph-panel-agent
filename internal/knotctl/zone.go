package knotctl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// ErrNoTransaction is Knot's answer to an abort without an open transaction.
var ErrNoTransaction = errors.New("no active transaction")

// ErrBusy is Knot's answer to a begin beside a conflicting transaction: a
// second one on the zone, a configuration transaction beside any zone
// transaction, or the reverse.
var ErrBusy = errors.New("too many transactions")

// BeginZone opens a transaction on zone; the caller holds Zone for it and
// commits or aborts it. A knotc call that fails without Knot's answer (the
// caller canceled after the begin was sent) may still have opened the
// transaction, so it is aborted under AbortZone's independent deadline.
//
// When Knot reports the zone busy and stale(zone) is true, the open
// transaction cannot be this process's (the caller holds the zone's slot),
// so it is aborted and the begin repeated once. stale must answer true only
// for zones the agent manages, never for an operator's zone: its open
// transaction may be an edit in progress. stale nil never aborts.
func BeginZone(ctx context.Context, exec platform.Executor, zone string, stale func(string) bool) error {
	err := beginZone(ctx, exec, zone)
	if !errors.Is(err, ErrBusy) || stale == nil || !stale(zone) {
		return err
	}
	if abortErr := AbortZone(ctx, exec, zone); abortErr != nil {
		if errors.Is(abortErr, ErrNoTransaction) {
			// The zone has no transaction: a configuration transaction is
			// what blocks it.
			return err
		}
		return errors.Join(err, abortErr)
	}
	slog.Warn("aborted a stale Knot zone transaction", "zone", zone)
	return beginZone(ctx, exec, zone)
}

func beginZone(ctx context.Context, exec platform.Executor, zone string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("zone-begin %s: %w", zone, err)
	}
	res, err := exec.Run(ctx, "knotc", "zone-begin", zone)
	// RealExecutor reports a signal (including CommandContext killing
	// knotc) as exit -1 with nil error, not a response from Knot.
	if err == nil && res.ExitCode < 0 {
		err = errors.Join(fmt.Errorf("knotc terminated (exit %d)", res.ExitCode), ctx.Err())
	}
	if err != nil {
		// Accepted edge: when the begin never reached knotd and an operator
		// holds a transaction on the same zone, this abort closes the
		// operator's. Only the ACME solver writes to zones the agent may not
		// manage, so only it can hit this.
		err = fmt.Errorf("zone-begin %s: %w", zone, err)
		if abortErr := AbortZone(ctx, exec, zone); abortErr != nil && !errors.Is(abortErr, ErrNoTransaction) {
			return errors.Join(err, abortErr)
		}
		return err
	}
	if res.ExitCode != 0 {
		out := Output(res)
		if strings.Contains(out, ErrBusy.Error()) {
			return fmt.Errorf("zone-begin %s failed (exit %d): %w: %s", zone, res.ExitCode, ErrBusy, out)
		}
		return fmt.Errorf("zone-begin %s failed (exit %d): %s", zone, res.ExitCode, out)
	}
	return nil
}

// AbortZone closes a zone transaction on a bounded context independent of the
// caller's cancellation. The caller must hold Zone.
func AbortZone(ctx context.Context, exec platform.Executor, zone string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	res, err := exec.Run(cleanupCtx, "knotc", "zone-abort", zone)
	if err != nil {
		return fmt.Errorf("zone-abort %s: %w", zone, err)
	}
	if res.ExitCode != 0 {
		out := Output(res)
		if strings.Contains(out, ErrNoTransaction.Error()) {
			return fmt.Errorf("zone-abort %s failed (exit %d): %w", zone, res.ExitCode, ErrNoTransaction)
		}
		return fmt.Errorf("zone-abort %s failed (exit %d): %s", zone, res.ExitCode, out)
	}
	return nil
}
