package knot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
)

// withConfLock runs fn holding the configuration gate, so reads, diffs and
// one or more transactions inside fn see no other configuration writer.
// The same provisioner serves tenant provisioning, the DNS RPCs and the
// cluster apply, so every configuration writer goes through it. Knot permits
// one configuration transaction and none while a zone transaction is open,
// so it waits on the process-wide knotctl gate that zone record
// transactions also take:
// https://www.knot-dns.cz/docs/3.5/html/man_knotc.html
// fn must not call withConfLock again.
func (p *Provisioner) withConfLock(ctx context.Context, fn func() error) error {
	release, err := knotctl.Transactions.Conf(ctx)
	if err != nil {
		return fmt.Errorf("wait for Knot configuration: %w", err)
	}
	defer release()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("wait for Knot configuration: %w", err)
	}
	return fn()
}

// confTxnLocked runs change in a configuration transaction; the caller holds
// the configuration gate. On failure, clean reports that nothing was
// committed and no transaction of ours is left open.
func (p *Provisioner) confTxnLocked(ctx context.Context, change func() error) (clean bool, err error) {
	if clean, err := p.confBeginLocked(ctx); err != nil {
		return clean, err
	}
	err = change()
	if err == nil {
		err = p.confCommit(ctx)
	}
	if err != nil {
		// The caller may have canceled or exhausted its deadline. Abort on a
		// bounded cleanup context before releasing the lock, or every later
		// tenant would fail conf-begin against our abandoned transaction.
		if abortErr := p.cleanupConf(ctx); abortErr != nil {
			return false, errors.Join(err, fmt.Errorf("clean up Knot configuration transaction: %w", abortErr))
		}
		return true, err
	}
	return false, nil
}

// confBeginLocked opens the configuration transaction. Knot refuses it
// while any zone transaction is open. The gate keeps this process's zone
// transactions out, so an open one on a zone the agent manages is stale:
// the sweep aborts those and the begin is repeated once. A transaction
// Knot refused to open is never aborted, since an operator may own it.
func (p *Provisioner) confBeginLocked(ctx context.Context) (clean bool, err error) {
	clean, err = p.confBeginOnce(ctx)
	if !errors.Is(err, knotctl.ErrBusy) {
		return clean, err
	}
	sweepErr := p.abortStaleZoneTransactionsLocked(ctx)
	clean, err = p.confBeginOnce(ctx)
	if err != nil {
		return clean, errors.Join(err, sweepErr)
	}
	if sweepErr != nil {
		slog.Warn("some stale Knot zone transactions could not be aborted", "error", sweepErr)
	}
	return false, nil
}

// confBeginOnce sends one conf-begin. When knotc fails without Knot's
// answer (the caller canceled after the begin was sent) Knot may have
// opened the transaction, so it is aborted on the bounded cleanup context.
// Accepted edge: if the begin never reached knotd while an operator held a
// configuration transaction, this abort closes the operator's.
func (p *Provisioner) confBeginOnce(ctx context.Context) (clean bool, err error) {
	// A canceled retry has sent nothing and must not abort an operator's
	// transaction that caused the original refusal.
	if err := ctx.Err(); err != nil {
		return true, fmt.Errorf("conf-begin: %w", err)
	}
	res, err := p.exec.Run(ctx, "knotc", "conf-begin")
	if err == nil && res.ExitCode < 0 {
		err = errors.Join(fmt.Errorf("knotc terminated (exit %d)", res.ExitCode), ctx.Err())
	}
	if err != nil {
		err = fmt.Errorf("conf-begin: %w", err)
		if abortErr := p.cleanupConf(ctx); abortErr != nil && !errors.Is(abortErr, knotctl.ErrNoTransaction) {
			return false, errors.Join(err, fmt.Errorf("clean up Knot configuration transaction: %w", abortErr))
		}
		return true, err
	}
	if res.ExitCode != 0 {
		out := knotctl.Output(res)
		if strings.Contains(out, knotctl.ErrBusy.Error()) {
			return true, fmt.Errorf("conf-begin failed (exit %d): %w: %s", res.ExitCode, knotctl.ErrBusy, out)
		}
		return true, fmt.Errorf("conf-begin failed (exit %d): %s", res.ExitCode, out)
	}
	return false, nil
}

// cleanupConf aborts the configuration transaction on a bounded context
// independent of the caller's cancellation.
func (p *Provisioner) cleanupConf(ctx context.Context) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return p.confAbort(cleanupCtx)
}
