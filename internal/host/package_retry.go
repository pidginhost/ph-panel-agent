package host

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// hostPackageRetryDelays spaces the retries of a failed package manager run
// during host bootstrap. Bootstrap runs once per agent start, so a mirror that
// drops connections for a minute would otherwise leave the host without its
// mail and DNS stack until the next start.
var hostPackageRetryDelays = []time.Duration{30 * time.Second, 2 * time.Minute}

// installHostPackages installs pkgs and repeats a failed package manager run
// after each retry delay. Packages no configured source carries fail the same
// way on every attempt, so an error without platform.ErrPackageInstall ends
// the retries.
func installHostPackages(ctx context.Context, inst packageInstaller, pkgs []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := inst.InstallPackages(ctx, pkgs...)
	for _, delay := range hostPackageRetryDelays {
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if !errors.Is(err, platform.ErrPackageInstall) {
			return err
		}
		slog.Warn("host bootstrap: package install failed; retrying", "retry_in", delay.String(), "error", err)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(err, ctx.Err())
		case <-timer.C:
		}
		// Both the timer and cancellation can be ready at once.
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		err = inst.InstallPackages(ctx, pkgs...)
	}
	return errors.Join(err, ctx.Err())
}
