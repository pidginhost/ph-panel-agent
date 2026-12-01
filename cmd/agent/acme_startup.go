package main

import (
	"context"
	"log/slog"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
)

// startDNSAndRenewal loads cluster roles before cleaning up challenges left
// by an earlier process. Renewal must not publish new values until that
// sweep finishes. It runs before the registered server and reconciler start.
func startDNSAndRenewal(ctx context.Context, startDNS func() error, goWorker func(func(context.Context)), renewer *acme.Renewer, knotSolver *solver.Knot) error {
	if err := startDNS(); err != nil {
		return err
	}
	if knotSolver != nil {
		if err := knotSolver.RemoveLeftChallenges(ctx); err != nil {
			slog.Warn("removing DNS-01 challenge values left by an earlier process failed; retrying at the next start", "error", err)
		}
	}
	if renewer != nil {
		goWorker(renewer.Run)
	}
	return nil
}
