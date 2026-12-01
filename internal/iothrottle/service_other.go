//go:build !linux

package iothrottle

import (
	"context"
	"log/slog"
)

// Service is unavailable off Linux; NewService returns ErrUnsupported so the
// agent logs and disables the throttle.
type Service struct{}

// NewService reports that the throttle is unavailable off Linux.
func NewService(_ Config, _ string, _ BudgetProvider, _ *slog.Logger) (*Service, error) {
	return nil, ErrUnsupported
}

// Run is a no-op (NewService fails first on non-Linux).
func (s *Service) Run(_ context.Context) {}

// Close is a no-op.
func (s *Service) Close() error { return nil }
