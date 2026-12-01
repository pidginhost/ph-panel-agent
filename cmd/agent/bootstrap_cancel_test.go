package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestBootstrapCancellationStopsStartup(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if cause == context.DeadlineExceeded {
				ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				defer cancel()
			}
			err := checkHostBootstrapResult(ctx, errors.Join(platform.ErrPackageInstall, cause))
			require.ErrorIs(t, err, cause, "cancellation must stop startup, not become an optional setup warning")
			assert.ErrorIs(t, err, platform.ErrPackageInstall)
			assert.NoError(t, shutdownResult(ctx, err), "a signal-driven stop must not trigger rollback")
			assert.ErrorIs(t, shutdownResult(context.Background(), err), cause)
		})
	}
}

func TestBootstrapOptionalTimeoutAllowsStartup(t *testing.T) {
	// An optional step can have its own deadline while startup is still live.
	assert.NoError(t, checkHostBootstrapResult(context.Background(), context.DeadlineExceeded))
}
