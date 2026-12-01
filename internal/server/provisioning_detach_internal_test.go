package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDetachedSyncContextUsesLifetimeForCancellationAndDeadline(t *testing.T) {
	type contextKey string

	requestCtx := context.WithValue(context.Background(), contextKey("trace"), "rpc-value")
	requestCtx, cancelRequest := context.WithDeadline(requestCtx, time.Now().Add(time.Minute))
	defer cancelRequest()

	lifetimeCtx, cancelLifetime := context.WithDeadline(context.Background(), time.Now().Add(5*time.Minute))
	defer cancelLifetime()

	syncCtx := detachedSyncContext{Context: lifetimeCtx, values: requestCtx}

	requestDeadline, ok := requestCtx.Deadline()
	require.True(t, ok)
	lifetimeDeadline, ok := lifetimeCtx.Deadline()
	require.True(t, ok)
	syncDeadline, ok := syncCtx.Deadline()
	require.True(t, ok)

	assert.NotEqual(t, requestDeadline, syncDeadline)
	assert.Equal(t, lifetimeDeadline, syncDeadline)
	assert.Equal(t, "rpc-value", syncCtx.Value(contextKey("trace")))

	cancelRequest()
	assert.NoError(t, syncCtx.Err())
	select {
	case <-syncCtx.Done():
		t.Fatal("request cancellation must not close detached sync context")
	default:
	}

	cancelLifetime()
	<-syncCtx.Done()
	assert.ErrorIs(t, syncCtx.Err(), context.Canceled)
}
