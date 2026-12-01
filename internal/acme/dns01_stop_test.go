package acme

import (
	"context"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A DNS-01 wait observes the agent's shutdown: the round in flight is
// cancelled and the check tells lego to stop, so its cleanup runs before
// the agent exits instead of after up to 120 seconds per name.
func TestDNS01WaitEndsWhenTheAgentStops(t *testing.T) {
	stop, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	calls := 0
	check := stopWithAgent(stop, func(ctx context.Context, _, _, _ string, _ dns01.PreCheckFunc) (bool, error) {
		calls++
		close(started)
		<-ctx.Done()
		return false, ctx.Err()
	})

	type result struct {
		ok  bool
		err error
	}
	done := make(chan result, 1)
	go func() {
		// lego's own context never ends: Issue detaches it from the caller.
		ok, err := check(context.WithoutCancel(stop), "example.com", "_acme-challenge.example.com.", "v", nil)
		done <- result{ok, err}
	}()
	<-started
	cancel()
	select {
	case r := <-done:
		assert.True(t, r.ok, "lego stops polling on a true answer")
		require.ErrorIs(t, r.err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("the wait did not end when the agent stopped")
	}

	ok, err := check(context.Background(), "example.com", "_acme-challenge.example.com.", "v", nil)
	assert.True(t, ok)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, calls, "no probe after the agent stopped")
}

func TestDNS01WaitPassesRoundsThroughWhileRunning(t *testing.T) {
	check := stopWithAgent(context.Background(), func(context.Context, string, string, string, dns01.PreCheckFunc) (bool, error) {
		return false, assert.AnError
	})
	ok, err := check(context.Background(), "example.com", "_acme-challenge.example.com.", "v", nil)
	assert.False(t, ok)
	require.ErrorIs(t, err, assert.AnError)
}

// Without resolvers or publishers lego's default check stays in force, but
// it must still observe the agent's shutdown.
func TestDNS01DefaultCheckObservesShutdown(t *testing.T) {
	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts := dns01OptionsFor(stop, nil, nil)
	require.Len(t, opts, 1)
	wrapped, rec, auth := preCheckOf(t, opts...)
	assert.True(t, wrapped)
	assert.True(t, rec, "lego's propagation requirements stay")
	assert.True(t, auth)
}

// An issuance started after shutdown contacts no CA.
func TestIssueAfterShutdownContactsNoCA(t *testing.T) {
	store, enc := openV4State(t)
	ca := newFakeACME(t)
	c := NewClient(NewAccountStore(store, enc), v4FixtureEmail, "letsencrypt")
	c.caDir = ca.URL + "/dir"

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := c.Issue(ctx, []string{"example.com"}, "http-01", nil)
	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, ca.orderRequest())
	assert.Zero(t, ca.newAccounts.Load())
}
