package solver_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
)

var _ challenge.ProviderTimeout = (*solver.DNS01)(nil)

type mockDNSProvider struct {
	added   map[string]string
	removed []string
	name    string
}

func newMockDNSProvider(name string) *mockDNSProvider {
	return &mockDNSProvider{added: make(map[string]string), name: name}
}

func (m *mockDNSProvider) AddTXTRecord(_ context.Context, fqdn, value string) error {
	m.added[fqdn] = value
	return nil
}

func (m *mockDNSProvider) RemoveTXTRecord(_ context.Context, fqdn, value string) error {
	m.removed = append(m.removed, fqdn)
	return nil
}

func (m *mockDNSProvider) Name() string { return m.name }

func TestDNS01PresentAndCleanUp(t *testing.T) {
	mock := newMockDNSProvider("test")
	s := solver.NewDNS01(context.Background(), mock)

	err := s.Present(context.Background(), "example.com", "token", "token.thumbprint")
	require.NoError(t, err)
	assert.Len(t, mock.added, 1, "should have added one TXT record")

	err = s.CleanUp(context.Background(), "example.com", "token", "token.thumbprint")
	require.NoError(t, err)
	assert.Len(t, mock.removed, 1, "should have removed one TXT record")
}

// ctxProvider records the context each record change receives.
type ctxProvider struct {
	mockDNSProvider
	cleanupErr error
	deadline   time.Duration
	bounded    bool
}

func (p *ctxProvider) RemoveTXTRecord(ctx context.Context, fqdn, value string) error {
	p.cleanupErr = ctx.Err()
	dl, ok := ctx.Deadline()
	p.deadline, p.bounded = time.Until(dl), ok
	return p.mockDNSProvider.RemoveTXTRecord(ctx, fqdn, value)
}

func TestDNS01CleanUpOutlivesCancellationWithItsOwnBound(t *testing.T) {
	agentCtx, stop := context.WithCancel(context.Background())
	stop()
	p := &ctxProvider{mockDNSProvider: *newMockDNSProvider("test")}
	s := solver.NewDNS01(agentCtx, p)

	require.NoError(t, s.CleanUp(agentCtx, "example.com", "token", "token.thumbprint"))
	assert.Len(t, p.removed, 1)
	assert.NoError(t, p.cleanupErr, "cleanup still runs after the agent or lego gave up")
	require.True(t, p.bounded, "cleanup is bounded")
	assert.LessOrEqual(t, p.deadline, 5*time.Second)
}

func TestDNS01OnlyKnotIsLocal(t *testing.T) {
	assert.True(t, solver.NewDNS01(context.Background(), solver.NewKnot(nil)).Local())
	assert.False(t, solver.NewDNS01(context.Background(), solver.NewCloudflare("token")).Local())
	assert.False(t, solver.NewDNS01(context.Background(), newMockDNSProvider("knot")).Local())
}

func TestDNS01Timeout(t *testing.T) {
	timeout, interval := solver.NewDNS01(context.Background(), newMockDNSProvider("test")).Timeout()

	assert.Equal(t, 120*time.Second, timeout)
	assert.Equal(t, 5*time.Second, interval)
}

// Once the agent stops, lego must not sleep a poll interval before each
// remaining name of a bundle: the wait ends and cleanup follows at once.
func TestDNS01StopsWaitingWhenTheAgentStops(t *testing.T) {
	agentCtx, stop := context.WithCancel(context.Background())
	s := solver.NewDNS01(agentCtx, newMockDNSProvider("test"))
	_, interval := s.Timeout()
	assert.Equal(t, solver.DNS01PollInterval, interval)

	stop()
	timeout, interval := s.Timeout()
	assert.Equal(t, solver.DNS01PropagationTimeout, timeout)
	assert.Zero(t, interval, "no poll sleep after the agent stopped")
}

// deadlineProvider records the deadline of every cleanup context.
type deadlineProvider struct {
	mockDNSProvider
	deadlines []time.Time
}

func (p *deadlineProvider) RemoveTXTRecord(ctx context.Context, fqdn, value string) error {
	dl, ok := ctx.Deadline()
	if !ok {
		return errors.New("unbounded cleanup")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.deadlines = append(p.deadlines, dl)
	return p.mockDNSProvider.RemoveTXTRecord(ctx, fqdn, value)
}

// After the agent stopped, the cleanups of one issuance share one bound, so
// a bundle of many names still finishes inside the service stop timeout.
func TestDNS01CleanUpsAfterStopShareOneBound(t *testing.T) {
	agentCtx, stop := context.WithCancel(context.Background())
	p := &deadlineProvider{mockDNSProvider: *newMockDNSProvider("test")}
	s := solver.NewDNS01(agentCtx, p)
	stop()

	start := time.Now()
	require.NoError(t, s.CleanUp(agentCtx, "a.example.com", "t1", "t1.k"))
	require.NoError(t, s.CleanUp(agentCtx, "b.example.com", "t2", "t2.k"))
	require.Len(t, p.deadlines, 2)
	assert.Equal(t, p.deadlines[0], p.deadlines[1], "one shared deadline")
	assert.WithinDuration(t, start.Add(5*time.Second), p.deadlines[0], time.Second)
}
