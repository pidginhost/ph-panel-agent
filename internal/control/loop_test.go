package control

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"
)

// fakeSender records every call and can be configured to fail or delay.
// It satisfies the Sender interface and is safe for concurrent use by the
// loop goroutine plus the test goroutine.
type fakeSender struct {
	mu        sync.Mutex
	requests  []*panelv1.HeartbeatRequest
	err       error
	delay     time.Duration
	response  *panelv1.HeartbeatResponse
	callCount atomic.Int64
}

func (f *fakeSender) Heartbeat(ctx context.Context, req *panelv1.HeartbeatRequest, _ ...grpc.CallOption) (*panelv1.HeartbeatResponse, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	// Count only after recording, so a test that sees callCount >= n
	// can read the first n requests from snapshot.
	f.callCount.Add(1)
	delay, err, resp := f.delay, f.err, f.response
	f.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	if resp == nil {
		resp = &panelv1.HeartbeatResponse{ServerTime: timestamppb.Now()}
	}
	return resp, nil
}

func (f *fakeSender) snapshot() []*panelv1.HeartbeatRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*panelv1.HeartbeatRequest, len(f.requests))
	copy(out, f.requests)
	return out
}

func (f *fakeSender) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeSender) setResponse(resp *panelv1.HeartbeatResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.response = resp
}

// fakeSampler returns a fixed Snapshot (or an error if err is set).
type fakeSampler struct {
	mu   sync.Mutex
	snap Snapshot
	err  error
}

func (f *fakeSampler) Sample(_ context.Context) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return Snapshot{}, f.err
	}
	return f.snap, nil
}

func (f *fakeSampler) set(snap Snapshot, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snap = snap
	f.err = err
}

// quietLogger is a slog logger that swallows output so the test log stays
// readable. Individual tests that want to assert on logging should use a
// slogtest.RecordingHandler instead.
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func testIdentity() Identity {
	return Identity{NodeID: "node-42", AgentVersion: "v1.2.3", BuildHash: "abc1234"}
}

func TestLoop_SendsInitialHeartbeatImmediately(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{}
	sampler := &fakeSampler{}
	sampler.set(Snapshot{UptimeSeconds: 42, TenantCount: 7}, nil)

	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: time.Hour, // effectively never during the test
		Timeout:  time.Second,
	}, testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	require.Eventually(t, func() bool {
		return sender.callCount.Load() >= 1
	}, 2*time.Second, 10*time.Millisecond, "expected initial heartbeat before first tick")

	got := sender.snapshot()[0]
	assert.Equal(t, "node-42", got.NodeId)
	assert.Equal(t, "v1.2.3", got.AgentVersion)
	assert.Equal(t, "abc1234", got.BuildHash)
	assert.Equal(t, int64(42), got.UptimeSeconds)
	assert.Equal(t, int32(7), got.TenantCount)
	assert.NotNil(t, got.SentAt, "sent_at must be populated")

	cancel()
	<-done
}

func TestLoop_TicksAtConfiguredInterval(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{}
	sampler := &fakeSampler{}
	sampler.set(Snapshot{}, nil)

	const interval = 40 * time.Millisecond
	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: interval,
		Timeout:  20 * time.Millisecond,
	}, testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	// Expect at least 4 calls within ~5 intervals (1 initial + 4 ticks).
	require.Eventually(t, func() bool {
		return sender.callCount.Load() >= 4
	}, 1*time.Second, 10*time.Millisecond)

	cancel()
	<-done
}

func TestLoop_StopsPromptlyOnContextCancel(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{}
	sampler := &fakeSampler{}

	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: 20 * time.Millisecond,
		Timeout:  10 * time.Millisecond,
	}, testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	// Let the loop make a few sends, then cancel and verify prompt exit.
	require.Eventually(t, func() bool { return sender.callCount.Load() >= 1 },
		1*time.Second, 5*time.Millisecond)

	cancel()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("loop did not exit within 500ms of context cancel")
	}
}

func TestLoop_ContinuesAfterSendFailure(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{}
	sender.setError(errors.New("panel unavailable"))
	sampler := &fakeSampler{}

	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: 40 * time.Millisecond,
		Timeout:  20 * time.Millisecond,
	}, testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	require.Eventually(t, func() bool { return sender.callCount.Load() >= 3 },
		1*time.Second, 10*time.Millisecond,
		"loop must keep trying after errors, got only %d calls", sender.callCount.Load())

	cancel()
	<-done
}

func TestLoop_ContinuesAfterSampleFailure(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{}
	sampler := &fakeSampler{}
	sampler.set(Snapshot{}, errors.New("sampler blew up"))

	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: 40 * time.Millisecond,
		Timeout:  20 * time.Millisecond,
	}, testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	// Even though sampling fails every time, the loop MUST still send a
	// heartbeat (with zeroed metrics) so the panel gets a liveness signal.
	require.Eventually(t, func() bool { return sender.callCount.Load() >= 2 },
		1*time.Second, 10*time.Millisecond,
		"loop must send heartbeats even when sampler fails")

	for _, req := range sender.snapshot() {
		assert.Equal(t, int64(0), req.UptimeSeconds, "sampler failure should zero metrics")
		assert.Equal(t, int32(0), req.TenantCount, "sampler failure should zero metrics")
	}

	cancel()
	<-done
}

func TestLoop_HonoursSendTimeout(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{delay: 500 * time.Millisecond}
	sampler := &fakeSampler{}

	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: 50 * time.Millisecond,
		Timeout:  30 * time.Millisecond, // shorter than the sender delay
	}, testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	// The sender delay is 500ms per call. With a 30ms timeout per send and
	// a 50ms interval, we should see several attempts within 300ms —
	// confirming the timeout fires and we do not block an interval on a
	// single slow send.
	require.Eventually(t, func() bool { return sender.callCount.Load() >= 3 },
		500*time.Millisecond, 10*time.Millisecond,
		"timeout must abort slow sends so the interval cadence is preserved")

	cancel()
	<-done
}

func TestLoop_RejectsInvalidConfig(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		cfg  LoopConfig
	}{
		{"zero interval", LoopConfig{Interval: 0, Timeout: time.Second}},
		{"negative interval", LoopConfig{Interval: -time.Second, Timeout: time.Second}},
		{"zero timeout", LoopConfig{Interval: time.Second, Timeout: 0}},
		{"timeout exceeds interval", LoopConfig{Interval: time.Second, Timeout: 2 * time.Second}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewLoop(&fakeSender{}, &fakeSampler{}, tc.cfg, testIdentity(), quietLogger())
			require.Error(t, err)
		})
	}
}

func TestLoop_RejectsMissingIdentity(t *testing.T) {
	t.Parallel()

	cfg := LoopConfig{Interval: time.Second, Timeout: time.Second}
	_, err := NewLoop(&fakeSender{}, &fakeSampler{}, cfg, Identity{}, quietLogger())
	require.Error(t, err, "empty node_id must be rejected")
}

func TestLoop_RejectsNilDependencies(t *testing.T) {
	t.Parallel()

	cfg := LoopConfig{Interval: time.Second, Timeout: time.Second}
	ident := testIdentity()

	_, err := NewLoop(nil, &fakeSampler{}, cfg, ident, quietLogger())
	require.Error(t, err, "nil sender must be rejected")

	_, err = NewLoop(&fakeSender{}, nil, cfg, ident, quietLogger())
	require.Error(t, err, "nil sampler must be rejected")
}

func TestLoop_LogsClockDriftWhenPanelTimeSkewed(t *testing.T) {
	t.Parallel()

	// Panel reports a time 5 minutes in the future — loop should log a
	// warning but continue operating normally.
	future := time.Now().Add(5 * time.Minute)
	sender := &fakeSender{}
	sender.setResponse(&panelv1.HeartbeatResponse{ServerTime: timestamppb.New(future)})

	// Capture log output to assert that a drift warning was emitted.
	recorder := newRecordingHandler()
	logger := slog.New(recorder)

	sampler := &fakeSampler{}
	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: time.Hour,
		Timeout:  time.Second,
	}, testIdentity(), logger)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	require.Eventually(t, func() bool { return sender.callCount.Load() >= 1 },
		1*time.Second, 10*time.Millisecond)

	require.Eventually(t, func() bool {
		return recorder.containsMessage("clock drift")
	}, 500*time.Millisecond, 10*time.Millisecond,
		"expected a log entry mentioning clock drift")

	cancel()
	<-done
}

// recordingHandler is a minimal slog.Handler that stores rendered messages
// for later assertion. It is safe for concurrent use.
type recordingHandler struct {
	mu       sync.Mutex
	messages []string
}

func newRecordingHandler() *recordingHandler {
	return &recordingHandler{}
}

func (r *recordingHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }
func (r *recordingHandler) Handle(_ context.Context, record slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.messages = append(r.messages, record.Message)
	return nil
}
func (r *recordingHandler) WithAttrs(_ []slog.Attr) slog.Handler { return r }
func (r *recordingHandler) WithGroup(_ string) slog.Handler      { return r }

func (r *recordingHandler) containsMessage(substr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.messages {
		if strings.Contains(m, substr) {
			return true
		}
	}
	return false
}

// TestLoop_LogsHeartbeatPerTickAtDebug verifies that each successful
// heartbeat send produces a debug log line. Operators chasing a
// connectivity bug raise the level to debug and need to see proof the
// loop is alive — without per-tick logging the only signal was the
// clock-drift warn, which never fires under steady NTP.
func TestLoop_LogsHeartbeatPerTickAtDebug(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{}
	sampler := &fakeSampler{}
	sampler.set(Snapshot{UptimeSeconds: 99, TenantCount: 3}, nil)

	recorder := newRecordingHandler()
	// Wrap so the loop sees a logger that is permissive at debug.
	logger := slog.New(&levelGate{handler: recorder, level: slog.LevelDebug})

	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: time.Hour, // initial-only send during the test
		Timeout:  time.Second,
	}, testIdentity(), logger)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	require.Eventually(t, func() bool { return sender.callCount.Load() >= 1 },
		1*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		return recorder.containsMessage("heartbeat sent")
	}, 500*time.Millisecond, 10*time.Millisecond,
		"a successful heartbeat must produce a per-tick debug log so operators can see the loop is alive")

	cancel()
	<-done
}

// TestLoop_NoPerTickLogAtInfo guards the *level* gating: at info, the
// per-tick line must stay silent so a 15s heartbeat doesn't flood the
// journal. If this regresses, every production deployment will start
// shipping ~5760 spurious info records per agent per day.
func TestLoop_NoPerTickLogAtInfo(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{}
	sampler := &fakeSampler{}

	recorder := newRecordingHandler()
	logger := slog.New(&levelGate{handler: recorder, level: slog.LevelInfo})

	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: time.Hour,
		Timeout:  time.Second,
	}, testIdentity(), logger)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	require.Eventually(t, func() bool { return sender.callCount.Load() >= 1 },
		1*time.Second, 10*time.Millisecond)
	// Allow the debug log point to be reached.
	time.Sleep(50 * time.Millisecond)

	assert.False(t, recorder.containsMessage("heartbeat sent"),
		"per-tick heartbeat log must be debug-only — info-level deployments would otherwise flood the journal")

	cancel()
	<-done
}

// levelGate wraps a handler with a minimum slog.Level. Mirrors what
// slog.NewJSONHandler does in production via HandlerOptions.Level.
type levelGate struct {
	handler slog.Handler
	level   slog.Level
}

func (g *levelGate) Enabled(_ context.Context, l slog.Level) bool { return l >= g.level }
func (g *levelGate) Handle(ctx context.Context, r slog.Record) error {
	return g.handler.Handle(ctx, r)
}
func (g *levelGate) WithAttrs(attrs []slog.Attr) slog.Handler { return g }
func (g *levelGate) WithGroup(_ string) slog.Handler          { return g }

func TestSendOnceCarriesDNSCluster(t *testing.T) {
	t.Parallel()

	ident := &panelv1.DNSClusterIdentity{
		TlsPin:      []byte{1, 2, 3},
		KnotVersion: "3.4.6",
		State:       panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_STANDALONE,
	}
	tests := []struct {
		name      string
		provider  DNSClusterIdentityProvider
		sampleErr error
		want      *panelv1.DNSClusterIdentity
	}{
		{name: "nil provider leaves the field unset"},
		{name: "provider value reaches the request", provider: func(context.Context) *panelv1.DNSClusterIdentity { return ident }, want: ident},
		{
			name:      "sample failure still carries the identity",
			provider:  func(context.Context) *panelv1.DNSClusterIdentity { return ident },
			sampleErr: errors.New("tenant count unavailable"),
			want:      ident,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := &fakeSender{}
			sampler := &fakeSampler{}
			sampler.set(Snapshot{UptimeSeconds: 1}, tt.sampleErr)
			loop, err := NewLoop(sender, sampler, LoopConfig{Interval: time.Hour, Timeout: time.Second}, testIdentity(), quietLogger())
			require.NoError(t, err)
			loop.WithDNSClusterIdentity(tt.provider)

			loop.sendOnce(context.Background())

			reqs := sender.snapshot()
			require.Len(t, reqs, 1)
			if tt.want == nil {
				assert.Nil(t, reqs[0].DnsCluster)
				return
			}
			assert.True(t, proto.Equal(tt.want, reqs[0].GetDnsCluster()))
		})
	}
}

// A slow DNS probe gets at most half the send timeout, so the heartbeat
// itself still goes out within its deadline.
func TestSendOnceBoundsDNSClusterProvider(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{}
	sampler := &fakeSampler{}
	loop, err := NewLoop(sender, sampler, LoopConfig{Interval: time.Hour, Timeout: 200 * time.Millisecond}, testIdentity(), quietLogger())
	require.NoError(t, err)
	var remaining time.Duration
	loop.WithDNSClusterIdentity(func(ctx context.Context) *panelv1.DNSClusterIdentity {
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		remaining = time.Until(deadline)
		<-ctx.Done()
		return &panelv1.DNSClusterIdentity{Reason: "probe timed out"}
	})

	loop.sendOnce(context.Background())

	assert.LessOrEqual(t, remaining, 100*time.Millisecond)
	reqs := sender.snapshot()
	require.Len(t, reqs, 1)
	assert.Equal(t, "probe timed out", reqs[0].GetDnsCluster().GetReason())
}

func TestDNSProbeReservesRemainingHeartbeatBudget(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name          string
		sampleDelay   time.Duration
		callerTimeout time.Duration
	}{
		{name: "slow sampling", sampleDelay: 600 * time.Millisecond, callerTimeout: time.Second},
		{name: "short caller deadline", callerTimeout: 200 * time.Millisecond},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), tt.callerTimeout)
			defer cancel()
			sampler, err := NewStandardSampler(time.Now(), TenantCounterFunc(func() (int32, error) {
				if tt.sampleDelay > 0 {
					select {
					case <-time.After(tt.sampleDelay):
					case <-ctx.Done():
						return 0, ctx.Err()
					}
				}
				return 0, nil
			}), nil)
			require.NoError(t, err)
			sendDeadline, _ := ctx.Deadline()
			sender := &budgetSender{}
			loop, err := NewLoop(sender, sampler, LoopConfig{Interval: time.Hour, Timeout: time.Second}, testIdentity(), quietLogger())
			require.NoError(t, err)
			loop.WithDNSClusterIdentity(func(probeCtx context.Context) *panelv1.DNSClusterIdentity {
				now := time.Now()
				deadline, ok := probeCtx.Deadline()
				require.True(t, ok)
				assert.LessOrEqual(t, deadline.Sub(now), sendDeadline.Sub(now)/2+5*time.Millisecond)
				<-probeCtx.Done()
				return &panelv1.DNSClusterIdentity{Reason: "probe timed out"}
			})

			loop.sendOnce(ctx)

			require.True(t, sender.called)
			require.NoError(t, sender.contextErr, "DNS probing must leave time for the heartbeat RPC")
			assert.Positive(t, sender.remaining)
		})
	}
}

type budgetSender struct {
	called     bool
	contextErr error
	remaining  time.Duration
}

func (s *budgetSender) Heartbeat(ctx context.Context, _ *panelv1.HeartbeatRequest, _ ...grpc.CallOption) (*panelv1.HeartbeatResponse, error) {
	s.called = true
	s.contextErr = ctx.Err()
	deadline, _ := ctx.Deadline()
	s.remaining = time.Until(deadline)
	return &panelv1.HeartbeatResponse{}, s.contextErr
}

// The provider budget is half of what is left after sampling, never more
// than half the send timeout, and the provider still answers (from cache)
// when almost nothing is left.
func TestDNSProbeBudgetAfterSlowSampling(t *testing.T) {
	t.Parallel()

	// Sampling leaves about 150 ms, so the probe budget (half of it) stays
	// under the 100 ms floor while a loaded runner still meets the RPC deadline.
	const timeout = time.Second
	sender := &budgetSender{}
	sampler, err := NewStandardSampler(time.Now(), TenantCounterFunc(func() (int32, error) {
		time.Sleep(850 * time.Millisecond)
		return 0, nil
	}), nil)
	require.NoError(t, err)
	loop, err := NewLoop(sender, sampler, LoopConfig{Interval: time.Hour, Timeout: timeout}, testIdentity(), quietLogger())
	require.NoError(t, err)
	var budget time.Duration
	loop.WithDNSClusterIdentity(func(ctx context.Context) *panelv1.DNSClusterIdentity {
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		budget = time.Until(deadline)
		return &panelv1.DNSClusterIdentity{Reason: "cached"}
	})

	loop.sendOnce(context.Background())

	assert.Less(t, budget, 100*time.Millisecond, "too small to probe; the provider answers from cache")
	assert.LessOrEqual(t, budget, timeout/2)
	require.True(t, sender.called)
	require.NoError(t, sender.contextErr)
}
