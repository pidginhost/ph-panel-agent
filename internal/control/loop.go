// Package control implements the agent's client-side of the panel's
// Control service. This is the only persistent outbound gRPC direction in
// the agent: the agent dials the panel over mTLS and reports liveness
// (Heartbeat) and, in later phases, runtime events.
//
// The package is split into two concerns:
//
//   - Loop: a long-running goroutine that sends periodic heartbeats. It
//     depends only on the small Sender and Sampler interfaces so its
//     behaviour is unit-testable without any network I/O.
//
//   - Client (client.go): the production wiring that dials the panel and
//     surfaces a generated gRPC client satisfying Sender.
//
// Two interfaces exist so that tests can drive the loop with in-memory
// fakes while production code uses the real gRPC client.
package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	panelv1 "github.com/pidginhost/ph-panel-agent/gen/proto/panel/v1"
)

// clockDriftThreshold is the absolute skew between agent and panel wall
// clocks at which the loop emits a warning. Drift larger than this is
// likely to cause downstream problems (cert validity windows, token
// expiry, log ordering) and should be investigated.
const clockDriftThreshold = 30 * time.Second

// Sender is the subset of the generated panel.v1.ControlServiceClient
// that the heartbeat loop consumes. Keeping it as a narrow interface
// (matching the generated method signature exactly so no shim is needed)
// means tests can substitute an in-memory fake without standing up a
// real gRPC server.
type Sender interface {
	Heartbeat(ctx context.Context, req *panelv1.HeartbeatRequest, opts ...grpc.CallOption) (*panelv1.HeartbeatResponse, error)
}

// Sampler produces a point-in-time Snapshot embedded in each heartbeat.
// Production code wires a StandardSampler that reads real system state;
// tests use a fake with canned values.
type Sampler interface {
	Sample(ctx context.Context) (Snapshot, error)
}

// Snapshot is the runtime data the heartbeat loop attaches to each
// outbound request.
type Snapshot struct {
	// UptimeSeconds is the number of seconds the agent process has been
	// running. Monotonic with respect to the process; not affected by
	// wall-clock adjustments.
	UptimeSeconds int64

	// TenantCount is the number of tenants the agent is currently
	// managing according to its local state store.
	TenantCount int32

	// Load is the current host-level load snapshot. Zero-value Load
	// means "not sampled"; the loop translates that into an unset
	// HostLoad sub-message so the panel can distinguish "zero load
	// observed" from "sampler not available".
	Load HostLoad

	// Capabilities are the optional host features this node can currently
	// serve, as stable lowercase tokens ("waf"). Empty means none, which
	// is also what a failed sample reports: the panel gates tenant-facing
	// controls on this list, so "unknown" must read as "not available"
	// rather than briefly offering a control the node would reject.
	Capabilities []string
}

// HostLoad mirrors panel.v1.HostLoad. Unit tests exercise the pure
// Snapshot shape without importing the wire-format proto.
type HostLoad struct {
	CPUPct         float64
	MemPct         float64
	DiskPct        float64
	CPUCount       int32
	MemTotalBytes  uint64
	DiskTotalBytes uint64
	Storage        []storageUsage

	// Populated is true when the sampler successfully collected the
	// values above. When false, the loop omits the Load field on the
	// wire entirely so the panel treats it as "unknown" rather than
	// storing zero percentages as real observations.
	Populated bool
}

// Identity is the agent's stable identity as presented in each heartbeat.
// It is assembled once at process start from config, build-time ldflags,
// and the agent's provisioned certificate.
type Identity struct {
	// NodeID is the stable identifier of this agent/node. It MUST match
	// the SAN of the mTLS client certificate — the panel rejects
	// heartbeats where the two disagree.
	NodeID string

	// AgentVersion is the semantic version of the binary (e.g. "v0.7.3").
	AgentVersion string

	// BuildHash is the short git commit hash the binary was built from.
	// Empty is acceptable (e.g. for ad-hoc builds); the panel treats it
	// as an informational field only.
	BuildHash string
}

// LoopConfig controls the heartbeat cadence.
type LoopConfig struct {
	// Interval is how often a heartbeat is sent. Must be > 0.
	Interval time.Duration

	// Timeout is the per-RPC deadline. Must be > 0 and must not exceed
	// Interval — a send that takes longer than the tick rate would queue
	// up heartbeats behind a slow panel, defeating the liveness signal.
	Timeout time.Duration
}

// Loop sends periodic heartbeats to the panel until its context is
// canceled. A Loop is safe to construct but not safe to Run more than
// once; construct a new Loop if you need to restart.
type Loop struct {
	sender   Sender
	sampler  Sampler
	config   LoopConfig
	identity Identity
	logger   *slog.Logger
	now      func() time.Time // overrideable for tests; production uses time.Now

	dnsCluster DNSClusterIdentityProvider // may be nil
}

// NewLoop constructs a Loop and validates its dependencies up front so
// misconfiguration surfaces at startup rather than at the first tick.
func NewLoop(sender Sender, sampler Sampler, cfg LoopConfig, ident Identity, logger *slog.Logger) (*Loop, error) {
	if sender == nil {
		return nil, errors.New("control: sender is required")
	}
	if sampler == nil {
		return nil, errors.New("control: sampler is required")
	}
	if logger == nil {
		return nil, errors.New("control: logger is required")
	}
	if cfg.Interval <= 0 {
		return nil, fmt.Errorf("control: interval must be positive, got %s", cfg.Interval)
	}
	if cfg.Timeout <= 0 {
		return nil, fmt.Errorf("control: timeout must be positive, got %s", cfg.Timeout)
	}
	if cfg.Timeout > cfg.Interval {
		return nil, fmt.Errorf("control: timeout %s must not exceed interval %s", cfg.Timeout, cfg.Interval)
	}
	if ident.NodeID == "" {
		return nil, errors.New("control: identity.NodeID is required")
	}
	return &Loop{
		sender:   sender,
		sampler:  sampler,
		config:   cfg,
		identity: ident,
		logger:   logger,
		now:      time.Now,
	}, nil
}

// WithDNSClusterIdentity wires the DNS cluster identity reported on each
// beat. Nil (the default) leaves the heartbeat's dns_cluster unset.
func (l *Loop) WithDNSClusterIdentity(p DNSClusterIdentityProvider) *Loop {
	l.dnsCluster = p
	return l
}

// Run blocks the caller, sending heartbeats on the configured interval
// until ctx is canceled. It always returns nil error-wise (transient
// failures are logged and swallowed) so callers can run it in a
// fire-and-forget goroutine during agent startup.
//
// The first heartbeat is sent immediately on entry rather than after
// Interval, so the panel learns of a freshly started agent promptly.
func (l *Loop) Run(ctx context.Context) {
	l.sendOnce(ctx)

	ticker := time.NewTicker(l.config.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			l.sendOnce(ctx)
		}
	}
}

// sendOnce performs a single sample-and-send cycle. It is resilient to
// every class of failure: a sampler error still produces a heartbeat
// (with zero metrics) because the panel's liveness decision depends on
// *receiving* a heartbeat, not on the metric payload being complete.
func (l *Loop) sendOnce(ctx context.Context) {
	sendCtx, cancel := context.WithTimeout(ctx, l.config.Timeout)
	defer cancel()

	snap, err := l.sampler.Sample(sendCtx)
	if err != nil {
		l.logger.Warn("heartbeat sample failed; sending liveness-only heartbeat",
			"error", err,
		)
		snap = Snapshot{}
	}

	req := &panelv1.HeartbeatRequest{
		NodeId:        l.identity.NodeID,
		AgentVersion:  l.identity.AgentVersion,
		BuildHash:     l.identity.BuildHash,
		UptimeSeconds: snap.UptimeSeconds,
		TenantCount:   snap.TenantCount,
		SentAt:        timestamppb.New(l.now()),
		Capabilities:  snap.Capabilities,
	}
	if l.dnsCluster != nil {
		// Sampling and the caller's deadline may have consumed most of the
		// timeout. Reserve half the remaining budget for the heartbeat RPC.
		// A short or expired budget still asks the provider, which must then
		// answer without running commands.
		deadline, _ := sendCtx.Deadline() // WithTimeout above always sets one.
		budget := min(l.config.Timeout/2, time.Until(deadline)/2)
		idCtx, idCancel := context.WithTimeout(sendCtx, budget)
		req.DnsCluster = l.dnsCluster(idCtx)
		idCancel()
	}
	if snap.Load.Populated {
		req.Load = &panelv1.HostLoad{
			CpuPct:         snap.Load.CPUPct,
			MemPct:         snap.Load.MemPct,
			DiskPct:        snap.Load.DiskPct,
			CpuCount:       snap.Load.CPUCount,
			MemTotalBytes:  snap.Load.MemTotalBytes,
			DiskTotalBytes: snap.Load.DiskTotalBytes,
		}
		for _, v := range snap.Load.Storage {
			req.Load.Storage = append(req.Load.Storage, &panelv1.StorageVolume{
				Roles: v.Roles, UsedBytes: v.UsedBytes, AvailableBytes: v.AvailableBytes,
				UsedInodes: v.UsedInodes, FreeInodes: v.FreeInodes, Unavailable: v.Unavailable,
			})
		}
	}

	resp, err := l.sender.Heartbeat(sendCtx, req)
	if err != nil {
		l.logger.Warn("heartbeat send failed",
			"error", err,
			"node_id", l.identity.NodeID,
		)
		return
	}

	// Per-tick debug log. Enabled at debug level only — at info this
	// would flood the journal at one record per heartbeat interval (15s
	// default), but a debug build chasing a connectivity issue needs to
	// see that the loop is alive and what payload it just shipped.
	l.logger.Debug("heartbeat sent",
		"node_id", l.identity.NodeID,
		"uptime_seconds", req.UptimeSeconds,
		"tenant_count", req.TenantCount,
		"load_populated", req.Load != nil,
	)

	l.checkClockDrift(resp)
}

// checkClockDrift compares the panel's reported receive time against the
// agent's local clock and warns on significant skew. Drift can indicate
// ntpd trouble on either side and will cause downstream issues
// (certificate validation windows, token expiry) if left unchecked.
func (l *Loop) checkClockDrift(resp *panelv1.HeartbeatResponse) {
	if resp == nil || resp.ServerTime == nil {
		return
	}
	skew := l.now().Sub(resp.ServerTime.AsTime())
	if skew > clockDriftThreshold || skew < -clockDriftThreshold {
		l.logger.Warn("clock drift between agent and panel exceeds threshold",
			"skew_seconds", skew.Seconds(),
			"threshold_seconds", clockDriftThreshold.Seconds(),
		)
	}
}
