package control

import (
	"context"
	"errors"
	"fmt"
	"time"

	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"
)

// TenantCounter reports how many tenants the agent is currently managing.
// It is a narrow interface so the control package does not have to import
// the orchestrator or state packages directly; main.go wires a concrete
// implementation backed by the agent's local desired-state store.
type TenantCounter interface {
	TenantCount() (int32, error)
}

// TenantCounterFunc adapts a plain function to the TenantCounter
// interface so main.go can wire a closure without defining a struct.
type TenantCounterFunc func() (int32, error)

// TenantCount calls the wrapped function.
func (f TenantCounterFunc) TenantCount() (int32, error) { return f() }

// LoadReader produces a point-in-time HostLoad snapshot. nil readers
// are supported — the StandardSampler treats nil as "this deployment
// does not sample load" and leaves snap.Load.Populated=false so the
// panel records "unknown" rather than zero.
type LoadReader interface {
	Read(ctx context.Context) (HostLoad, error)
}

// CapabilityProber reports the optional host features this node can
// currently serve, as stable lowercase tokens ("waf"). It is a narrow
// interface for the same reason TenantCounter is: main.go wires the real
// host checks without the control package importing the provisioners.
//
// Probes must be cheap and read-only — one runs per heartbeat — and must
// answer "not available" on any doubt, because the panel gates
// tenant-facing controls on the result.
type CapabilityProber interface {
	Capabilities() []string
}

// CapabilityProberFunc adapts a plain function to CapabilityProber.
type CapabilityProberFunc func() []string

// Capabilities calls the wrapped function.
func (f CapabilityProberFunc) Capabilities() []string { return f() }

// DNSClusterIdentityProvider reports the node's DNS cluster identity for
// the heartbeat. It must answer within ctx and report unmet prerequisites in
// the message, never by failing: the heartbeat is the liveness signal. ctx
// may be nearly or already expired; the provider then answers from what it
// already knows without running commands.
type DNSClusterIdentityProvider func(ctx context.Context) *panelv1.DNSClusterIdentity

// StandardSampler is the production Sampler used by the heartbeat loop.
// It reports uptime against a process-start time, tenant count via a
// TenantCounter, and host load via a LoadReader.
type StandardSampler struct {
	start   time.Time
	tenants TenantCounter
	load    LoadReader       // may be nil
	caps    CapabilityProber // may be nil
	now     func() time.Time
}

// NewStandardSampler builds a StandardSampler. start should be captured
// once at process startup (typically at the top of main.run). Passing a
// nil TenantCounter is a programming error and is rejected here rather
// than producing a subtle zero-tenant heartbeat at runtime. A nil
// LoadReader is supported and results in Load.Populated=false.
func NewStandardSampler(start time.Time, tenants TenantCounter, load LoadReader) (*StandardSampler, error) {
	if tenants == nil {
		return nil, errors.New("control: tenant counter is required")
	}
	return &StandardSampler{
		start:   start,
		tenants: tenants,
		load:    load,
		now:     time.Now,
	}, nil
}

// WithCapabilityProber wires the host capability probe. Nil (the default)
// means the node reports no optional features.
func (s *StandardSampler) WithCapabilityProber(prober CapabilityProber) *StandardSampler {
	s.caps = prober
	return s
}

// Sample gathers the current Snapshot. Counter and load errors are
// wrapped and returned, but a partial Snapshot (with uptime populated)
// is always returned so the heartbeat loop can still send a
// liveness-only beat when host metrics are unavailable.
func (s *StandardSampler) Sample(ctx context.Context) (Snapshot, error) {
	uptime := s.now().Sub(s.start)
	if uptime < 0 {
		// Clock jumped backwards; do not report a negative value.
		uptime = 0
	}
	snap := Snapshot{UptimeSeconds: int64(uptime.Seconds())}

	count, err := s.tenants.TenantCount()
	if err != nil {
		return snap, fmt.Errorf("count tenants: %w", err)
	}
	snap.TenantCount = count

	if s.load != nil {
		load, err := s.load.Read(ctx)
		if err != nil {
			// Load is best-effort — surface the error but keep the
			// rest of the snapshot usable.
			return snap, fmt.Errorf("read host load: %w", err)
		}
		snap.Load = load
	}
	if s.caps != nil {
		snap.Capabilities = s.caps.Capabilities()
	}
	return snap, nil
}
