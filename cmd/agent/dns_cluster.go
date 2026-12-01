package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/host"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// capabilityDNSCluster is the heartbeat token for the ApplyDNSCluster RPC.
// It means the RPC is supported, not that the node is ready; readiness rides
// the heartbeat's dns_cluster message. Wire contract with the panel.
const capabilityDNSCluster = "dns_cluster_v1"

// The cluster applier's dependencies, checked structurally here because
// dnscluster imports none of these packages.
var (
	_ dnscluster.KnotCluster       = (*knot.Provisioner)(nil)
	_ dnscluster.CSMCluster        = host.CSMDNSCluster{}
	_ dnscluster.ListenerRestarter = (*knot.Listener)(nil)
	_ dnscluster.ClusterProber     = (*dnscluster.TLSProber)(nil)
	_ server.ClusterApplier        = (*dnscluster.Applier)(nil)
	_ knot.ZoneRoles               = (*dnscluster.Applier)(nil)
	_ solver.SecondaryZones        = (*dnscluster.Applier)(nil)
	_ knot.ZoneRoles               = enrollmentZoneRoles{}
)

// clusterEnrollment reads the DNS cluster enrollment marker for the update
// paths, which refuse a downgrade below 1.2.0 on an enrolled node.
func clusterEnrollment(db *state.Store) func() (bool, error) {
	return func() (bool, error) { return dnscluster.ReadEnrolled(db) }
}

// enrollmentZoneRoles guards zone writes until the cluster applier is
// wired in its place: a never-enrolled node has no cluster zones, while an
// enrolled node, or one whose marker is unreadable, refuses the write.
type enrollmentZoneRoles struct{ db *state.Store }

func (r enrollmentZoneRoles) IsManaged(string) (bool, error)   { return false, r.standalone() }
func (r enrollmentZoneRoles) IsSecondary(string) (bool, error) { return false, r.standalone() }

func (r enrollmentZoneRoles) standalone() error {
	enrolled, err := dnscluster.ReadEnrolled(r.db)
	if err == nil && enrolled {
		err = errors.New("dns cluster roles are unavailable on this enrolled node")
	}
	return err
}

// dnsPrerequisiteTTL is how long a prerequisite probe is reused, and how long
// a probe that timed out backs off. Each probe runs knotd and csm, and the
// heartbeat fires every 15 seconds by default.
const dnsPrerequisiteTTL = 60 * time.Second

// dnsPrerequisiteMaxAge bounds how long the last completed probe is reported
// while later probes keep timing out.
const dnsPrerequisiteMaxAge = 10 * time.Minute

// dnsMinProbeBudget is the least time a probe needs; below it no command is
// run and the beat is answered from the last completed probe.
const dnsMinProbeBudget = 100 * time.Millisecond

// prerequisiteTimedOut is reported when no completed probe is recent enough.
const prerequisiteTimedOut = "prerequisite check timed out"

// prerequisitePending is reported while the first probe since the agent
// started is still running.
const prerequisitePending = "prerequisite check pending"

// dnsSecondaryMonitoring reports whether this node has secondary zones to
// watch for expiry. Without the cluster store (state key unavailable) it
// fails closed: expiry is reported rather than hidden.
func dnsSecondaryMonitoring(st *dnscluster.Store) func() bool {
	if st == nil {
		return func() bool { return true }
	}
	return st.HasSecondaries
}

// dnsZoneAlertProvider reports secondary zones near their SOA expire while
// active says the node has secondaries.
func dnsZoneAlertProvider(health func(context.Context) ([]knot.ZoneHealthInfo, error), active func() bool) server.AlertProvider {
	return func() []*agentv1.AlertDetail {
		if !active() {
			return nil
		}
		zones, err := health(context.Background())
		if err != nil {
			return []*agentv1.AlertDetail{{
				Source:   "dns",
				Message:  fmt.Sprintf("DNS health check failed: %v", err),
				Severity: agentv1.Severity_SEVERITY_WARNING,
			}}
		}
		var alerts []*agentv1.AlertDetail
		for _, z := range zones {
			if z.Expiring() {
				alerts = append(alerts, &agentv1.AlertDetail{
					Source:   "dns",
					Message:  fmt.Sprintf("zone %s expires in %ds; transfer from primary may be failing", z.Zone, z.ExpiresIn),
					Severity: agentv1.Severity_SEVERITY_CRITICAL,
				})
			}
		}
		return alerts
	}
}

// dnsTransferPinReader reads the transfer pin at path with read (normally
// host.ReadKnotTransferPin) and maps a key knot does not own to
// dnscluster.ErrIdentityNotKnotOwned.
func dnsTransferPinReader(read func(string) ([]byte, error), path string) func() ([]byte, error) {
	return func() ([]byte, error) {
		pin, err := read(path)
		if errors.Is(err, host.ErrKnotTLSKeyNotKnotOwned) {
			return nil, fmt.Errorf("%w: %w", dnscluster.ErrIdentityNotKnotOwned, err)
		}
		return pin, err
	}
}

// checkDNSPrerequisites probes this host's Knot, CSM and transfer identity.
func checkDNSPrerequisites(ctx context.Context) dnscluster.Prerequisites {
	return dnscluster.CheckPrerequisites(ctx, platform.NewRealExecutor(), host.RunCSM,
		dnsTransferPinReader(host.ReadKnotTransferPin, host.KnotTLSKeyPath))
}

// dnsClusterIdentity caches the node's DNS prerequisite probe; the cluster
// applier reads it through prerequisites for applies and the heartbeat.
type dnsClusterIdentity struct {
	check func(context.Context) dnscluster.Prerequisites
	now   func() time.Time

	mu        sync.Mutex
	probe     chan struct{}            // closed when the probe running outside mu ends; nil if none runs
	attempted time.Time                // last probe started with enough budget
	goodAt    time.Time                // last probe that completed
	good      dnscluster.Prerequisites // result of that probe
}

func newDNSClusterIdentity(check func(context.Context) dnscluster.Prerequisites) *dnsClusterIdentity {
	return &dnsClusterIdentity{check: check, now: time.Now}
}

// prerequisites probes again once the last attempt is dnsPrerequisiteTTL
// old and ctx leaves at least dnsMinProbeBudget. A probe cut short by ctx says
// nothing about the host (every later exec fails at once), so only completed
// probes are kept, and a timed-out one still backs off a full TTL so a hung
// binary is not run on every beat. The last completed result is reported
// for dnsPrerequisiteMaxAge, then only the timeout. The probe runs without
// the lock: a caller that finds one in flight, such as the heartbeat while
// an apply probes with its five-minute budget, answers from the cache. Until
// a first probe completes there is no cache, so the caller waits for the one
// in flight within its own budget and otherwise reports it pending.
func (d *dnsClusterIdentity) prerequisites(ctx context.Context) dnscluster.Prerequisites {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	due := d.probe == nil && (d.attempted.IsZero() || now.Sub(d.attempted) >= dnsPrerequisiteTTL)
	deadline, bounded := ctx.Deadline()
	switch {
	case due && ctx.Err() == nil && (!bounded || time.Until(deadline) >= dnsMinProbeBudget):
		done := make(chan struct{})
		d.attempted, d.probe = now, done
		d.mu.Unlock()
		p := d.check(ctx)
		d.mu.Lock()
		d.probe = nil
		close(done)
		// The probe may cross the cached result's expiry. Timestamp a
		// completed result and evaluate freshness at the time we answer.
		now = d.now()
		if ctx.Err() == nil {
			d.good, d.goodAt = p, now
		}
	case d.probe != nil && d.goodAt.IsZero():
		running := d.probe
		d.mu.Unlock()
		select {
		case <-running:
		case <-ctx.Done():
		}
		d.mu.Lock()
		now = d.now()
		if d.goodAt.IsZero() && d.probe == running {
			return dnscluster.Prerequisites{Pending: true, Missing: []string{prerequisitePending}}
		}
	}
	if d.goodAt.IsZero() || now.Sub(d.goodAt) > dnsPrerequisiteMaxAge {
		return dnscluster.Prerequisites{Missing: []string{prerequisiteTimedOut}}
	}
	return d.good
}
