package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/dnscluster"
	"github.com/pidginhost/ph-panel-agent/internal/host"
	"github.com/pidginhost/ph-panel-agent/internal/knotctl"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/ph-panel-agent/internal/server"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const (
	// knotRestartWait bounds how long a listener restart waits for knotd.
	knotRestartWait = 30 * time.Second
	knotRestartPoll = 200 * time.Millisecond
)

// clusterApplierRef hands the DNS cluster applier to the ACME solver and
// pre-check, which main builds before it. Until set, the enrollment marker
// answers: a never-enrolled node keeps standalone behaviour, an enrolled
// one (or an unreadable marker) refuses.
type clusterApplierRef struct {
	applier  atomic.Pointer[dnscluster.Applier]
	fallback enrollmentZoneRoles
}

func newClusterApplierRef(db *state.Store) *clusterApplierRef {
	return &clusterApplierRef{fallback: enrollmentZoneRoles{db: db}}
}

func (r *clusterApplierRef) set(a *dnscluster.Applier) { r.applier.Store(a) }

// IsSecondary implements solver.SecondaryZones.
func (r *clusterApplierRef) IsSecondary(zone string) (bool, error) {
	if a := r.applier.Load(); a != nil {
		return a.IsSecondary(zone)
	}
	return r.fallback.IsSecondary(zone)
}

// PublisherAddrs is the ACME pre-check's publisher set.
func (r *clusterApplierRef) PublisherAddrs() (uint64, []netip.Addr, bool, error) {
	if a := r.applier.Load(); a != nil {
		return a.PublisherAddrs()
	}
	return 0, nil, false, r.fallback.standalone()
}

// tenantPrimaryZones lists this node's tenant zones from desired state,
// lower-case without the trailing dot. Suspension keeps a tenant's zones.
// A static node makes no zone for a domain without DNS records, so there a
// domain counts only with records or a recorded zone. A record that cannot be
// read is an error, as an unreadable state is: the cluster must neither take
// over nor purge a zone that may be a tenant's.
func tenantPrimaryZones(db *state.Store) func(context.Context) ([]string, error) {
	return func(context.Context) ([]string, error) {
		ds, err := orchestrator.LoadDesiredState(db)
		if err != nil {
			return nil, err
		}
		profile, err := db.NodeProfile()
		if err != nil {
			return nil, fmt.Errorf("read node profile: %w", err)
		}
		static := profile == config.ProfileStatic
		var recorded map[string]bool
		if static {
			if recorded, err = orchestrator.RecordedZones(db); err != nil {
				return nil, err
			}
		}
		var zones []string
		for _, t := range ds.GetTenants() {
			for _, d := range t.GetDomains() {
				name := strings.ToLower(strings.TrimSuffix(d.GetName(), "."))
				if static && len(d.GetDnsRecords()) == 0 && !recorded[name] {
					continue
				}
				zones = append(zones, name)
			}
		}
		slices.Sort(zones)
		return slices.Compact(zones), nil
	}
}

// tenantZoneCheck reports whether a zone belongs to a local tenant; a
// cluster purge refuses such a zone, and refuses any zone on a read error.
func tenantZoneCheck(zones func(context.Context) ([]string, error)) func(string) (bool, error) {
	return func(zone string) (bool, error) {
		list, err := zones(context.Background())
		if err != nil {
			return false, fmt.Errorf("read tenant zones: %w", err)
		}
		return slices.Contains(list, strings.ToLower(strings.TrimSuffix(zone, "."))), nil
	}
}

// restartKnot restarts knotd for a transfer listener change and returns
// once knotc reaches the new daemon, so the listener check that follows
// sees it serving.
func restartKnot(exec platform.Executor, wait, poll time.Duration) func(context.Context) error {
	return func(ctx context.Context) error {
		res, err := exec.Run(ctx, "systemctl", "restart", "knot")
		if err == nil && res.ExitCode != 0 {
			err = fmt.Errorf("exit %d: %s", res.ExitCode, knotctl.Output(res))
		}
		if err != nil {
			return fmt.Errorf("systemctl restart knot: %w", err)
		}
		ctx, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		for {
			if res, err := exec.Run(ctx, "knotc", "status"); err == nil && res.ExitCode == 0 {
				return nil
			}
			t := time.NewTimer(poll)
			select {
			case <-ctx.Done():
				t.Stop()
				return fmt.Errorf("knotd did not answer after the restart: %w", ctx.Err())
			case <-t.C:
			}
		}
	}
}

// newDNSClusterApplier builds the applier on the Knot provisioner and points
// the provisioner's ownership, template and zone guards at it. st is nil
// when the state key is unavailable: the enrollment marker then tells a
// never-enrolled node (standalone) from an enrolled one (fail closed).
// restart nil means systemd's knot unit.
func newDNSClusterApplier(prov *knot.Provisioner, db *state.Store, st *dnscluster.Store, selfID string,
	prereq func(context.Context) dnscluster.Prerequisites, restart func(context.Context) error) *dnscluster.Applier {
	if restart == nil {
		restart = restartKnot(platform.NewRealExecutor(), knotRestartWait, knotRestartPoll)
	}
	tenants := tenantPrimaryZones(db)
	listener := knot.NewListener(prov, restart, func() ([]byte, error) { return host.ReadKnotTLSPin(host.KnotTLSKeyPath) })
	a := dnscluster.NewApplier(st, prov, host.CSMDNSCluster{}, listener, dnscluster.NewTLSProber(), tenants, prereq, selfID, slog.Default())
	if st == nil {
		a = a.WithEnrollmentReader(clusterEnrollment(db))
	} else {
		prov.WithOwnershipStore(st)
	}
	prov.WithTenantZones(tenantZoneCheck(tenants)).WithPrimaryTemplate(a.PrimaryTemplate).WithZoneRoles(a)
	return a
}

// startDNSCluster serves the applier's RPCs, hands it to the ACME side,
// resumes an interrupted generation and starts the periodic verification
// as an agent worker, which stops and joins it on shutdown. Call it before
// svc serves.
func startDNSCluster(goWorker func(func(context.Context)), a *dnscluster.Applier,
	svc interface{ WithClusterApplier(server.ClusterApplier) }, ref *clusterApplierRef) {
	svc.WithClusterApplier(a)
	ref.set(a)
	if err := a.Resume(context.Background()); err != nil {
		slog.Error("dns cluster resume failed; the node reports blocked and refuses cluster changes", "error", err)
	}
	goWorker(func(ctx context.Context) { _ = a.Run(ctx) })
}

// recoverKnotBeforeHostBootstrap closes transactions from an earlier process
// before host setup opens its own configuration transactions. Ownership does
// not need the cluster applier or a registered agent ID. With an unavailable
// state key, tenant zones can still recover; cluster zones remain untouched.
func recoverKnotBeforeHostBootstrap(ctx context.Context, exec platform.Executor, db *state.Store, enc *state.Encryptor) error {
	p := knot.NewProvisioner(exec).WithTenantZones(tenantZoneCheck(tenantPrimaryZones(db)))
	st, err := dnscluster.NewStore(db, enc)
	if err == nil {
		p.WithOwnershipStore(st)
	}
	return errors.Join(err, p.AbortStaleZoneTransactions(ctx))
}
