// Package usage holds the per-tenant resource-usage collectors the
// agent runs on a periodic interval and reports back to the panel via
// the control-channel event stream. Disk usage is read from the quota
// backend selected for the host filesystem (VFS repquota or ZFS
// dataset accounting); bandwidth, CPU, process, error, and mailbox
// usage have their own collectors.
//
// The collector is deliberately stateless: each tick re-reads
// authoritative system state, sends one `tenant_usage` event per
// tenant, and exits. The panel deduplicates by event_id so a single
// tick that produces N events is treated as N delivery units rather
// than one batch — that keeps any per-event handling on the panel
// side simple.
package usage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/google/uuid"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Emitter is the narrow interface the collector uses to publish
// `tenant_usage` events. Mirrors the shape of acme.EventEmitter and
// the renewer's contract — a nil emitter disables emission, which
// keeps the collector usable from tests that don't want to wire a
// full event loop.
type Emitter interface {
	Emit(event control.Event)
}

// DiskUsageSource reports per-tenant used bytes keyed by username for
// every tenant on the host filesystem. The quota.Backend selected at
// startup satisfies it, so the reporter is agnostic to whether usage
// comes from repquota (ext4/xfs) or `zfs list` (ZFS).
type DiskUsageSource interface {
	Usage(ctx context.Context) (map[string]uint64, error)
}

// TenantVerifier checks a persisted tenant identity against the current Unix
// account. A state row alone is insufficient proof: older agents could persist
// an unrelated system account after a desired-state username collision.
type TenantVerifier interface {
	LookupUserIDs(ctx context.Context, username string) (uid, gid int, err error)
	TenantUserHomeMatches(ctx context.Context, username, homeDir string) (bool, error)
}

// Reporter is the disk-usage collector. Construct via NewReporter.
type Reporter struct {
	src      DiskUsageSource
	store    *state.Store
	emitter  Emitter
	verifier TenantVerifier

	// Interval bounds tick cadence. Zero defaults to 30 minutes.
	// Disk usage is slow-changing per tenant (a WP install + a few
	// GB of media), so 30 min is plenty for billing and quota-
	// alert evaluation purposes; smaller values just spam events.
	Interval time.Duration
}

// NewReporter builds a Reporter. A nil source, store, or verifier is a
// programming error and surfaces here rather than at the first tick.
func NewReporter(src DiskUsageSource, store *state.Store, emitter Emitter, verifier TenantVerifier) (*Reporter, error) {
	if src == nil {
		return nil, errors.New("usage: nil disk usage source")
	}
	if store == nil {
		return nil, errors.New("usage: nil state store")
	}
	if verifier == nil {
		return nil, errors.New("usage: nil tenant verifier")
	}
	return &Reporter{
		src:      src,
		store:    store,
		emitter:  emitter,
		verifier: verifier,
		Interval: 30 * time.Minute,
	}, nil
}

// Run drives the periodic collection loop until ctx is cancelled.
// Fires once at startup so freshly-booted agents have a baseline
// usage row on the panel without a 30-minute wait.
func (r *Reporter) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = 30 * time.Minute
	}
	if err := r.CollectAndEmit(ctx); err != nil {
		slog.Warn("usage collector: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.CollectAndEmit(ctx); err != nil {
				slog.Warn("usage collector: tick failed", "error", err)
			}
		}
	}
}

// CollectAndEmit runs one collection pass: reads the agent's local desired
// state, retains only persisted identities that still match the current Unix
// account, queries the quota backend for used bytes, joins by username, and
// emits one tenant_usage event per tenant. Rechecking uid, gid, and home keeps
// stale state and unrelated accounts from a root-filesystem repquota report
// from becoming tenants through a username collision. Tenants not yet
// provisioned or absent from the quota report are skipped.
//
// Exposed for tests + a future "force a usage report" admin RPC.
func (r *Reporter) CollectAndEmit(ctx context.Context) error {
	desired, err := orchestrator.LoadDesiredState(r.store)
	if err != nil {
		return fmt.Errorf("load desired state: %w", err)
	}
	if desired == nil || len(desired.Tenants) == 0 {
		return nil
	}
	provisioned := make([]*agentv1.Tenant, 0, len(desired.Tenants))
	var verifyErrs []error
	for _, tenant := range desired.Tenants {
		if tenant == nil {
			continue
		}
		id, err := r.store.LoadTenantIdentity(tenant.Id, tenant.Username)
		if err != nil {
			if errors.Is(err, state.ErrTenantIdentityNotFound) {
				continue
			}
			verifyErrs = append(verifyErrs, fmt.Errorf("load disk usage identity for tenant %s: %w", tenant.Id, err))
			continue
		}
		if err := r.verifyTenantIdentity(ctx, id); err != nil {
			verifyErrs = append(verifyErrs, err)
			continue
		}
		provisioned = append(provisioned, tenant)
	}
	if len(provisioned) == 0 {
		return errors.Join(verifyErrs...)
	}

	usage, err := r.src.Usage(ctx)
	if err != nil {
		verifyErrs = append(verifyErrs, fmt.Errorf("read disk usage: %w", err))
		return errors.Join(verifyErrs...)
	}

	for _, t := range provisioned {
		bytes, ok := usage[t.Username]
		if !ok {
			continue
		}
		r.emit(t, bytesToMB(bytes))
	}
	return errors.Join(verifyErrs...)
}

func (r *Reporter) verifyTenantIdentity(ctx context.Context, id state.TenantIdentity) error {
	homeMatches, err := r.verifier.TenantUserHomeMatches(ctx, id.Username, id.HomeDir)
	if err != nil {
		return fmt.Errorf("verify disk usage identity for tenant %s home: %w", id.TenantID, err)
	}
	if !homeMatches {
		return fmt.Errorf("verify disk usage identity for tenant %s: host home does not match %q", id.TenantID, id.HomeDir)
	}
	uid, gid, err := r.verifier.LookupUserIDs(ctx, id.Username)
	if err != nil {
		return fmt.Errorf("verify disk usage identity for tenant %s ids: %w", id.TenantID, err)
	}
	if uid != id.UID || gid != id.GID {
		return fmt.Errorf("verify disk usage identity for tenant %s: state uid=%d gid=%d, host uid=%d gid=%d",
			id.TenantID, id.UID, id.GID, uid, gid)
	}
	return nil
}

// bytesToMB converts bytes to whole megabytes, rounding up so a tenant
// using a fraction of a megabyte is billed for the smallest meaningful
// unit rather than truncated to zero.
func bytesToMB(b uint64) uint64 {
	const mib = 1024 * 1024
	whole := b / mib
	if b%mib != 0 {
		whole++
	}
	return whole
}

// emit sends one tenant_usage event for the (tenant, disk_used_mb)
// pair. Returns silently when the emitter is nil (test path) or when
// metadata serialisation would fail — both are non-fatal for the
// collection loop.
func (r *Reporter) emit(t *agentv1.Tenant, diskUsedMB uint64) {
	if r.emitter == nil {
		return
	}
	r.emitter.Emit(control.Event{
		Type:         "tenant_usage",
		Severity:     "info",
		ResourceType: "tenant",
		ResourceID:   t.Id,
		Message:      fmt.Sprintf("tenant %s: disk %d MB", t.Username, diskUsedMB),
		Metadata: map[string]string{
			"tenant_id":    t.Id,
			"username":     t.Username,
			"disk_used_mb": strconv.FormatUint(diskUsedMB, 10),
			// event_id is regenerated per emit so the panel's outbox
			// dedupe doesn't merge two consecutive ticks into one.
			"sample_id": uuid.NewString(),
		},
	})
}
