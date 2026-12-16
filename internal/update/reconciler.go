package update

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/control"
	"github.com/pidginhost/ph-panel-agent/internal/fleetcfg"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

// pinReader is the narrow interface the reconciler needs. Decouples
// the package from internal/fleetcfg in tests so a stub Settings
// source can drive the loop without spinning up bbolt.
type pinReader interface {
	Get() fleetcfg.Settings
}

// ErrNoPackageSource marks a pin the node cannot install: host
// bootstrap left no PH Panel package source, so apt/dnf has nowhere
// to fetch the agent package from.
var ErrNoPackageSource = errors.New("no PHPanel package source configured on this node")

// Emitter is the agent→panel event channel the reconciler reports
// success / failure on. Mirrors the EventEmitter shape the ACME
// renewer + usage collectors already use; nil disables emission
// without breaking the loop.
type Emitter interface {
	Emit(event control.Event)
}

// Reconciler converges the agent process to the panel-pushed
// version pin. Every tick:
//
//  1. Read fleetcfg.Settings.AgentTargetVersion via pinReader.
//  2. If empty, no-op.
//  3. If matches the build-time `runningVersion`, no-op.
//  4. If host bootstrap left no PH Panel package source, report
//     ErrNoPackageSource without running apt/dnf.
//  5. Otherwise, invoke `platform.InstallPackageVersion`. apt/dnf
//     handles the actual fetch + signature verification + dpkg /
//     rpm install. The .deb / .rpm post-install script triggers
//     the systemd unit restart, so the new binary takes over
//     without a separate restart step in the reconciler.
//
// The reconciler does NOT perform the version check itself by
// shelling out to `phpanel-agent --version`. Build-time
// runningVersion is the source of truth; if a newer .deb gets
// installed out-of-band (operator runs apt-get manually), the
// next agent start picks up the new build-time version naturally.
//
// Restart boundary: the version reconciler is the only loop in
// the agent that intentionally causes its own process to be
// replaced. The package's post-install hook restarts the
// systemd unit; ctx that the reconciler is running on gets
// cancelled in the process. We do NOT await result of
// InstallPackageVersion past that boundary — the next agent
// generation reports success / failure via heartbeat (the
// running version on next heartbeat is the canary).
type Reconciler struct {
	pin            pinReader
	plat           platform.Platform
	emitter        Emitter
	runningVersion string
	pkgName        string
	sourceReady    func() bool
	profiled       func() (bool, error)
	enrolled       func() (bool, error)
	now            func() time.Time

	// Interval bounds tick cadence. Default 1 hour — pins change at
	// most once per operator action so a short interval is wasted;
	// 1h is the sweet spot for "operator just promoted v0.8.2,
	// fleet converges within an hour."
	Interval time.Duration

	mu sync.Mutex
}

// NewReconciler constructs the loop. runningVersion is the
// build-time -X main.version ldflag value (passed in from
// cmd/agent/main.go); pkgName is the .deb/.rpm package name
// (typically "phpanel-agent"). nil platform disables — the agent
// running on macOS dev would otherwise crash trying to apt-get.
// sourceReady reports whether the node has the PH Panel package source.
func NewReconciler(pin pinReader, plat platform.Platform, emitter Emitter, runningVersion, pkgName string, sourceReady func() bool) (*Reconciler, error) {
	if pin == nil {
		return nil, errors.New("update: nil pin reader")
	}
	if sourceReady == nil {
		return nil, errors.New("update: nil package source check")
	}
	if runningVersion == "" {
		return nil, errors.New("update: runningVersion required")
	}
	if pkgName == "" {
		pkgName = "phpanel-agent"
	}
	return &Reconciler{
		pin:            pin,
		plat:           plat,
		emitter:        emitter,
		runningVersion: runningVersion,
		pkgName:        pkgName,
		sourceReady:    sourceReady,
		now:            time.Now,
		Interval:       time.Hour,
	}, nil
}

// WithProfile refuses pins older than the node profile support.
func (r *Reconciler) WithProfile(read func() (bool, error)) *Reconciler {
	r.profiled = read
	return r
}

// WithEnrollment sets the DNS cluster enrollment reader that refuses a pin
// below 1.2.0 on an enrolled node. Call it before Run.
func (r *Reconciler) WithEnrollment(read func() (bool, error)) *Reconciler {
	r.enrolled = read
	return r
}

// Run drives the periodic loop until ctx is cancelled. Fires once
// at startup so an agent that came up after a pin promotion
// converges without a full-interval wait.
func (r *Reconciler) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = time.Hour
	}
	if err := r.Reconcile(ctx); err != nil {
		slog.Warn("update reconciler: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.Reconcile(ctx); err != nil {
				slog.Warn("update reconciler: tick failed", "error", err)
			}
		}
	}
}

// Reconcile runs one pass. Exposed for tests + a future
// "force update now" admin RPC.
func (r *Reconciler) Reconcile(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	pinned := r.pin.Get().AgentTargetVersion
	if pinned == "" {
		// No pin → operator hasn't promoted anything yet, or
		// explicitly cleared the pin. The reconciler is a no-op;
		// the agent stays on whatever version was installed.
		return nil
	}
	if pinned == r.runningVersion {
		// Already converged.
		return nil
	}
	if err := CheckNodeFloor(pinned, r.enrolled, r.profiled); err != nil {
		// Older agents can ignore the node profile or DNS cluster state.
		r.emit(control.Event{
			Type:     "agent_update_failed",
			Severity: "error",
			Message:  fmt.Sprintf("update %s to %s refused: %v", r.runningVersion, pinned, err),
			Metadata: map[string]string{
				"from_version": r.runningVersion,
				"to_version":   pinned,
				"package":      r.pkgName,
				"error":        err.Error(),
			},
		})
		return fmt.Errorf("install %s=%s: %w", r.pkgName, pinned, err)
	}
	if r.plat == nil {
		// macOS dev path or unsupported OS — the platform-specific
		// install can't run. Log loudly so dev-time mismatches
		// don't silently look like "nothing happened."
		slog.Warn("update reconciler: pin set but no platform available",
			"pinned", pinned, "running", r.runningVersion)
		return nil
	}
	if !r.sourceReady() {
		// Nothing to fetch from: apt/dnf would only report an
		// unknown package. The operator publishes the mirror and
		// signing key or clears the pin.
		r.emit(control.Event{
			Type:     "agent_update_failed",
			Severity: "error",
			Message:  fmt.Sprintf("update %s → %s not attempted: %v", r.runningVersion, pinned, ErrNoPackageSource),
			Metadata: map[string]string{
				"from_version": r.runningVersion,
				"to_version":   pinned,
				"package":      r.pkgName,
				"error":        ErrNoPackageSource.Error(),
			},
		})
		return fmt.Errorf("install %s=%s: %w", r.pkgName, pinned, ErrNoPackageSource)
	}

	r.emit(control.Event{
		Type:     "agent_update_started",
		Severity: "info",
		Message:  fmt.Sprintf("update %s → %s starting", r.runningVersion, pinned),
		Metadata: map[string]string{
			"from_version": r.runningVersion,
			"to_version":   pinned,
			"package":      r.pkgName,
		},
	})

	err := r.plat.InstallPackageVersion(ctx, r.pkgName, pinned)
	if err != nil {
		// Failure here is observable: the agent stays on the old
		// version, the next tick re-attempts, and the panel sees
		// the agent_update_failed event + the still-mismatched
		// running version on the next heartbeat. Operator
		// intervenes by clearing the pin or fixing the mirror.
		slog.Error("update reconciler: install failed",
			"pinned", pinned, "running", r.runningVersion, "error", err)
		r.emit(control.Event{
			Type:     "agent_update_failed",
			Severity: "error",
			Message:  fmt.Sprintf("update %s → %s failed: %v", r.runningVersion, pinned, err),
			Metadata: map[string]string{
				"from_version": r.runningVersion,
				"to_version":   pinned,
				"package":      r.pkgName,
				"error":        err.Error(),
			},
		})
		return fmt.Errorf("install %s=%s: %w", r.pkgName, pinned, err)
	}

	// Success path: the .deb/.rpm post-install hook restarts the
	// systemd unit, which takes the current process down. The
	// "succeeded" emit may not actually flush before the restart;
	// the panel observes success via the next heartbeat (which
	// reports the new running version). The emit here is
	// best-effort book-keeping.
	r.emit(control.Event{
		Type:     "agent_update_succeeded",
		Severity: "info",
		Message:  fmt.Sprintf("update %s → %s applied; restart imminent", r.runningVersion, pinned),
		Metadata: map[string]string{
			"from_version": r.runningVersion,
			"to_version":   pinned,
			"package":      r.pkgName,
		},
	})
	return nil
}

func (r *Reconciler) emit(event control.Event) {
	if r.emitter == nil {
		return
	}
	if event.Metadata == nil {
		event.Metadata = map[string]string{}
	}
	r.emitter.Emit(event)
}
