package update

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/fleetcfg"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

type stubPin struct {
	settings fleetcfg.Settings
}

func (s *stubPin) Get() fleetcfg.Settings { return s.settings }

type stubPlatform struct {
	platform.Platform
	id          string
	installs    []struct{ Pkg, Version string }
	installErr  error
	mu          sync.Mutex
	installedAt int
}

func (p *stubPlatform) ID() string                                           { return p.id }
func (p *stubPlatform) String() string                                       { return p.id }
func (p *stubPlatform) InstallPackages(_ context.Context, _ ...string) error { return nil }
func (p *stubPlatform) InstallPackageVersion(_ context.Context, pkg, ver string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.installs = append(p.installs, struct{ Pkg, Version string }{pkg, ver})
	p.installedAt++
	if p.installErr != nil {
		return p.installErr
	}
	return nil
}

type captureEmitter struct {
	mu     sync.Mutex
	events []control.Event
}

func (c *captureEmitter) Emit(e control.Event) {
	c.mu.Lock()
	c.events = append(c.events, e)
	c.mu.Unlock()
}
func (c *captureEmitter) snapshot() []control.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]control.Event, len(c.events))
	copy(out, c.events)
	return out
}

func sourceConfigured() bool { return true }

func TestNewReconciler_RejectsNilDeps(t *testing.T) {
	_, err := NewReconciler(nil, &stubPlatform{}, nil, "0.1.0", "phpanel-agent", sourceConfigured)
	assert.Error(t, err)

	_, err = NewReconciler(&stubPin{}, &stubPlatform{}, nil, "", "phpanel-agent", sourceConfigured)
	assert.Error(t, err)

	_, err = NewReconciler(&stubPin{}, &stubPlatform{}, nil, "0.1.0", "phpanel-agent", nil)
	assert.Error(t, err)
}

func TestReconciler_NoOpWhenPinEmpty(t *testing.T) {
	pin := &stubPin{}
	plat := &stubPlatform{id: "debian"}
	emitter := &captureEmitter{}

	r, err := NewReconciler(pin, plat, emitter, "0.8.1", "phpanel-agent", sourceConfigured)
	require.NoError(t, err)

	require.NoError(t, r.Reconcile(context.Background()))
	assert.Empty(t, plat.installs)
	assert.Empty(t, emitter.snapshot())
}

func TestReconciler_NoOpWhenAlreadyAtPin(t *testing.T) {
	pin := &stubPin{settings: fleetcfg.Settings{AgentTargetVersion: "0.8.1"}}
	plat := &stubPlatform{id: "debian"}
	emitter := &captureEmitter{}

	r, err := NewReconciler(pin, plat, emitter, "0.8.1", "phpanel-agent", sourceConfigured)
	require.NoError(t, err)

	require.NoError(t, r.Reconcile(context.Background()))
	assert.Empty(t, plat.installs)
	assert.Empty(t, emitter.snapshot())
}

func TestReconciler_InstallsOnMismatch(t *testing.T) {
	pin := &stubPin{settings: fleetcfg.Settings{AgentTargetVersion: "0.8.2"}}
	plat := &stubPlatform{id: "debian"}
	emitter := &captureEmitter{}

	r, err := NewReconciler(pin, plat, emitter, "0.8.1", "phpanel-agent", sourceConfigured)
	require.NoError(t, err)

	require.NoError(t, r.Reconcile(context.Background()))
	require.Len(t, plat.installs, 1)
	assert.Equal(t, "phpanel-agent", plat.installs[0].Pkg)
	assert.Equal(t, "0.8.2", plat.installs[0].Version)

	events := emitter.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, "agent_update_started", events[0].Type)
	assert.Equal(t, "agent_update_succeeded", events[1].Type)
	assert.Equal(t, "0.8.1", events[0].Metadata["from_version"])
	assert.Equal(t, "0.8.2", events[0].Metadata["to_version"])
}

func TestReconciler_EmitsFailureEvent(t *testing.T) {
	pin := &stubPin{settings: fleetcfg.Settings{AgentTargetVersion: "0.8.2"}}
	plat := &stubPlatform{id: "debian", installErr: errors.New("dpkg locked")}
	emitter := &captureEmitter{}

	r, err := NewReconciler(pin, plat, emitter, "0.8.1", "phpanel-agent", sourceConfigured)
	require.NoError(t, err)

	err = r.Reconcile(context.Background())
	assert.Error(t, err)

	events := emitter.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, "agent_update_started", events[0].Type)
	assert.Equal(t, "agent_update_failed", events[1].Type)
	assert.Equal(t, "error", events[1].Severity)
	assert.Contains(t, events[1].Metadata["error"], "dpkg locked")
}

func TestReconciler_NilPlatformLogsAndContinues(t *testing.T) {
	pin := &stubPin{settings: fleetcfg.Settings{AgentTargetVersion: "0.8.2"}}
	emitter := &captureEmitter{}

	// Pass nil for platform — happens on macOS dev where
	// platform.Detect() returns nil. The reconciler logs and
	// returns without error so the agent's main loop keeps
	// running.
	r, err := NewReconciler(pin, nil, emitter, "0.8.1", "phpanel-agent", sourceConfigured)
	require.NoError(t, err)

	assert.NoError(t, r.Reconcile(context.Background()))
	assert.Empty(t, emitter.snapshot()) // no install path = no events
}

func TestReconciler_NoPackageSourceSkipsInstall(t *testing.T) {
	pin := &stubPin{settings: fleetcfg.Settings{AgentTargetVersion: "0.8.2"}}
	plat := &stubPlatform{id: "debian"}
	emitter := &captureEmitter{}

	r, err := NewReconciler(pin, plat, emitter, "0.8.1", "phpanel-agent", func() bool { return false })
	require.NoError(t, err)

	err = r.Reconcile(context.Background())
	require.ErrorIs(t, err, ErrNoPackageSource)
	assert.Empty(t, plat.installs, "apt/dnf must not run without the PHPanel package source")

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "agent_update_failed", events[0].Type)
	assert.Equal(t, "error", events[0].Severity)
	assert.Contains(t, events[0].Message, ErrNoPackageSource.Error())
	assert.Equal(t, ErrNoPackageSource.Error(), events[0].Metadata["error"])
	assert.Equal(t, "0.8.2", events[0].Metadata["to_version"])
}

func TestReconciler_NoPinNeedsNoPackageSource(t *testing.T) {
	plat := &stubPlatform{id: "debian"}
	emitter := &captureEmitter{}

	r, err := NewReconciler(&stubPin{}, plat, emitter, "0.8.1", "phpanel-agent", func() bool { return false })
	require.NoError(t, err)

	require.NoError(t, r.Reconcile(context.Background()))
	assert.Empty(t, emitter.snapshot(), "a node with no pin must not report a missing package source")
}
