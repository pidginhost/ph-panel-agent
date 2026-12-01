package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Capabilities tell the panel which optional host features this node can
// actually serve, so the panel can gate the controls it offers instead of
// letting a tenant request something the node will reject at provisioning.
func TestLoopReportsSampledCapabilities(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{}
	sampler := &fakeSampler{}
	sampler.set(Snapshot{UptimeSeconds: 1, Capabilities: []string{"waf"}}, nil)

	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: time.Hour,
		Timeout:  time.Second,
	}, testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	require.Eventually(t, func() bool {
		return sender.callCount.Load() >= 1
	}, 2*time.Second, 10*time.Millisecond)

	assert.Equal(t, []string{"waf"}, sender.snapshot()[0].GetCapabilities())

	cancel()
	<-done
}

// A node with no optional features reports none, and the panel must be able
// to tell that apart from a heartbeat that simply predates the field.
func TestLoopReportsNoCapabilitiesWhenNoneAvailable(t *testing.T) {
	t.Parallel()

	sender := &fakeSender{}
	sampler := &fakeSampler{}
	sampler.set(Snapshot{UptimeSeconds: 1}, nil)

	loop, err := NewLoop(sender, sampler, LoopConfig{
		Interval: time.Hour,
		Timeout:  time.Second,
	}, testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	require.Eventually(t, func() bool {
		return sender.callCount.Load() >= 1
	}, 2*time.Second, 10*time.Millisecond)

	assert.Empty(t, sender.snapshot()[0].GetCapabilities())

	cancel()
	<-done
}

// The production sampler reports capabilities from an injected prober, so
// main.go can wire the real host checks without the control package
// importing the provisioners.
func TestStandardSamplerReportsCapabilities(t *testing.T) {
	t.Parallel()

	sampler, err := NewStandardSampler(time.Now(), TenantCounterFunc(func() (int32, error) { return 0, nil }), nil)
	require.NoError(t, err)
	sampler.WithCapabilityProber(CapabilityProberFunc(func() []string { return []string{"waf"} }))

	snap, err := sampler.Sample(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"waf"}, snap.Capabilities)
}

// No prober wired is the same as no capabilities: the panel must never
// read a missing probe as "available".
func TestStandardSamplerWithoutProberReportsNoCapabilities(t *testing.T) {
	t.Parallel()

	sampler, err := NewStandardSampler(time.Now(), TenantCounterFunc(func() (int32, error) { return 0, nil }), nil)
	require.NoError(t, err)

	snap, err := sampler.Sample(context.Background())
	require.NoError(t, err)
	assert.Empty(t, snap.Capabilities)
}

// A tenant-count failure aborts the sample early. The heartbeat still goes
// out, and it must not carry capabilities the sampler never probed.
func TestStandardSamplerOmitsCapabilitiesWhenSampleFails(t *testing.T) {
	t.Parallel()

	sampler, err := NewStandardSampler(time.Now(), TenantCounterFunc(func() (int32, error) {
		return 0, errors.New("state store unavailable")
	}), nil)
	require.NoError(t, err)
	sampler.WithCapabilityProber(CapabilityProberFunc(func() []string { return []string{"waf"} }))

	snap, err := sampler.Sample(context.Background())
	require.Error(t, err)
	assert.Empty(t, snap.Capabilities)
}
