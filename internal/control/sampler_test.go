package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStandardSampler_ReportsUptimeAndTenantCount(t *testing.T) {
	t.Parallel()

	start := time.Now().Add(-42 * time.Second)
	counter := TenantCounterFunc(func() (int32, error) { return 5, nil })

	s, err := NewStandardSampler(start, counter, nil)
	require.NoError(t, err)

	snap, err := s.Sample(context.Background())
	require.NoError(t, err)
	// Allow ±1s slack for test-execution jitter.
	assert.InDelta(t, 42, snap.UptimeSeconds, 1, "uptime should be ~42s")
	assert.Equal(t, int32(5), snap.TenantCount)
}

func TestStandardSampler_SurfacesCounterError(t *testing.T) {
	t.Parallel()

	start := time.Now()
	counter := TenantCounterFunc(func() (int32, error) {
		return 0, errors.New("bbolt exploded")
	})

	s, err := NewStandardSampler(start, counter, nil)
	require.NoError(t, err)

	snap, err := s.Sample(context.Background())
	require.Error(t, err, "counter errors must surface to the caller")
	// Even on error, uptime should be reported — it is always accurate and
	// cheap to compute, and the Loop still wants some payload.
	assert.GreaterOrEqual(t, snap.UptimeSeconds, int64(0))
}

func TestStandardSampler_ZeroTenantsIsValid(t *testing.T) {
	t.Parallel()

	start := time.Now()
	counter := TenantCounterFunc(func() (int32, error) { return 0, nil })

	s, err := NewStandardSampler(start, counter, nil)
	require.NoError(t, err)

	snap, err := s.Sample(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int32(0), snap.TenantCount, "zero tenants is a legitimate state, not an error")
}

func TestNewStandardSampler_RejectsNilCounter(t *testing.T) {
	t.Parallel()
	_, err := NewStandardSampler(time.Now(), nil, nil)
	require.Error(t, err)
}

// stubLoad is a LoadReader that returns canned values. Used to verify
// StandardSampler threads load through unchanged without needing a
// live OS-level sampler.
type stubLoad struct {
	load HostLoad
	err  error
}

func (s stubLoad) Read(_ context.Context) (HostLoad, error) { return s.load, s.err }

func TestStandardSampler_ThreadsPopulatedLoadThrough(t *testing.T) {
	t.Parallel()

	counter := TenantCounterFunc(func() (int32, error) { return 1, nil })
	load := stubLoad{load: HostLoad{
		CPUPct: 12.5, MemPct: 33.3, DiskPct: 45.0,
		CPUCount: 8, MemTotalBytes: 16 << 30, DiskTotalBytes: 500 << 30,
		Populated: true,
	}}

	s, err := NewStandardSampler(time.Now(), counter, load)
	require.NoError(t, err)

	snap, err := s.Sample(context.Background())
	require.NoError(t, err)
	assert.True(t, snap.Load.Populated)
	assert.InDelta(t, 12.5, snap.Load.CPUPct, 0.001)
	assert.Equal(t, int32(8), snap.Load.CPUCount)
	assert.EqualValues(t, 16<<30, snap.Load.MemTotalBytes)
}

func TestStandardSampler_NilLoadReaderLeavesLoadUnpopulated(t *testing.T) {
	t.Parallel()

	counter := TenantCounterFunc(func() (int32, error) { return 1, nil })
	s, err := NewStandardSampler(time.Now(), counter, nil)
	require.NoError(t, err)

	snap, err := s.Sample(context.Background())
	require.NoError(t, err)
	assert.False(t, snap.Load.Populated,
		"nil load reader must leave snap.Load.Populated=false so the panel records 'unknown'")
}

func TestStandardSampler_LoadErrorSurfacesAlongsideRestOfSnapshot(t *testing.T) {
	t.Parallel()

	counter := TenantCounterFunc(func() (int32, error) { return 3, nil })
	s, err := NewStandardSampler(time.Now(), counter, stubLoad{err: errors.New("no procfs")})
	require.NoError(t, err)

	snap, err := s.Sample(context.Background())
	require.Error(t, err, "load error must surface")
	assert.Equal(t, int32(3), snap.TenantCount,
		"tenant count must still be populated so the caller can send a partial heartbeat")
}

func TestStandardSampler_UptimeIsMonotonicallyNonDecreasing(t *testing.T) {
	t.Parallel()

	start := time.Now()
	counter := TenantCounterFunc(func() (int32, error) { return 1, nil })

	s, err := NewStandardSampler(start, counter, nil)
	require.NoError(t, err)

	snap1, err := s.Sample(context.Background())
	require.NoError(t, err)
	time.Sleep(10 * time.Millisecond)
	snap2, err := s.Sample(context.Background())
	require.NoError(t, err)

	assert.GreaterOrEqual(t, snap2.UptimeSeconds, snap1.UptimeSeconds,
		"uptime must not go backwards between samples")
}
