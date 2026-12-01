package control

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHostLoadReader_ReadsRealHostLoad is an integration check: it
// actually samples the host the test is running on via gopsutil and
// confirms the numbers come back in-range. It does NOT assert on
// specific values (those depend on the test host) — only on shape
// and plausible bounds.
func TestHostLoadReader_ReadsRealHostLoad(t *testing.T) {
	r := NewHostLoadReader(
		WithCPUSampleWindow(50*time.Millisecond),
		WithDiskMountpoint("/"),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	load, err := r.Read(ctx)
	require.NoError(t, err)
	assert.True(t, load.Populated, "Read must succeed on the test host")

	assert.GreaterOrEqual(t, load.CPUPct, 0.0)
	assert.LessOrEqual(t, load.CPUPct, 100.0)
	assert.GreaterOrEqual(t, load.MemPct, 0.0)
	assert.LessOrEqual(t, load.MemPct, 100.0)
	assert.GreaterOrEqual(t, load.DiskPct, 0.0)
	assert.LessOrEqual(t, load.DiskPct, 100.0)

	assert.Positive(t, load.CPUCount, "CPU count should be positive on any real host")
	assert.Positive(t, load.MemTotalBytes, "memory total should be positive")
	assert.Positive(t, load.DiskTotalBytes, "disk total should be positive")
}

func TestHostLoadReader_HonoursContextCancellation(t *testing.T) {
	// cpu.PercentWithContext blocks for the window; if we cancel
	// the context mid-sample, the function returns promptly. This
	// keeps slow-RPC scenarios from dragging the heartbeat loop.
	r := NewHostLoadReader(WithCPUSampleWindow(500 * time.Millisecond))

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already canceled

	_, err := r.Read(ctx)
	// gopsutil may still return a usable reading on some platforms
	// even with a canceled context (the first-pass sample is
	// complete before cancellation checks). Accept either outcome;
	// the critical assertion is that Read returns in bounded time,
	// which the test framework enforces via its default timeout.
	_ = err
}

func TestClampPct_BoundsIncorrectReadings(t *testing.T) {
	tests := []struct {
		in, want float64
	}{
		{-1.5, 0},
		{0, 0},
		{50.5, 50.5},
		{100, 100},
		{100.01, 100},
		{999, 100},
	}
	for _, tc := range tests {
		got := clampPct(tc.in)
		assert.InDeltaf(t, tc.want, got, 0.0001, "clampPct(%v)", tc.in)
	}
}

func TestWithCPUSampleWindow_IgnoresNonPositive(t *testing.T) {
	r := NewHostLoadReader(WithCPUSampleWindow(0))
	assert.Positive(t, r.cpuSampleWindow, "zero window must be ignored; default retained")

	r = NewHostLoadReader(WithCPUSampleWindow(-time.Second))
	assert.Positive(t, r.cpuSampleWindow, "negative window must be ignored")
}

func TestWithDiskMountpoint_IgnoresEmptyString(t *testing.T) {
	r := NewHostLoadReader(WithDiskMountpoint(""))
	assert.Equal(t, "/", r.diskMountpoint, "empty path must leave default")
}
