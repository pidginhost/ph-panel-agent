package control

import (
	"context"
	"fmt"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
)

// HostLoadReader reads host-level load using gopsutil/v4. It is the
// production LoadReader wired into StandardSampler in main.go.
// gopsutil works on Linux, macOS, and Windows out of the box, so the
// same binary produces meaningful readings in dev (macOS) and in
// production (Debian/RHEL).
//
// CPU percentages use a short internal sampling window (100ms by
// default) because the first cpu.Percent call with Interval=0 returns
// meaningless data — it compares against a delta that does not yet
// exist. The 100ms window adds latency to every heartbeat, which is
// acceptable given heartbeats run every 15s; for deployments that
// are latency-sensitive, construct with a smaller window.
type HostLoadReader struct {
	// cpuSampleWindow is the interval cpu.Percent averages over. A
	// positive value triggers a new sample; cpu.Percent blocks for
	// the duration. 100ms is the sweet spot between responsiveness
	// and accuracy.
	cpuSampleWindow time.Duration

	// diskMountpoint is the path whose filesystem usage is reported
	// as disk_pct. Defaults to "/" so the agent reports the root
	// filesystem it runs out of. For operators who mount tenant
	// data on a separate disk, this can be overridden to that path.
	diskMountpoint string
	staticPaths    []string
}

// HostLoadReaderOption configures a HostLoadReader. Use the With*
// helpers for readability at call sites.
type HostLoadReaderOption func(*HostLoadReader)

// WithCPUSampleWindow overrides the default 100ms CPU sampling
// window. Positive values only; non-positive is ignored.
func WithCPUSampleWindow(d time.Duration) HostLoadReaderOption {
	return func(r *HostLoadReader) {
		if d > 0 {
			r.cpuSampleWindow = d
		}
	}
}

// WithDiskMountpoint overrides the default "/" target for disk
// usage reporting. Empty strings are ignored.
func WithDiskMountpoint(path string) HostLoadReaderOption {
	return func(r *HostLoadReader) {
		if path != "" {
			r.diskMountpoint = path
		}
	}
}

// NewHostLoadReader builds a HostLoadReader with production defaults.
// Options override individual knobs.
func NewHostLoadReader(opts ...HostLoadReaderOption) *HostLoadReader {
	r := &HostLoadReader{
		cpuSampleWindow: 100 * time.Millisecond,
		diskMountpoint:  "/",
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Read samples CPU, memory, and disk utilisation and returns a
// populated HostLoad. Individual sample failures do not abort the
// whole read — the returned HostLoad is populated on a best-effort
// basis, and Populated is true iff at least one dimension returned
// a usable value. An error is only returned when every dimension
// fails, which typically indicates the gopsutil build is missing
// platform support (not a runtime condition).
func (r *HostLoadReader) Read(ctx context.Context) (HostLoad, error) {
	var load HostLoad
	var firstErr error
	okCount := 0

	// CPU — cpu.PercentWithContext with a positive Interval blocks
	// for that duration; we pass our context through so an RPC
	// timeout cancels the sample.
	vals, cpuErr := cpu.PercentWithContext(ctx, r.cpuSampleWindow, false)
	if cpuErr == nil && len(vals) > 0 {
		load.CPUPct = clampPct(vals[0])
		okCount++
	} else if cpuErr != nil {
		// First block: firstErr is guaranteed nil, no need to check.
		firstErr = fmt.Errorf("cpu.Percent: %w", cpuErr)
	}

	if count, err := cpu.CountsWithContext(ctx, true); err == nil {
		load.CPUCount = int32(count) // #nosec G115 -- CPU count fits in int32 for any realistic host
	}

	// Memory.
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil && vm != nil {
		load.MemPct = clampPct(vm.UsedPercent)
		load.MemTotalBytes = vm.Total
		okCount++
	} else if err != nil && firstErr == nil {
		firstErr = fmt.Errorf("mem.VirtualMemory: %w", err)
	}

	// Disk.
	if du, err := disk.UsageWithContext(ctx, r.diskMountpoint); err == nil && du != nil {
		load.DiskPct = clampPct(du.UsedPercent)
		load.DiskTotalBytes = du.Total
		okCount++
	} else if err != nil && firstErr == nil {
		firstErr = fmt.Errorf("disk.Usage(%q): %w", r.diskMountpoint, err)
	}

	if r.staticPaths != nil {
		load.Storage = sampleStorage(ctx, append([]string{r.diskMountpoint}, r.staticPaths...), readStorage)
	}
	if okCount == 0 && firstErr != nil {
		return load, firstErr
	}
	load.Populated = okCount > 0
	return load, nil
}

// clampPct keeps percentage readings inside the documented [0, 100]
// range. gopsutil has rare edge cases where a sample can overshoot
// (tick boundary arithmetic); surfacing a 100.01% reading as "100"
// is strictly more useful than letting it propagate.
func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
