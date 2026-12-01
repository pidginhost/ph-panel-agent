package provisioner_test

import (
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestWriteCgroupLimits(t *testing.T) {
	cgroupBase := filepath.Join(t.TempDir(), "phpanel")
	limits := provisioner.ResourceLimits{
		CPUQuotaUS:     100000,
		CPUPeriodUS:    100000,
		MemoryMaxBytes: 536870912,
		PidsMax:        50,
	}

	err := provisioner.WriteCgroupLimits(cgroupBase, "tenant-alice", limits, nil)
	require.NoError(t, err)

	dir := filepath.Join(cgroupBase, "tenant-alice")
	assert.DirExists(t, dir)

	cpuMax, _ := os.ReadFile(filepath.Join(dir, "cpu.max"))
	assert.Equal(t, "100000 100000\n", string(cpuMax))

	memMax, _ := os.ReadFile(filepath.Join(dir, "memory.max"))
	assert.Equal(t, "536870912\n", string(memMax))

	pidsMax, _ := os.ReadFile(filepath.Join(dir, "pids.max"))
	assert.Equal(t, "50\n", string(pidsMax))
}

// The panel sends 0 for "no limit". Lowering a cap to 0 must write "max";
// leaving the control file alone keeps the old cap in force.
func TestWriteCgroupLimitsResetsZeroLimitsToMax(t *testing.T) {
	cgroupBase := filepath.Join(t.TempDir(), "phpanel")
	dir := filepath.Join(cgroupBase, "tenant-alice")
	require.NoError(t, provisioner.WriteCgroupLimits(cgroupBase, "tenant-alice", provisioner.ResourceLimits{
		CPUQuotaUS: 50000, CPUPeriodUS: 100000, MemoryMaxBytes: 536870912, PidsMax: 50,
	}, nil))

	require.NoError(t, provisioner.WriteCgroupLimits(cgroupBase, "tenant-alice", provisioner.ResourceLimits{}, nil))

	for file, want := range map[string]string{
		"cpu.max":    "max 100000\n",
		"memory.max": "max\n",
		"pids.max":   "max\n",
	} {
		got, err := os.ReadFile(filepath.Join(dir, file))
		require.NoError(t, err, file)
		assert.Equal(t, want, string(got), file)
	}
}

// A missing control file means its controller is off, so a zero limit has no
// cap to clear and must not fail the stage or create the file.
func TestWriteCgroupLimitsZeroLimitSkipsMissingControlFile(t *testing.T) {
	cgroupBase := filepath.Join(t.TempDir(), "phpanel")

	require.NoError(t, provisioner.WriteCgroupLimits(cgroupBase, "tenant-alice", provisioner.ResourceLimits{}, nil))

	for _, file := range []string{"cpu.max", "memory.max", "pids.max"} {
		assert.NoFileExists(t, filepath.Join(cgroupBase, "tenant-alice", file))
	}
}

func TestWriteCgroupLimitsWithDevice(t *testing.T) {
	cgroupBase := filepath.Join(t.TempDir(), "phpanel")
	limits := provisioner.ResourceLimits{
		MemoryMaxBytes: 256 * 1024 * 1024,
		IOReadBPS:      52428800,
		IOWriteBPS:     26214400,
	}
	dev := &provisioner.Device{Major: 8, Minor: 0}

	err := provisioner.WriteCgroupLimits(cgroupBase, "tenant-bob", limits, dev)
	require.NoError(t, err)

	ioMax, _ := os.ReadFile(filepath.Join(cgroupBase, "tenant-bob", "io.max"))
	assert.Equal(t, "8:0 rbps=52428800 wbps=26214400 riops=max wiops=max\n", string(ioMax))
}

func TestWriteCgroupLimitsIncludesIOPSWhenSet(t *testing.T) {
	cgroupBase := filepath.Join(t.TempDir(), "phpanel")
	limits := provisioner.ResourceLimits{
		IOReadBPS:   52428800,
		IOWriteBPS:  26214400,
		IOReadIOPS:  1000,
		IOWriteIOPS: 500,
	}
	dev := &provisioner.Device{Major: 8, Minor: 0}

	err := provisioner.WriteCgroupLimits(cgroupBase, "tenant-iops", limits, dev)
	require.NoError(t, err)

	ioMax, _ := os.ReadFile(filepath.Join(cgroupBase, "tenant-iops", "io.max"))
	assert.Equal(t, "8:0 rbps=52428800 wbps=26214400 riops=1000 wiops=500\n", string(ioMax))
}

func TestWriteCgroupLimitsIOPSOnlyLeavesBPSUnlimited(t *testing.T) {
	cgroupBase := filepath.Join(t.TempDir(), "phpanel")
	limits := provisioner.ResourceLimits{
		IOReadIOPS:  1000,
		IOWriteIOPS: 500,
	}
	dev := &provisioner.Device{Major: 8, Minor: 0}

	err := provisioner.WriteCgroupLimits(cgroupBase, "tenant-iopsonly", limits, dev)
	require.NoError(t, err)

	ioMax, _ := os.ReadFile(filepath.Join(cgroupBase, "tenant-iopsonly", "io.max"))
	// Only riops/wiops are capped; rbps/wbps are written as max.
	assert.Equal(t, "8:0 rbps=max wbps=max riops=1000 wiops=500\n", string(ioMax))
}

// A zero io.max key means "block all IO" in cgroup v2, so the writer
// must NEVER emit riops=0 / wiops=0 / rbps=0 / wbps=0. An unset knob is
// written as max, and a fresh cgroup with no IO limit gets no io.max.
func TestWriteCgroupLimitsNeverEmitsZeroIOKey(t *testing.T) {
	cgroupBase := filepath.Join(t.TempDir(), "phpanel")
	dev := &provisioner.Device{Major: 8, Minor: 0}

	// BPS-only: io.max must still be written, with no riops=/wiops= keys.
	bpsOnly := provisioner.ResourceLimits{IOReadBPS: 52428800, IOWriteBPS: 26214400}
	require.NoError(t, provisioner.WriteCgroupLimits(cgroupBase, "tenant-bps", bpsOnly, dev))
	ioMax, _ := os.ReadFile(filepath.Join(cgroupBase, "tenant-bps", "io.max"))
	got := string(ioMax)
	assert.Equal(t, "8:0 rbps=52428800 wbps=26214400 riops=max wiops=max\n", got)
	assert.NotContains(t, got, "=0")

	// Read-only pair on each dimension: only the set key appears, never a 0 key.
	partial := provisioner.ResourceLimits{IOReadBPS: 1000, IOReadIOPS: 42}
	require.NoError(t, provisioner.WriteCgroupLimits(cgroupBase, "tenant-partial", partial, dev))
	ioMax2, _ := os.ReadFile(filepath.Join(cgroupBase, "tenant-partial", "io.max"))
	got2 := string(ioMax2)
	assert.Equal(t, "8:0 rbps=1000 wbps=max riops=42 wiops=max\n", got2)
	assert.NotContains(t, got2, "=0")

	// All zero: io.max must not be written at all.
	require.NoError(t, provisioner.WriteCgroupLimits(cgroupBase, "tenant-none", provisioner.ResourceLimits{MemoryMaxBytes: 1024}, dev))
	_, statErr := os.Stat(filepath.Join(cgroupBase, "tenant-none", "io.max"))
	assert.True(t, os.IsNotExist(statErr), "io.max must not be written when no IO limit is set")
}

// io.max keeps any key a write leaves out, so removing an IO cap must write
// max for it; omitting it keeps the old cap in force.
func TestWriteCgroupLimitsResetsRemovedIOLimitsToMax(t *testing.T) {
	cgroupBase := filepath.Join(t.TempDir(), "phpanel")
	dev := &provisioner.Device{Major: 8, Minor: 0}
	require.NoError(t, provisioner.WriteCgroupLimits(cgroupBase, "tenant-io", provisioner.ResourceLimits{
		IOReadBPS: 1000, IOWriteBPS: 2000, IOReadIOPS: 30, IOWriteIOPS: 40,
	}, dev))

	require.NoError(t, provisioner.WriteCgroupLimits(cgroupBase, "tenant-io", provisioner.ResourceLimits{IOWriteIOPS: 40}, dev))
	ioMax, err := os.ReadFile(filepath.Join(cgroupBase, "tenant-io", "io.max"))
	require.NoError(t, err)
	assert.Equal(t, "8:0 rbps=max wbps=max riops=max wiops=40\n", string(ioMax))

	require.NoError(t, provisioner.WriteCgroupLimits(cgroupBase, "tenant-io", provisioner.ResourceLimits{}, dev))
	ioMax, err = os.ReadFile(filepath.Join(cgroupBase, "tenant-io", "io.max"))
	require.NoError(t, err)
	assert.Equal(t, "8:0 rbps=max wbps=max riops=max wiops=max\n", string(ioMax))
}

func TestWriteCgroupLimitsSkipsIOWithoutDevice(t *testing.T) {
	cgroupBase := filepath.Join(t.TempDir(), "phpanel")
	limits := provisioner.ResourceLimits{
		MemoryMaxBytes: 256 * 1024 * 1024,
		IOReadBPS:      52428800,
	}

	err := provisioner.WriteCgroupLimits(cgroupBase, "tenant-carol", limits, nil)
	require.NoError(t, err)

	_, err = os.Stat(filepath.Join(cgroupBase, "tenant-carol", "io.max"))
	assert.True(t, os.IsNotExist(err), "io.max should not be written without device")
}

func TestRemoveCgroup(t *testing.T) {
	cgroupBase := filepath.Join(t.TempDir(), "phpanel")
	require.NoError(t, provisioner.WriteCgroupLimits(cgroupBase, "tenant-del", provisioner.ResourceLimits{MemoryMaxBytes: 1024}, nil))
	assert.DirExists(t, filepath.Join(cgroupBase, "tenant-del"))

	require.NoError(t, provisioner.RemoveCgroup(cgroupBase, "tenant-del"))
	assert.NoDirExists(t, filepath.Join(cgroupBase, "tenant-del"))
}

func TestCgroupLimitResetsSurfaceIOErrors(t *testing.T) {
	for _, limits := range []provisioner.ResourceLimits{{}, {IOWriteIOPS: 40}} {
		t.Run(fmt.Sprint(limits.IOWriteIOPS), func(t *testing.T) {
			base := t.TempDir()
			// An existing but unwritable control must not be treated as an
			// unavailable controller or a successful plan change.
			require.NoError(t, os.MkdirAll(filepath.Join(base, "tenant-alice", "io.max"), 0o755))
			err := provisioner.WriteCgroupLimits(base, "tenant-alice", limits, &provisioner.Device{Major: 8})
			require.ErrorContains(t, err, "io.max")
		})
	}
}

func TestRemoveCgroupPreservesUnknownChildren(t *testing.T) {
	for _, populated := range []bool{false, true} {
		t.Run(fmt.Sprint(populated), func(t *testing.T) {
			base := t.TempDir()
			child := filepath.Join(base, "tenant-alice", "operator-owned")
			require.NoError(t, os.MkdirAll(child, 0o755))
			if populated {
				require.NoError(t, os.WriteFile(filepath.Join(child, "keep"), []byte("preserve"), 0o600))
			}
			require.Error(t, provisioner.RemoveCgroup(base, "tenant-alice"))
			assert.DirExists(t, child)
			if populated {
				body, err := os.ReadFile(filepath.Join(child, "keep"))
				require.NoError(t, err)
				assert.Equal(t, "preserve", string(body))
			}
		})
	}
}

func TestResolveBackingDevice(t *testing.T) {
	dir := t.TempDir()
	dev := provisioner.ResolveBackingDevice(dir)
	if goruntime.GOOS != "linux" {
		assert.Nil(t, dev)
		return
	}

	var stat syscall.Stat_t
	require.NoError(t, syscall.Stat(dir, &stat))
	expectedMajor := uint32(unix.Major(uint64(stat.Dev)))
	expectedMinor := uint32(unix.Minor(uint64(stat.Dev)))
	if expectedMajor == 0 {
		assert.Nil(t, dev)
		return
	}

	// Containers may expose a real st_dev without mounting its sysfs entry.
	source, err := filepath.EvalSymlinks(fmt.Sprintf("/sys/dev/block/%d:%d", expectedMajor, expectedMinor))
	if err != nil {
		assert.Nil(t, dev)
		return
	}
	require.NotNil(t, dev)
	resolved, err := os.Stat(fmt.Sprintf("/sys/dev/block/%d:%d", dev.Major, dev.Minor))
	require.NoError(t, err)
	_, partitionErr := os.Stat(filepath.Join(source, "partition"))
	if partitionErr == nil {
		// Compare directory identity rather than expecting the partition's
		// dev_t or assuming its major number matches the parent disk.
		parent, err := os.Stat(filepath.Dir(source))
		require.NoError(t, err)
		assert.True(t, os.SameFile(parent, resolved), "resolved device must be the parent disk")
	} else {
		require.True(t, os.IsNotExist(partitionErr), "inspect partition: %v", partitionErr)
		assert.Equal(t, expectedMajor, dev.Major)
		assert.Equal(t, expectedMinor, dev.Minor)
	}
}

func TestResolveBackingDeviceMissingPath(t *testing.T) {
	assert.Nil(t, provisioner.ResolveBackingDevice(filepath.Join(t.TempDir(), "missing")))
}

func TestTenantCgroupName(t *testing.T) {
	assert.Equal(t, "tenant-alice", provisioner.TenantCgroupName("alice"))
}

// EnsureTenantCgroup is the one step both the system stage (every tenant) and
// the runtime stage (before launch) use, so a static tenant's cron jobs land
// in the same enforced leaf a runtime tenant's processes do.
func TestEnsureTenantCgroupWritesLimits(t *testing.T) {
	base := filepath.Join(t.TempDir(), "phpanel")
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  t.TempDir(),
		Limits:   provisioner.ResourceLimits{MemoryMaxBytes: 268435456, PidsMax: 40},
	}

	require.NoError(t, provisioner.EnsureTenantCgroup(base, tenant))
	memory, err := os.ReadFile(filepath.Join(base, "tenant-alice", "memory.max"))
	require.NoError(t, err)
	assert.Equal(t, "268435456\n", string(memory))
	pids, err := os.ReadFile(filepath.Join(base, "tenant-alice", "pids.max"))
	require.NoError(t, err)
	assert.Equal(t, "40\n", string(pids))
}

func TestEnsureTenantCgroupRefusesUnsafeUsername(t *testing.T) {
	base := t.TempDir()
	err := provisioner.EnsureTenantCgroup(base, &provisioner.TenantInfo{Username: "../escape", HomeDir: t.TempDir()})
	require.Error(t, err)
	assert.NoDirExists(t, filepath.Join(filepath.Dir(base), "escape"))
}
