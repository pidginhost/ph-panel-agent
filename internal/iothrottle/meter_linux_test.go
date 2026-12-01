//go:build linux

package iothrottle

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Accounting must survive a command cgroup which is created and removed
// entirely between control windows. Looking up live children cannot do that.
func TestMeterCountsCompletedCommandIOAtTenant(t *testing.T) {
	base := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("phpanel-meter-test-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Skipf("requires writable cgroup v2: %v", err)
	}
	t.Cleanup(func() { assert.NoError(t, os.Remove(base)) })
	var stat unix.Statfs_t
	require.NoError(t, unix.Statfs(base, &stat))
	if stat.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skip("requires cgroup v2")
	}
	leaf := filepath.Join(base, "tenant-alice")
	require.NoError(t, os.Mkdir(leaf, 0o755))
	t.Cleanup(func() { assert.NoError(t, os.Remove(leaf)) })
	child := filepath.Join(leaf, "agent-cmd-short")
	require.NoError(t, os.Mkdir(child, 0o755))
	t.Cleanup(func() {
		if err := os.Remove(child); !errors.Is(err, os.ErrNotExist) {
			assert.NoError(t, err)
		}
	})

	meter, err := NewMeter()
	if err != nil {
		var verifierErr *ebpf.VerifierError
		if errors.As(err, &verifierErr) {
			t.Fatalf("meter rejected by verifier: %+v", verifierErr)
		}
		t.Skipf("meter unavailable (needs root + bpf): %v", err)
	}
	t.Cleanup(func() { assert.NoError(t, meter.Close()) })
	tenantID, err := cgroupID(leaf)
	require.NoError(t, err)
	fd, err := os.Open(child)
	require.NoError(t, err)
	defer func() { assert.NoError(t, fd.Close()) }()
	cmd := exec.Command("dd", "if=/dev/zero", "of=/dev/null", "bs=4096", "count=256")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(fd.Fd())}
	require.NoError(t, cmd.Run())
	require.NoError(t, os.Remove(child))

	readings, err := meter.Read()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, readings[tenantID].ReadBytes, uint64(1<<20))
	assert.GreaterOrEqual(t, readings[tenantID].WriteBytes, uint64(1<<20))
}

// selfCgroupID returns the cgroup v2 id of the test process, which equals the
// inode number of its cgroup directory — the same value the eBPF program reads
// via bpf_get_current_cgroup_id().
func selfCgroupID(t *testing.T) uint64 {
	t.Helper()
	b, err := os.ReadFile("/proc/self/cgroup")
	require.NoError(t, err)
	rel := ""
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) == 3 && parts[0] == "0" { // unified v2 hierarchy
			rel = parts[2]
		}
	}
	require.NotEmpty(t, rel, "no cgroup v2 entry in /proc/self/cgroup")
	var st syscall.Stat_t
	require.NoError(t, syscall.Stat(filepath.Join("/sys/fs/cgroup", rel), &st))
	return st.Ino
}

// TestMeter_CountsIO loads the meter, performs a known amount of read/write
// syscall I/O, and asserts the per-cgroup counters reflect it. Needs root +
// BPF; skips otherwise so non-privileged CI does not fail.
func TestMeter_CountsIO(t *testing.T) {
	m, err := NewMeter()
	if err != nil {
		t.Skipf("meter unavailable (needs root + bpf): %v", err)
	}
	defer func() { _ = m.Close() }()

	cgid := selfCgroupID(t)

	base, err := m.Read()
	require.NoError(t, err)

	const n = 4 << 20 // 4 MiB
	f, err := os.CreateTemp(t.TempDir(), "io")
	require.NoError(t, err)
	defer func() { _ = f.Close() }()

	buf := make([]byte, 64<<10)
	for written := 0; written < n; {
		w, werr := f.Write(buf)
		require.NoError(t, werr)
		written += w
	}
	require.NoError(t, f.Sync())
	_, err = f.Seek(0, 0)
	require.NoError(t, err)

	rbuf := make([]byte, 64<<10)
	for {
		r, rerr := f.Read(rbuf)
		if r == 0 || rerr != nil {
			break
		}
	}

	after, err := m.Read()
	require.NoError(t, err)

	dw := after[cgid].WriteBytes - base[cgid].WriteBytes
	dr := after[cgid].ReadBytes - base[cgid].ReadBytes
	assert.GreaterOrEqual(t, dw, uint64(n), "write_bytes should reflect the ~4MiB written")
	assert.Greater(t, dr, uint64(0), "read_bytes should increase after reading the file back")
}
