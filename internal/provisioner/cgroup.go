package provisioner

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// Device represents a block device major:minor pair for io.max.
type Device struct {
	Major uint32
	Minor uint32
}

// ResolveBackingDevice returns the major:minor of the whole disk backing the given path.
// Returns nil on non-Linux or if resolution fails (dev/test environments).
func ResolveBackingDevice(path string) *Device {
	if runtime.GOOS != "linux" {
		return nil
	}
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		slog.Warn("could not stat path for device resolution", "path", path, "error", err)
		return nil
	}
	major := uint32(unix.Major(uint64(stat.Dev))) // #nosec G115 -- device major from kernel dev_t, always fits in uint32
	minor := uint32(unix.Minor(uint64(stat.Dev))) // #nosec G115 -- device minor from kernel dev_t, always fits in uint32
	if major == 0 {
		// tmpfs/overlay/etc — no real block device
		return nil
	}
	dev, err := wholeDiskDevice(sysDevBlock, Device{Major: major, Minor: minor})
	if err != nil {
		slog.Warn("could not resolve whole disk for io.max", "path", path, "error", err)
		return nil
	}
	return &dev
}

// sysDevBlock links each block device major:minor to its sysfs directory.
const sysDevBlock = "/sys/dev/block"

// wholeDiskDevice maps a partition to the disk holding it: io.max accepts
// only whole disks and rejects a partition with ENODEV.
func wholeDiskDevice(blockDir string, dev Device) (Device, error) {
	dir, err := filepath.EvalSymlinks(filepath.Join(blockDir, fmt.Sprintf("%d:%d", dev.Major, dev.Minor)))
	if err != nil {
		return Device{}, fmt.Errorf("resolve block device %d:%d: %w", dev.Major, dev.Minor, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "partition")); errors.Is(err, fs.ErrNotExist) {
		return dev, nil
	} else if err != nil {
		return Device{}, fmt.Errorf("inspect block device %d:%d: %w", dev.Major, dev.Minor, err)
	}
	diskFile := filepath.Join(filepath.Dir(dir), "dev")
	raw, err := os.ReadFile(diskFile) // #nosec G304 -- sysfs path built from a kernel dev_t, not user input
	if err != nil {
		return Device{}, fmt.Errorf("read parent disk of %d:%d: %w", dev.Major, dev.Minor, err)
	}
	var disk Device
	value := strings.TrimSpace(string(raw))
	if _, err := fmt.Sscanf(value, "%d:%d", &disk.Major, &disk.Minor); err != nil {
		return Device{}, fmt.Errorf("parse %s: %w", diskFile, err)
	}
	// Sscanf accepts a numeric prefix followed by junk. Sysfs emits a
	// canonical pair; never turn an invalid value into an io.max target.
	if disk.Major == 0 || value != fmt.Sprintf("%d:%d", disk.Major, disk.Minor) {
		return Device{}, fmt.Errorf("parse %s: invalid block device number", diskFile)
	}
	return disk, nil
}

// defaultCPUPeriodUS is the kernel's default cpu.max period, used when a
// limit names no period of its own.
const defaultCPUPeriodUS = 100000

func cgroupDir(base, tenantName string) string {
	return filepath.Join(base, tenantName)
}

// TenantCgroupName is the tenant's leaf under the agent cgroup base. The
// runtime launches into it, phpanel-cgexec attaches cron jobs to it, and
// tenantcmd runs agent commands for the tenant in child cgroups of it.
func TenantCgroupName(username string) string {
	return "tenant-" + username
}

// EnsureTenantCgroup creates the tenant's cgroup and writes its limits. The
// system stage runs it for every tenant, so a tenant with no runtime process
// (the static runtime) still has the leaf phpanel-cgexec attaches its cron
// jobs to; the runtime stage runs it again before launching.
func EnsureTenantCgroup(cgroupBase string, tenant *TenantInfo) error {
	if tenant == nil {
		return fmt.Errorf("ensure tenant cgroup: tenant is nil")
	}
	if err := platform.ValidateAccountName(tenant.Username); err != nil {
		return fmt.Errorf("ensure tenant cgroup: %w", err)
	}
	return WriteCgroupLimits(cgroupBase, TenantCgroupName(tenant.Username), tenant.Limits, ResolveBackingDevice(tenant.HomeDir))
}

// WriteCgroupLimits creates the cgroup subtree and writes resource limits.
// dev is optional — if nil, io.max is skipped.
func WriteCgroupLimits(cgroupBase, tenantName string, limits ResourceLimits, dev *Device) error {
	dir := cgroupDir(cgroupBase, tenantName)
	if err := CheckCgroupReady(dir); errors.Is(err, ErrCgroupRemoving) {
		// A previous kill may have succeeded even if drain or rmdir failed.
		// Never launch into that cgroup again, including after an agent restart.
		if err := RemoveCgroup(cgroupBase, tenantName); err != nil {
			return fmt.Errorf("finish cgroup removal before reuse: %w", err)
		}
	} else if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0755); err != nil { // #nosec G301 -- cgroup v2 dir; kernel enforces its own ACLs
		return fmt.Errorf("create cgroup dir: %w", err)
	}

	type limitWrite struct {
		file     string
		content  string
		required bool
		// reset writes "max" for a zero (unlimited) limit, so a lowered
		// cap does not stay in force. A missing control file means the
		// controller is off and there is no cap to clear.
		reset bool
	}

	var writes []limitWrite

	cpuPeriod := limits.CPUPeriodUS
	if cpuPeriod == 0 {
		cpuPeriod = defaultCPUPeriodUS
	}
	if limits.CPUQuotaUS > 0 {
		writes = append(writes, limitWrite{"cpu.max", fmt.Sprintf("%d %d\n", limits.CPUQuotaUS, cpuPeriod), true, false})
	} else {
		writes = append(writes, limitWrite{"cpu.max", fmt.Sprintf("max %d\n", cpuPeriod), true, true})
	}
	if limits.MemoryMaxBytes > 0 {
		writes = append(writes, limitWrite{"memory.max", fmt.Sprintf("%d\n", limits.MemoryMaxBytes), true, false})
	} else {
		writes = append(writes, limitWrite{"memory.max", "max\n", true, true})
	}
	writes = append(writes, limitWrite{"memory.swap.max", "0\n", false, false})
	if limits.PidsMax > 0 {
		writes = append(writes, limitWrite{"pids.max", fmt.Sprintf("%d\n", limits.PidsMax), true, false})
	} else {
		writes = append(writes, limitWrite{"pids.max", "max\n", true, true})
	}
	// io.max: a key a write leaves out keeps its current value, and a key
	// written as 0 BLOCKS all IO of that kind, taking the tenant offline.
	// So every key is written, as its limit or as "max". A cgroup with no IO
	// limit only gets the reset, which clears caps a lowered plan dropped.
	if dev != nil {
		ioLimit := func(key string, v uint64) string {
			if v == 0 {
				return key + "=max"
			}
			return fmt.Sprintf("%s=%d", key, v)
		}
		anyIOLimit := limits.IOReadBPS > 0 || limits.IOWriteBPS > 0 || limits.IOReadIOPS > 0 || limits.IOWriteIOPS > 0
		writes = append(writes, limitWrite{
			"io.max",
			fmt.Sprintf("%d:%d %s %s %s %s\n", dev.Major, dev.Minor,
				ioLimit("rbps", limits.IOReadBPS), ioLimit("wbps", limits.IOWriteBPS),
				ioLimit("riops", limits.IOReadIOPS), ioLimit("wiops", limits.IOWriteIOPS)),
			false,
			!anyIOLimit,
		})
	}

	for _, w := range writes {
		path := filepath.Join(dir, w.file)
		// io.max is optional only while its controller is unavailable.
		// A present control must accept both new caps and removed caps.
		if w.file == "io.max" {
			_, err := os.Stat(path)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("inspect %s: %w", w.file, err)
			}
			w.required = err == nil
		}
		if w.reset {
			if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
				continue
			}
		}
		if err := os.WriteFile(path, []byte(w.content), 0644); err != nil { // #nosec G306 -- cgroup control files; kernel-enforced semantics, not user data
			if w.required {
				return fmt.Errorf("write %s: %w", w.file, err)
			}
			slog.Debug("skipped optional cgroup file", "file", w.file, "error", err)
		}
	}

	return nil
}

// ErrCgroupRemoving prevents new work from entering a possibly killed cgroup.
var ErrCgroupRemoving = errors.New("tenant cgroup removal is pending")

func cgroupRemovalMarker(dir string) string {
	return filepath.Join(filepath.Dir(dir), ".removing-"+filepath.Base(dir))
}

// CheckCgroupReady refuses a tenant leaf whose removal has started. The
// sibling directory is persistent across agent restarts and contains no
// processes. cgroupfs cannot store ordinary marker files. Agent provisioning
// and removal must hold the tenant lock; external attachers also check this
// guard before using their opened cgroup descriptor.
func CheckCgroupReady(dir string) error {
	_, err := os.Lstat(cgroupRemovalMarker(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect cgroup removal marker: %w", err)
	}
	return ErrCgroupRemoving
}

// RemoveCgroup removes the tenant cgroup subtree. Processes still in it, a
// runtime worker that has not exited yet or a running cron job, are killed
// first: rmdir fails with EBUSY while any remain. A persistent guard prevents
// reuse until removal completes. The caller must hold the tenant lock.
func RemoveCgroup(cgroupBase, tenantName string) error {
	dir := cgroupDir(cgroupBase, tenantName)
	children, err := commandCgroups(dir)
	if err != nil {
		return err
	}
	marker := cgroupRemovalMarker(dir)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return removeCgroupMarker(marker)
	} else if err != nil {
		return fmt.Errorf("inspect tenant cgroup: %w", err)
	}
	if err := os.Mkdir(marker, 0o700); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("mark cgroup removal: %w", err)
		}
		info, err := os.Lstat(marker)
		if err != nil {
			return fmt.Errorf("inspect cgroup removal marker: %w", err)
		}
		if !info.IsDir() {
			return fmt.Errorf("cgroup removal marker is not a directory")
		}
	}
	// Only a verified ordinary filesystem may lack cgroup.events. Development
	// leaves hold limit files, while real cgroups must report their population.
	cgroupFS, err := isCgroupFilesystem(dir)
	if err != nil {
		return err
	}
	_, eventsErr := os.Stat(filepath.Join(dir, "cgroup.events"))
	if cgroupFS || !errors.Is(eventsErr, fs.ErrNotExist) {
		if err := DrainCgroup(dir); err != nil {
			return fmt.Errorf("drain tenant cgroup: %w", err)
		}
	}
	if err := removeCommandCgroups(dir, children, cgroupFS); err != nil {
		return err
	}
	if err := removeCgroupDirectory(dir, cgroupFS); err != nil {
		return err
	}
	return removeCgroupMarker(marker)
}

func removeCgroupMarker(marker string) error {
	info, err := os.Lstat(marker)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect cgroup removal marker: %w", err)
	}
	if !info.IsDir() {
		return errors.New("cgroup removal marker is not a directory")
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove cgroup removal marker: %w", err)
	}
	return nil
}

func isCgroupFilesystem(dir string) (bool, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(dir, &stat); err != nil {
		return false, fmt.Errorf("inspect cgroup filesystem: %w", err)
	}
	// CGROUP2_SUPER_MAGIC, also usable in the Darwin development build.
	return stat.Type == 0x63677270, nil
}

func removeCgroupDirectory(dir string, cgroupFS bool) error {
	err := os.Remove(dir)
	switch {
	case err == nil, os.IsNotExist(err):
		return nil
	case !cgroupFS && (errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST)):
		// Only ordinary filesystems need control files unlinked. Never recurse
		// through an unexpected cgroup child that appeared after preflight.
		return os.RemoveAll(dir)
	default:
		return err
	}
}

// commandCgroups lists the child cgroups tenantcmd runs agent commands in.
// Each is removed when its command ends, but one can outlive an agent crash,
// and the leaf's rmdir fails while any child remains. The whole listing is
// checked before anything is killed or removed: the leaf's cgroup.kill
// reaches every child, and an unrelated subtree is not evidence of a stale
// command and must remain intact.
func commandCgroups(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list tenant cgroup: %w", err)
	}
	var children []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if !strings.HasPrefix(entry.Name(), "agent-cmd-") {
			return nil, fmt.Errorf("unexpected child in tenant cgroup: %s", entry.Name())
		}
		// Command cgroups are flat. A grandchild is never agent-managed,
		// even when its name also starts with agent-cmd-.
		grandchildren, err := os.ReadDir(filepath.Join(dir, entry.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue // A finishing command may remove its own cgroup.
		}
		if err != nil {
			return nil, fmt.Errorf("list command cgroup %s: %w", entry.Name(), err)
		}
		for _, child := range grandchildren {
			if child.IsDir() {
				return nil, fmt.Errorf("unexpected child in command cgroup %s: %s", entry.Name(), child.Name())
			}
		}
		children = append(children, entry.Name())
	}
	return children, nil
}

func removeCommandCgroups(dir string, children []string, cgroupFS bool) error {
	for _, name := range children {
		if err := removeCgroupDirectory(filepath.Join(dir, name), cgroupFS); err != nil {
			return fmt.Errorf("remove command cgroup %s: %w", name, err)
		}
	}
	return nil
}

// cgroupDrainTimeout bounds the wait for a killed cgroup to empty.
const cgroupDrainTimeout = 5 * time.Second

// DrainCgroup kills every process in the cgroup subtree at dir and waits for
// it to empty. An empty cgroup is not killed: once written, even while empty,
// some kernels (7.0) kill every process later cloned into the cgroup. A
// missing directory is already drained; an unreadable population fails closed.
// A killed cgroup must be removed, never reused for new processes.
func DrainCgroup(dir string) error {
	deadline := time.Now().Add(cgroupDrainTimeout)
	var killErr error
	killed := false
	for {
		populated, err := cgroupPopulated(dir)
		if err != nil || !populated {
			return err
		}
		if !killed {
			killErr = KillCgroup(dir)
			killed = true
		}
		if time.Now().After(deadline) {
			return errors.Join(fmt.Errorf("cgroup %s still has processes after %s", dir, cgroupDrainTimeout), killErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// KillCgroup SIGKILLs every process in the cgroup subtree at dir, including
// any that left its process group.
func KillCgroup(dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, "cgroup.kill"), os.O_WRONLY, 0) // #nosec G304 -- control file of an agent-managed cgroup
	if err != nil {
		return fmt.Errorf("kill cgroup: %w", err)
	}
	_, err = f.WriteString("1")
	return errors.Join(err, f.Close())
}

func cgroupPopulated(dir string) (bool, error) {
	events, err := os.ReadFile(filepath.Join(dir, "cgroup.events")) // #nosec G304 -- control file of an agent-managed cgroup
	if errors.Is(err, fs.ErrNotExist) {
		if _, statErr := os.Stat(dir); errors.Is(statErr, fs.ErrNotExist) {
			return false, nil
		}
	}
	if err != nil {
		return false, fmt.Errorf("read cgroup events: %w", err)
	}
	var populated, found bool
	for _, line := range strings.Split(string(events), "\n") {
		if value, ok := strings.CutPrefix(line, "populated "); ok {
			if found || (value != "0" && value != "1") {
				return false, errors.New("cgroup events report invalid populated state")
			}
			populated, found = value == "1", true
		}
	}
	if !found {
		return false, errors.New("cgroup events report no populated state")
	}
	return populated, nil
}
