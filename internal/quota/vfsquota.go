package quota

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// VFSQuota is the Backend for ext4/xfs and other filesystems that
// implement the Linux VFS quota subsystem. It enforces per-user hard
// caps with setquota, activates enforcement with quotaon, and reports
// usage with repquota. There is no per-tenant container, so
// EnsureTenant and RemoveTenant are no-ops: a tenant's blocks are
// accounted by uid on the shared home-base filesystem.
type VFSQuota struct {
	exec     platform.Executor
	homeBase string

	// File seams, defaulted to the real host paths and overridden in
	// tests. mountinfoPath is read to resolve the mount that owns the
	// home base; fstabPath is patched to make the usrquota option
	// survive a reboot.
	mountinfoPath string
	fstabPath     string
}

// NewVFSQuota builds a VFS quota backend for the given home base.
func NewVFSQuota(exec platform.Executor, homeBase string) *VFSQuota {
	return &VFSQuota{
		exec:          exec,
		homeBase:      homeBase,
		mountinfoPath: defaultMountinfoPath,
		fstabPath:     "/etc/fstab",
	}
}

// Name identifies the backend.
func (q *VFSQuota) Name() string { return "vfsquota" }

// EnsureReady enables user disk quotas on the mount that owns the home
// base. Three idempotent steps: ensure the mount carries usrquota
// (patch fstab then remount), seed aquota.user with quotacheck when it
// is absent, and activate enforcement with quotaon. quotaon reports
// two non-zero conditions that are really success ("already on",
// "Device or resource busy" when the kernel already has quota enabled
// via filesystem-native metadata); both are tolerated.
func (q *VFSQuota) EnsureReady(ctx context.Context) error {
	entry, err := lookupMountEntry(q.mountinfoPath, q.homeBase)
	if err != nil {
		return fmt.Errorf("lookup mount for %s: %w", q.homeBase, err)
	}
	mountPoint := entry.mount

	if !hasMountOption(entry.options, "usrquota") {
		if err := q.patchFstabAddOption(mountPoint, "usrquota"); err != nil {
			return fmt.Errorf("patch fstab: %w", err)
		}
		if err := q.run(ctx, "mount", "-o", "remount,usrquota", mountPoint); err != nil {
			return fmt.Errorf("remount %s with usrquota: %w", mountPoint, err)
		}
	}

	aquotaPath := filepath.Join(mountPoint, "aquota.user")
	if _, statErr := os.Stat(aquotaPath); os.IsNotExist(statErr) {
		if err := q.run(ctx, "quotacheck", "-cum", mountPoint); err != nil {
			return fmt.Errorf("quotacheck %s: %w", mountPoint, err)
		}
	}

	res, err := q.exec.Run(ctx, "quotaon", "-u", mountPoint)
	if err != nil {
		return fmt.Errorf("quotaon %s: %w", mountPoint, err)
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(res.Stderr + res.Stdout)
		if strings.Contains(msg, "Enforcing user quota already on") ||
			strings.Contains(msg, "Device or resource busy") {
			return nil
		}
		return fmt.Errorf("quotaon %s: exit %d: %s", mountPoint, res.ExitCode, msg)
	}
	return nil
}

// EnsureTenant has no per-tenant container on a VFS filesystem.
func (q *VFSQuota) EnsureTenant(_ context.Context, _ TenantRef) error { return nil }

// RemoveTenant has nothing to tear down on a VFS filesystem; the
// tenant's home directory removal (userdel -r) reclaims the blocks.
func (q *VFSQuota) RemoveTenant(_ context.Context, _ TenantRef) error { return nil }

// SetQuota applies hardBytes as the tenant's hard block limit and
// inodesSoft/inodesHard as the inode limits via setquota. The block
// soft limit is left at zero. A value of zero for any of the three
// leaves that particular limit unlimited. setquota's positional
// argument order is: block-soft block-hard inode-soft inode-hard.
func (q *VFSQuota) SetQuota(ctx context.Context, t TenantRef, hardBytes, inodesSoft, inodesHard uint64) (bool, error) {
	if t.UID <= 0 {
		return false, fmt.Errorf("setquota: invalid uid %d for %s", t.UID, t.Username)
	}
	hardKB := hardBytes / 1024
	fs := q.resolveQuotaFilesystem()
	desired := quotaLimits{blockSoftKB: 0, blockHardKB: hardKB, inodeSoft: inodesSoft, inodeHard: inodesHard}
	if current, ok := q.currentLimits(ctx, fs, t.Username); ok && current == desired {
		return false, nil
	}
	if err := q.writeLimits(ctx, fs, t, desired); err != nil {
		return false, err
	}
	return true, nil
}

func (q *VFSQuota) writeLimits(ctx context.Context, fs string, t TenantRef, limits quotaLimits) error {
	if err := q.run(ctx, "setquota", "-u", strconv.Itoa(t.UID), "0", strconv.FormatUint(limits.blockHardKB, 10),
		strconv.FormatUint(limits.inodeSoft, 10), strconv.FormatUint(limits.inodeHard, 10), fs); err != nil {
		return fmt.Errorf("setquota for %s: %w", t.Username, err)
	}
	return nil
}

// quotaLimits is the complete set of limits that SetQuota writes. The
// desired block soft limit is always zero, but it must still be compared
// so an operator-set soft limit is cleared on the next reconcile.
type quotaLimits struct {
	blockSoftKB uint64
	blockHardKB uint64
	inodeSoft   uint64
	inodeHard   uint64
}

// currentLimits reads the tenant's applied caps from repquota's CSV
// output, which names its columns and so survives the optional grace
// columns that make the default report's layout ambiguous. ok=false when
// the report cannot be read or does not mention the tenant; the caller
// then applies the caps rather than assuming they already match.
func (q *VFSQuota) currentLimits(ctx context.Context, fs, username string) (quotaLimits, bool) {
	res, err := q.runRepquotaCSV(ctx, fs)
	if err != nil || res.ExitCode != 0 {
		return quotaLimits{}, false
	}

	reader := csv.NewReader(strings.NewReader(res.Stdout))
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true
	var columns map[string]int
	for {
		fields, readErr := reader.Read()
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return quotaLimits{}, false
		}
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		if columns == nil {
			var ok bool
			columns, ok = quotaCSVColumns(fields)
			if !ok {
				columns = nil
			}
			continue
		}
		userColumn := columns["User"]
		if userColumn >= len(fields) {
			continue
		}
		user := fields[userColumn]
		if strings.HasPrefix(user, "#") || user != username {
			continue
		}
		value := func(name string) (string, bool) {
			column := columns[name]
			if column >= len(fields) {
				return "", false
			}
			return fields[column], true
		}
		blockSoftRaw, hasBlockSoft := value("BlockSoftLimit")
		blockHardRaw, hasBlockHard := value("BlockHardLimit")
		inodeSoftRaw, hasInodeSoft := value("FileSoftLimit")
		inodeHardRaw, hasInodeHard := value("FileHardLimit")
		if !hasBlockSoft || !hasBlockHard || !hasInodeSoft || !hasInodeHard {
			return quotaLimits{}, false
		}
		blockSoft, okBlockSoft := parseCSVLimit(blockSoftRaw)
		blockHard, okBlockHard := parseCSVLimit(blockHardRaw)
		inodeSoft, okInodeSoft := parseCSVLimit(inodeSoftRaw)
		inodeHard, okInodeHard := parseCSVLimit(inodeHardRaw)
		if !okBlockSoft || !okBlockHard || !okInodeSoft || !okInodeHard {
			return quotaLimits{}, false
		}
		return quotaLimits{
			blockSoftKB: blockSoft,
			blockHardKB: blockHard,
			inodeSoft:   inodeSoft,
			inodeHard:   inodeHard,
		}, true
	}
	return quotaLimits{}, false
}

func (q *VFSQuota) runRepquotaCSV(ctx context.Context, fs string) (platform.CmdResult, error) {
	args := []string{"-u", "-v", "-O", "csv", fs}
	if envExec, ok := q.exec.(platform.EnvExecutor); ok {
		return envExec.RunEnv(ctx, []string{"LC_ALL=C"}, "repquota", args...)
	}
	return q.exec.Run(ctx, "repquota", args...)
}

func quotaCSVColumns(fields []string) (map[string]int, bool) {
	required := map[string]struct{}{
		"User": {}, "BlockSoftLimit": {}, "BlockHardLimit": {},
		"FileSoftLimit": {}, "FileHardLimit": {},
	}
	columns := make(map[string]int, len(required))
	for i, field := range fields {
		if _, needed := required[field]; !needed {
			continue
		}
		if _, duplicate := columns[field]; duplicate {
			return nil, false
		}
		columns[field] = i
	}
	if len(columns) != len(required) {
		return nil, false
	}
	return columns, true
}

// parseCSVLimit reads one repquota limit column. An empty column means
// "no limit", which repquota also spells as 0.
func parseCSVLimit(value string) (uint64, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// Usage runs repquota over the home base and returns used bytes keyed
// by username. root and the header rows are skipped. repquota reports
// block usage in 1KiB units; the result is converted to bytes.
func (q *VFSQuota) Usage(ctx context.Context) (map[string]uint64, error) {
	// The quota lives on the filesystem that contains the home base, not
	// on the home base path itself. On a single-disk host /home is just a
	// directory on /, and repquota answers "Mountpoint (or device) /home
	// not found or has no quota enabled", so every tenant's usage came
	// back empty while the caps were being enforced correctly. SetQuota
	// already resolves the owning mount; this has to agree with it.
	res, err := q.exec.Run(ctx, "repquota", "-u", "-p", q.resolveQuotaFilesystem())
	if err != nil {
		return nil, fmt.Errorf("repquota: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("repquota exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	out := make(map[string]uint64)
	scanner := bufio.NewScanner(strings.NewReader(res.Stdout))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" ||
			strings.HasPrefix(line, "*") ||
			strings.HasPrefix(line, "Block") ||
			strings.HasPrefix(line, "User") ||
			strings.HasPrefix(line, "-") {
			continue
		}
		fields := strings.Fields(line)
		// User flags blocks_used soft hard [grace] inodes ...
		if len(fields) < 3 {
			continue
		}
		user := fields[0]
		if user == "" || strings.HasPrefix(user, "#") || user == "root" {
			continue
		}
		blocksKB, err := strconv.ParseUint(fields[2], 10, 64)
		if err != nil {
			continue
		}
		if blocksKB > math.MaxUint64/1024 {
			return nil, fmt.Errorf("repquota usage for %s overflows bytes", user)
		}
		out[user] = blocksKB * 1024
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan repquota: %w", err)
	}
	return out, nil
}

// resolveQuotaFilesystem returns the mount point that owns the home
// base, suitable as setquota's filesystem argument. Falls back to the
// home base itself when mountinfo cannot be read or parsed so the
// command still targets a plausible path in unusual environments.
func (q *VFSQuota) resolveQuotaFilesystem() string {
	entry, err := lookupMountEntry(q.mountinfoPath, q.homeBase)
	if err != nil {
		return q.homeBase
	}
	return entry.mount
}

// run executes a command and folds a non-zero exit into a Go error so
// callers handle one failure shape.
func (q *VFSQuota) run(ctx context.Context, command string, args ...string) error {
	res, err := q.exec.Run(ctx, command, args...)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("%s exit %d: %s", command, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// patchFstabAddOption appends option to the mount-option field of the
// fstab entry whose mount point matches mountPoint. Idempotent: an
// entry already carrying the option is left untouched. A missing entry
// (transient mount, or /home as a directory under /) is not an error —
// the caller's remount applies the option to the running session.
func (q *VFSQuota) patchFstabAddOption(mountPoint, option string) error {
	body, err := os.ReadFile(q.fstabPath) // #nosec G304 -- agent-managed system file or test fixture
	if err != nil {
		return err
	}
	lines := strings.Split(string(body), "\n")
	patched := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if fields[1] != mountPoint {
			continue
		}
		if hasMountOption(fields[3], option) {
			// A failed directory sync leaves the option visible before it is durable.
			if _, err := provisioner.ReplaceSystemFile(q.fstabPath, body, 0o644); err != nil {
				return fmt.Errorf("persist %s: %w", q.fstabPath, err)
			}
			return nil
		}
		fields[3] += "," + option
		lines[i] = strings.Join(fields, " ")
		patched = true
	}
	if !patched {
		return nil
	}
	// Replace by rename: a crash during an in-place write would leave a
	// truncated fstab and an unbootable host.
	if _, err := provisioner.ReplaceSystemFile(q.fstabPath, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", q.fstabPath, err)
	}
	return nil
}

// DiskLimitMB reads the applied hard block cap in MiB.
func (q *VFSQuota) DiskLimitMB(ctx context.Context, username string) (uint64, error) {
	limits, ok := q.currentLimits(ctx, q.resolveQuotaFilesystem(), username)
	if !ok {
		return 0, fmt.Errorf("read applied VFS disk limit for %s", username)
	}
	return limits.blockHardKB / 1024, nil
}
