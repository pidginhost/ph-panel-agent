// Package domlogs owns the root-controlled tree that holds the access,
// error, and bandwidth logs nginx writes for each tenant.
//
// nginx's master process runs as root and opens every access_log and
// error_log path on start and on each reload. Those paths must therefore
// never sit in a directory a tenant can write: a tenant who swaps a log
// file or its directory for a symlink would otherwise get root-opened
// append access to any file on the host (the CVE-2016-1247 class). The
// layout mirrors cPanel's domlogs:
//
//	<base>            agent-owned, mode 0755
//	<base>/<username> agent-owned, group = tenant group, mode 0750
//
// The tenant group can read its own logs, and the web server user (a
// member of every tenant group) can reopen them after a log rotation
// signal, but neither can create, rename, or replace entries.
package domlogs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// DefaultBaseDir is the production location of the per-tenant nginx log
// directories.
const DefaultBaseDir = "/var/log/phpanel/domlogs"

// BandwidthLogName is the per-tenant log every vhost appends its
// phpanel_usage lines to.
const BandwidthLogName = "bandwidth.log"

const (
	accessLogSuffix = "-access.log"
	errorLogSuffix  = "-error.log"

	baseDirMode   = 0o755
	tenantDirMode = 0o750
)

// AccessLogName returns the file name of a vhost's access log.
func AccessLogName(domain string) string { return domain + accessLogSuffix }

// ErrorLogName returns the file name of a vhost's error log.
func ErrorLogName(domain string) string { return domain + errorLogSuffix }

// IsErrorLogName reports whether name is a vhost error log file name.
func IsErrorLogName(name string) bool {
	return strings.HasSuffix(name, errorLogSuffix) && len(name) > len(errorLogSuffix)
}

// LogPath returns the path of the log file name directly inside tenantDir.
// name is derived from a domain name, so anything that is not a single
// path element is refused: nginx opens the result as root.
func LogPath(tenantDir, name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return "", fmt.Errorf("invalid log file name %q", name)
	}
	return filepath.Join(tenantDir, name), nil
}

// TenantDir returns <baseDir>/<username> after validating both parts, so
// the result is always a single directory directly below baseDir.
func TenantDir(baseDir, username string) (string, error) {
	return tenantDir(baseDir, username, platform.ValidateUsername)
}

// tenantDir builds the tenant's directory with a caller-chosen name check.
// Teardown uses the charset-only check so a directory created for a name
// that is now reserved can still be removed; everything else refuses it.
func tenantDir(baseDir, username string, validateName func(string) error) (string, error) {
	if err := validateBaseDir(baseDir); err != nil {
		return "", err
	}
	if err := validateName(username); err != nil {
		return "", err
	}
	return filepath.Join(baseDir, username), nil
}

// validateBaseDir accepts only a clean absolute path that renders safely
// into nginx and logrotate configuration.
func validateBaseDir(baseDir string) error {
	if baseDir == "" || baseDir == "/" || !filepath.IsAbs(baseDir) || filepath.Clean(baseDir) != baseDir {
		return fmt.Errorf("invalid domlogs base directory %q", baseDir)
	}
	for _, r := range baseDir {
		if r < 0x21 || r == 0x7f || strings.ContainsRune("\"'`;{}$\\#*?[]", r) {
			return fmt.Errorf("invalid domlogs base directory %q", baseDir)
		}
	}
	return nil
}

// EnsureTenantDir creates baseDir and its per-tenant directory and returns
// the latter. Neither managed directory is created, opened, or adjusted
// through a symlink: each is opened with O_NOFOLLOW and its owner and mode
// are set through that descriptor. The base directory's parents are
// verified, agent-controlled directories opened one component at a time.
//
// The tenant directory ends up owned by the agent's effective uid (root in
// production) with mode 0750. gid >= 0 sets its group to the tenant group;
// a negative gid leaves the group unchanged, for callers that have no
// platform to resolve the group with.
func EnsureTenantDir(baseDir, username string, gid int) (string, error) {
	dir, err := TenantDir(baseDir, username)
	if err != nil {
		return "", err
	}
	parentFile, err := openLogParent(filepath.Dir(baseDir), true, 0)
	if err != nil {
		return "", err
	}
	defer parentFile.Close()

	base, err := ensureDirAt(parentFile, filepath.Base(baseDir), baseDir, baseDirMode, os.Getegid())
	if err != nil {
		return "", err
	}
	defer base.Close()

	tenant, err := ensureDirAt(base, username, dir, tenantDirMode, gid)
	if err != nil {
		return "", err
	}
	if err := validateLogEntries(tenant); err != nil {
		tenant.Close()
		return "", err
	}
	if err := tenant.Close(); err != nil {
		return "", fmt.Errorf("close %s: %w", dir, err)
	}
	return dir, nil
}

// ensureDirAt creates name below parent when missing, opens it without
// following a symlink, and converges its owner, group, and mode through the
// returned descriptor. gid < 0 keeps the current group.
func ensureDirAt(parent *os.File, name, path string, mode os.FileMode, gid int) (*os.File, error) {
	parentFD := int(parent.Fd()) // #nosec G115 -- a live *os.File descriptor always fits in int
	if err := unix.Mkdirat(parentFD, name, uint32(mode)); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s (refusing symlink or non-directory): %w", path, err)
	}
	dir := os.NewFile(uintptr(fd), path) // #nosec G115 -- fd is a non-negative descriptor returned by openat
	if err := convergeDir(dir, path, mode, gid); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

func convergeDir(dir *os.File, path string, mode os.FileMode, gid int) error {
	info, err := dir.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("stat %s: no ownership information", path)
	}
	uid := os.Geteuid()
	if int(st.Uid) != uid {
		return fmt.Errorf("refusing tenant-controlled log directory %s", path)
	}
	wantGID := int(st.Gid)
	if gid >= 0 {
		wantGID = gid
	}
	if int(st.Uid) != uid || int(st.Gid) != wantGID {
		if err := dir.Chown(uid, wantGID); err != nil {
			return fmt.Errorf("chown %s: %w", path, err)
		}
	}
	if info.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != mode {
		if err := dir.Chmod(mode); err != nil {
			return fmt.Errorf("chmod %s: %w", path, err)
		}
	}
	return nil
}

// RequireTenantDir reports an error unless <baseDir>/<username> exists as
// an agent-owned, non-writable directory beneath trusted ancestors, with
// only regular single-link entries. Writers that did not prepare the directory
// themselves check it first: nginx -t fails for the whole host when any
// vhost names a log file in a missing directory.
func RequireTenantDir(baseDir, username string) error {
	dir, err := TenantDir(baseDir, username)
	if err != nil {
		return err
	}
	parent, err := openLogParent(filepath.Dir(baseDir), false, 0)
	if err != nil {
		return err
	}
	defer parent.Close()
	base, err := openManagedDir(parent, filepath.Base(baseDir), baseDir)
	if err != nil {
		return err
	}
	defer base.Close()
	tenant, err := openManagedDir(base, username, dir)
	if err != nil {
		return err
	}
	defer tenant.Close()
	return validateLogEntries(tenant)
}

// RemoveTenantDir deletes <baseDir>/<username> and everything in it. A
// symlink at the tenant entry is unlinked rather than followed, and
// symlinks inside the directory are removed without touching their
// targets. A missing base or tenant directory is not an error.
func RemoveTenantDir(baseDir, username string) error {
	dir, err := tenantDir(baseDir, username, platform.ValidateAccountName)
	if err != nil {
		return err
	}
	parent, err := openLogParent(filepath.Dir(baseDir), false, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer parent.Close()
	base, err := openManagedDir(parent, filepath.Base(baseDir), baseDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer base.Close()
	// All ancestors and the base are now known to be non-replaceable by
	// tenants. RemoveAll never follows symlinks within the tenant entry.
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove %s: %w", dir, err)
	}
	return nil
}
