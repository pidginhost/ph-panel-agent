package host

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// ErrLinkProtection marks a mandatory security prerequisite. Callers must stop
// startup on this error, even when other host bootstrap failures are nonfatal.
var ErrLinkProtection = errors.New("kernel link protection required")

// The agent works as root inside directories tenants own, so it relies on
// the kernel's link protection as a floor under its own no-follow code:
// fs.protected_hardlinks restricts cross-owner hard links, while
// fs.protected_symlinks restricts following another user's symlink in a
// sticky world-writable directory such as /tmp. Neither replaces the
// descriptor-based checks or the ban on chowning existing tenant files.
const (
	linkProtectionConfFile = "/etc/sysctl.d/99-phpanel-link-protection.conf"
	protectedHardlinksPath = "/proc/sys/fs/protected_hardlinks"
	protectedSymlinksPath  = "/proc/sys/fs/protected_symlinks"
	linkProtectionConf     = "# Managed by phpanel-agent: tenant homes rely on the kernel's link protection.\n" +
		"fs.protected_hardlinks = 1\n" +
		"fs.protected_symlinks = 1\n"
)

var linkProtectionSettings = []struct {
	key  string
	path string
}{
	{key: "fs.protected_hardlinks", path: protectedHardlinksPath},
	{key: "fs.protected_symlinks", path: protectedSymlinksPath},
}

// ensureLinkProtection persists fs.protected_hardlinks = 1 and
// fs.protected_symlinks = 1 in sysctl.d, so they survive a reboot, and turns
// on either one the running kernel has off. root redirects every path for
// tests; production passes "".
func ensureLinkProtection(root string) error {
	var errs []error
	if err := persistLinkProtection(root); err != nil {
		// Still turn on both live protections if persistence is unavailable.
		// Startup remains blocked until both live and persistent state converge.
		errs = append(errs, err)
	}
	for _, setting := range linkProtectionSettings {
		value, err := readSysctl(root, setting.path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", setting.key, err))
			continue
		}
		if value == "1" {
			continue
		}
		if err := writeSysctl(root, setting.path); err != nil {
			errs = append(errs, fmt.Errorf("set %s: %w", setting.key, err))
			continue
		}
		if value, err = readSysctl(root, setting.path); err != nil || value != "1" {
			errs = append(errs, errors.Join(fmt.Errorf("%s is %q after setting it to 1", setting.key, value), err))
			continue
		}
		slog.Info("host bootstrap: enabled kernel link protection", "setting", setting.key)
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("%w: %w", ErrLinkProtection, err)
	}
	return nil
}

func persistLinkProtection(root string) error {
	confPath := rootedPath(root, linkProtectionConfFile)
	if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil { // #nosec G301 -- /etc/sysctl.d is a world-readable system config directory
		return fmt.Errorf("create %s: %w", filepath.Dir(linkProtectionConfFile), err)
	}
	if _, err := provisioner.WriteFileIfChanged(confPath, []byte(linkProtectionConf), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", linkProtectionConfFile, err)
	}
	return checkLinkProtectionConfig(root)
}

func readSysctl(root, path string) (string, error) {
	body, err := readRootedFile(root, path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

func writeSysctl(root, path string) error {
	// The kernel file always exists; never create one in its place.
	f, err := os.OpenFile(rootedPath(root, path), os.O_WRONLY|os.O_TRUNC, 0) // #nosec G304 -- fixed /proc/sys path, optionally redirected under a test root
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString("1\n")
	return errors.Join(writeErr, f.Close())
}

// validateLinkProtection checks live and persistent kernel link protection.
func validateLinkProtection(opts BootstrapValidationOptions, cfg *config.Config, add addValidationCheck) {
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.System), "none") {
		add("kernel link protection", ValidationStatusSkip, "system provisioner disabled")
		return
	}
	var problems []string
	for _, setting := range linkProtectionSettings {
		value, err := readSysctl(opts.Root, setting.path)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: %v", setting.key, err))
		case value != "1":
			problems = append(problems, fmt.Sprintf("%s = %s, want 1", setting.key, value))
		}
	}
	if err := checkLinkProtectionConfig(opts.Root); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		add("kernel link protection", ValidationStatusFail, strings.Join(problems, "; "))
		return
	}
	add("kernel link protection", ValidationStatusPass, "live and persistent fs.protected_hardlinks = 1, fs.protected_symlinks = 1")
}
