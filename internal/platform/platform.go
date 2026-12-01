package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Platform abstracts OS-specific operations.
type Platform interface {
	ID() string     // "debian" or "rhel"
	String() string // "debian-12", "rhel-9", etc.
	// InstallPackages installs every available package in pkgs and
	// returns an error naming any missing package no configured source offers.
	// Already-installed packages do not require a configured source.
	InstallPackages(ctx context.Context, pkgs ...string) error
	RemovePackages(ctx context.Context, pkgs ...string) error
	// InstallPackageVersion converges a single package to a specific
	// version, used by the agent's update reconciler. apt accepts
	// `pkg=version` directly; dnf needs `pkg-version`. Caller is
	// responsible for triggering a service restart afterwards (the
	// .deb / .rpm post-install hooks usually handle this; the
	// reconciler sequences package install + agent restart so the
	// new binary takes over cleanly).
	InstallPackageVersion(ctx context.Context, pkg, version string) error
	ServiceStart(ctx context.Context, name string) error
	ServiceStop(ctx context.Context, name string) error
	ServiceReload(ctx context.Context, name string) error
	ServiceEnable(ctx context.Context, name string) error
	ConfigPath(service string) string
	LoadMACProfile(ctx context.Context, profile []byte) error
	ValidateServiceConfig(ctx context.Context, name string) error

	// Tenant management
	CreateUser(ctx context.Context, username, homeDir string, uid, gid int) error
	DeleteUser(ctx context.Context, username string) error
	LockUser(ctx context.Context, username string) error
	UnlockUser(ctx context.Context, username string) error
	UserExists(ctx context.Context, username string) bool
	LookupUserIDs(ctx context.Context, username string) (uid, gid int, err error)
	// AddNftablesRule installs the per-uid rules, including the output rule
	// that refuses link-local and IPv6 cloud metadata addresses, and reports
	// whether any was missing. The reconciler re-applies desired state on every tick, so
	// an already-present rule must not be reported as drift.
	AddNftablesRule(ctx context.Context, uid int) (bool, error)
	RemoveNftablesRule(ctx context.Context, uid int) error

	// AddUserToGroup is idempotent. usermod -aG appends the group; if
	// the user is already a member it succeeds without changes. Used by
	// the nginx provisioner to put www-data (Debian) / nginx (RHEL)
	// into each tenant group so the web server can traverse the
	// tenant home dir (mode 0750) and read the per-tenant php-fpm
	// socket (mode 0660, group=tenant).
	AddUserToGroup(ctx context.Context, user, group string) error

	// WebServerUser is the OS account nginx runs as. "www-data" on
	// Debian / Ubuntu, "nginx" on RHEL-family. Exposed so the nginx
	// provisioner doesn't hardcode it and so the cross-platform
	// AddUserToGroup call has a stable target.
	WebServerUser() string
}

// AvailablePackages returns the subset of pkgs already installed or offered
// by a configured package source, as InstallPackages sees it.
func AvailablePackages(ctx context.Context, exec Executor, platformID string, pkgs []string) ([]string, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	var missing []string
	var err error
	switch platformID {
	case "debian":
		missing, err = debianMissing(ctx, exec, pkgs)
	case "rhel":
		missing, err = rhelMissing(ctx, exec, pkgs)
	default:
		return nil, fmt.Errorf("unsupported platform family %s", platformID)
	}
	if err != nil {
		return nil, err
	}
	if len(missing) == 0 {
		return pkgs, nil
	}
	var available []string
	if platformID == "debian" {
		available, err = debianAvailable(ctx, exec, missing)
	} else {
		available, err = rhelAvailable(ctx, exec, missing)
	}
	if err != nil {
		return nil, err
	}
	unavailable := make(map[string]bool, len(missing))
	for _, pkg := range missing {
		unavailable[pkg] = true
	}
	for _, pkg := range available {
		delete(unavailable, pkg)
	}
	var out []string
	for _, pkg := range pkgs {
		if !unavailable[pkg] {
			out = append(out, pkg)
		}
	}
	return out, nil
}

// Package database queries use exit 1 for absent packages. All other
// failures, including cancellation with partial stdout, invalidate the result.
func packageQueryError(ctx context.Context, command string, res CmdResult, err error, allowMissing bool) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%s: %w", command, ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("%s: %w", command, err)
	}
	if res.ExitCode != 0 && (!allowMissing || res.ExitCode != 1) {
		return fmt.Errorf("%s: exit %d: %s", command, res.ExitCode, res.Stderr)
	}
	return nil
}

// untranslatedEnv is the agent's environment with LC_ALL=C last, so a
// command whose human-readable output is parsed prints it untranslated.
func untranslatedEnv() []string {
	return append(os.Environ(), "LC_ALL=C")
}

// runUntranslated runs command with untranslatedEnv. The command name stays
// the binary itself, so callers and test executors see apt-cache, not env.
func runUntranslated(ctx context.Context, exec Executor, command string, args ...string) (CmdResult, error) {
	envExec, ok := exec.(EnvExecutor)
	if !ok {
		return CmdResult{}, fmt.Errorf("%s: executor cannot set LC_ALL=C for parseable output", command)
	}
	return envExec.RunEnv(ctx, untranslatedEnv(), command, args...)
}

// ErrPackageInstall marks a package manager run that failed. A later run can
// succeed, for example after a mirror dropped connections, unlike a request
// for a package no configured source carries.
var ErrPackageInstall = errors.New("package install failed")

// unavailablePackagesError names the requested packages missing from
// available, or returns nil when there are none.
func unavailablePackagesError(requested, available []string) error {
	known := make(map[string]bool, len(available))
	for _, pkg := range available {
		known[pkg] = true
	}
	var missing []string
	for _, pkg := range requested {
		if !known[pkg] {
			missing = append(missing, pkg)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("packages not available from any configured source: %s", strings.Join(missing, ", "))
}
