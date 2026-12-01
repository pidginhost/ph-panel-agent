package platform

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"strconv"
	"strings"
)

type RHELProvider struct {
	distro  string
	version string
	exec    Executor
}

// NewRHELProvider constructs a RHELProvider with the given executor.
func NewRHELProvider(distro, version string, exec Executor) *RHELProvider {
	return &RHELProvider{distro: distro, version: version, exec: exec}
}

func (r *RHELProvider) ID() string     { return "rhel" }
func (r *RHELProvider) String() string { return fmt.Sprintf("%s-%s", r.distro, r.version) }

// InstallPackageVersion converges a package to a specific version
// on AlmaLinux / RHEL family. dnf's syntax is `pkg-version`
// (hyphen, not equals). `--allowerasing` lets a downgrade replace
// the installed package; `-y` for non-interactive.
func (r *RHELProvider) InstallPackageVersion(ctx context.Context, pkg, version string) error {
	if pkg == "" || version == "" {
		return fmt.Errorf("pkg and version are required")
	}
	res, err := r.exec.Run(ctx,
		"dnf", "install", "-y",
		"--allowerasing",
		pkg+"-"+version,
	)
	if err != nil {
		return fmt.Errorf("dnf install %s-%s: %w", pkg, version, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("dnf install %s-%s: exit %d: %s",
			pkg, version, res.ExitCode, res.Stderr)
	}
	return nil
}

func (r *RHELProvider) InstallPackages(ctx context.Context, pkgs ...string) error {
	if len(pkgs) == 0 {
		return nil
	}
	missing, err := rhelMissing(ctx, r.exec, pkgs)
	if err != nil || len(missing) == 0 {
		return err
	}
	// Install the available packages, then report the unavailable ones;
	// see DebianProvider.InstallPackages.
	available, err := rhelAvailable(ctx, r.exec, missing)
	if err != nil {
		return err
	}
	return errors.Join(r.installAvailable(ctx, available), unavailablePackagesError(missing, available))
}

func (r *RHELProvider) installAvailable(ctx context.Context, available []string) error {
	if len(available) == 0 {
		return nil
	}
	if err := maskDistroPHPFPMUnits(ctx, r.exec, available); err != nil {
		return err
	}
	args := append([]string{"install", "-y", "--disablerepo=phpanel", "--disablerepo=nsjail"}, available...)
	res, err := r.exec.Run(ctx, "dnf", args...)
	if err != nil {
		return fmt.Errorf("dnf install: %w: %w", ErrPackageInstall, err)
	}
	if res.ExitCode != 0 {
		if retry, retryErr := r.retryInstallAfterClean(ctx, args); retryErr == nil && retry.ExitCode == 0 {
			return nil
		} else if retryErr != nil {
			return fmt.Errorf("dnf install: %w: exit %d: %s; retry after dnf clean packages failed: %w", ErrPackageInstall, res.ExitCode, res.Stderr, retryErr)
		} else {
			return fmt.Errorf("dnf install: %w: exit %d: %s; retry exit %d: %s", ErrPackageInstall, res.ExitCode, res.Stderr, retry.ExitCode, retry.Stderr)
		}
	}
	return nil
}

func (r *RHELProvider) retryInstallAfterClean(ctx context.Context, installArgs []string) (CmdResult, error) {
	clean, err := r.exec.Run(ctx, "dnf", "clean", "packages")
	if err != nil {
		return CmdResult{}, fmt.Errorf("dnf clean packages: %w", err)
	}
	if clean.ExitCode != 0 {
		return CmdResult{}, fmt.Errorf("dnf clean packages: exit %d: %s", clean.ExitCode, clean.Stderr)
	}
	res, err := r.exec.Run(ctx, "dnf", installArgs...)
	if err != nil {
		return res, fmt.Errorf("dnf install retry: %w", err)
	}
	return res, nil
}

// rhelAvailable returns the subset of pkgs that dnf can install.
func rhelAvailable(ctx context.Context, exec Executor, pkgs []string) ([]string, error) {
	args := append([]string{"repoquery", "--available", "--qf", "%{name}", "--disablerepo=phpanel", "--disablerepo=nsjail"}, pkgs...)
	res, err := exec.Run(ctx, "dnf", args...)
	if err := packageQueryError(ctx, "dnf repoquery", res, err, false); err != nil {
		return nil, err
	}
	known := make(map[string]struct{})
	for _, line := range strings.Split(res.Stdout, "\n") {
		name := strings.TrimSpace(line)
		if name != "" {
			known[name] = struct{}{}
		}
	}
	out := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		if _, ok := known[p]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func rhelMissing(ctx context.Context, exec Executor, pkgs []string) ([]string, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	// Query the installed set: rpm -q uses nonzero exits both for missing
	// names and database failures, which cannot safely be distinguished.
	res, err := exec.Run(ctx, "rpm", "-qa", "--qf", "%{NAME}\n")
	if err := packageQueryError(ctx, "rpm query", res, err, false); err != nil {
		return nil, err
	}
	installed := make(map[string]struct{}, len(pkgs))
	for _, line := range strings.Split(res.Stdout, "\n") {
		name := strings.TrimSpace(line)
		if name != "" {
			installed[name] = struct{}{}
		}
	}
	out := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		if _, ok := installed[p]; !ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func (r *RHELProvider) RemovePackages(ctx context.Context, pkgs ...string) error {
	args := append([]string{"remove", "-y"}, pkgs...)
	res, err := r.exec.Run(ctx, "dnf", args...)
	if err != nil {
		return fmt.Errorf("dnf remove: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("dnf remove: exit %d: %s", res.ExitCode, res.Stderr)
	}
	return nil
}

func (r *RHELProvider) ServiceStart(ctx context.Context, name string) error {
	return r.systemctl(ctx, "start", name)
}

func (r *RHELProvider) ServiceStop(ctx context.Context, name string) error {
	return r.systemctl(ctx, "stop", name)
}

func (r *RHELProvider) ServiceReload(ctx context.Context, name string) error {
	return r.systemctl(ctx, "reload", name)
}

func (r *RHELProvider) ServiceEnable(ctx context.Context, name string) error {
	return r.systemctl(ctx, "enable", name)
}

func (r *RHELProvider) systemctl(ctx context.Context, action, name string) error {
	res, err := r.exec.Run(ctx, "systemctl", action, name)
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %w", action, name, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("systemctl %s %s: exit %d: %s", action, name, res.ExitCode, res.Stderr)
	}
	return nil
}

func (r *RHELProvider) ConfigPath(service string) string {
	switch service {
	case "nginx":
		return "/etc/nginx/conf.d"
	default:
		return fmt.Sprintf("/etc/%s", service)
	}
}

func (r *RHELProvider) LoadMACProfile(ctx context.Context, profile []byte) error {
	// SELinux policy loading — stub for Phase 2
	// Full implementation will write profile to temp file and run semodule -i
	_ = profile
	return nil
}

func (r *RHELProvider) CreateUser(ctx context.Context, username, homeDir string, uid, gid int) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	// See debian.go for why uid<=0 omits -u and when an existing
	// same-named group is adopted.
	idArgs, err := tenantUseraddIDArgs(ctx, r.exec, username, uid, gid)
	if err != nil {
		return err
	}
	args := append([]string{"-m", "-d", homeDir}, idArgs...)
	args = append(args, "-c", tenantUserGECOS, "-s", "/usr/sbin/nologin", username)
	res, err := r.exec.Run(ctx, "useradd", args...)
	if err != nil {
		return fmt.Errorf("useradd %s: %w", username, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("useradd %s: exit %d: %s", username, res.ExitCode, res.Stderr)
	}

	// 0750 so the web server user (added to the tenant group later)
	// can traverse into public_html. See debian.go for the full
	// rationale.
	res, err = r.exec.Run(ctx, "chmod", "0750", homeDir)
	if err != nil {
		return fmt.Errorf("chmod 0750 %s: %w", homeDir, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("chmod 0750 %s: exit %d: %s", homeDir, res.ExitCode, res.Stderr)
	}
	return nil
}

func (r *RHELProvider) AddUserToGroup(ctx context.Context, userName, group string) error {
	// See debian.go: userName is the web server account, group the tenant's.
	if err := ValidateAccountName(userName); err != nil {
		return err
	}
	if err := validateTenantGroup(ctx, r.exec, group); err != nil {
		return err
	}
	res, err := r.exec.Run(ctx, "usermod", "-aG", group, userName)
	if err != nil {
		return fmt.Errorf("usermod -aG %s %s: %w", group, userName, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("usermod -aG %s %s: exit %d: %s", group, userName, res.ExitCode, res.Stderr)
	}
	return nil
}

// WebServerUser is "nginx" on RHEL-family distros.
func (r *RHELProvider) WebServerUser() string { return "nginx" }

func (r *RHELProvider) DeleteUser(ctx context.Context, username string) error {
	return deleteTenantUser(ctx, r.exec, username)
}

func (r *RHELProvider) LockUser(ctx context.Context, username string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	res, err := r.exec.Run(ctx, "usermod", "-L", username)
	if err != nil {
		return fmt.Errorf("usermod -L %s: %w", username, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("usermod -L %s: exit %d: %s", username, res.ExitCode, res.Stderr)
	}
	return nil
}

func (r *RHELProvider) UnlockUser(ctx context.Context, username string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	res, err := r.exec.Run(ctx, "usermod", "-U", username)
	if err != nil {
		return fmt.Errorf("usermod -U %s: %w", username, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("usermod -U %s: exit %d: %s", username, res.ExitCode, res.Stderr)
	}
	return nil
}

func (r *RHELProvider) UserExists(ctx context.Context, username string) bool {
	res, err := r.exec.Run(ctx, "id", username)
	if err != nil {
		return false
	}
	return res.ExitCode == 0
}

func (r *RHELProvider) LookupUserIDs(_ context.Context, username string) (int, int, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup user %q: %w", username, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse gid %q: %w", u.Gid, err)
	}
	return uid, gid, nil
}

func (r *RHELProvider) AddNftablesRule(ctx context.Context, uid int) (bool, error) {
	return addTenantNftRules(ctx, r.exec, uid)
}

func (r *RHELProvider) ValidateServiceConfig(ctx context.Context, name string) error {
	var cmd string
	var args []string
	switch name {
	case "nginx":
		cmd = "nginx"
		args = []string{"-t"}
	case "dovecot":
		cmd = "doveconf"
		args = []string{"-n"}
	default:
		return nil // no validation available for this service
	}
	res, err := r.exec.Run(ctx, cmd, args...)
	if ctx.Err() != nil {
		return fmt.Errorf("validate %s config: %w", name, ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("validate %s config: %w", name, err)
	}
	if res.ExitCode < 0 {
		return fmt.Errorf("%s config validation interrupted", name)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("%s %w: %s", name, ErrServiceConfigRejected, res.Stderr)
	}
	return nil
}

func (r *RHELProvider) RemoveNftablesRule(ctx context.Context, uid int) error {
	return removeTenantNftRules(ctx, r.exec, uid)
}
