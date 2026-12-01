package platform

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/user"
	"strconv"
	"strings"
)

type DebianProvider struct {
	distro  string
	version string
	exec    Executor
}

// NewDebianProvider constructs a DebianProvider with the given executor.
func NewDebianProvider(distro, version string, exec Executor) *DebianProvider {
	return &DebianProvider{distro: distro, version: version, exec: exec}
}

func (d *DebianProvider) ID() string     { return "debian" }
func (d *DebianProvider) String() string { return fmt.Sprintf("%s-%s", d.distro, d.version) }

// InstallPackageVersion runs `apt-get install pkg=version`, the
// canonical way to converge a package to a specific version on
// Debian/Ubuntu. apt rejects the request when the version isn't in
// the cache, which is what we want — the agent's update
// reconciler treats that as a soft failure (logs + emits an
// agent_update_failed event) and waits for the next cache refresh
// rather than masking the mismatch.
//
// `--allow-downgrades` lets operators pin to an older version for
// rollback. `-o Dpkg::Options::=--force-confold` keeps the agent's
// existing /etc/phpanel/agent.yaml on dpkg-replaces-conffile prompts
// — operator-edited config must survive an automatic update.
func (d *DebianProvider) InstallPackageVersion(ctx context.Context, pkg, version string) error {
	if pkg == "" || version == "" {
		return fmt.Errorf("pkg and version are required")
	}
	res, err := d.exec.Run(ctx,
		"apt-get", "install", "-y",
		"--allow-downgrades",
		"-o", "Dpkg::Options::=--force-confold",
		pkg+"="+version,
	)
	if err != nil {
		return fmt.Errorf("apt-get install %s=%s: %w", pkg, version, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("apt-get install %s=%s: exit %d: %s",
			pkg, version, res.ExitCode, res.Stderr)
	}
	return nil
}

func (d *DebianProvider) InstallPackages(ctx context.Context, pkgs ...string) error {
	if len(pkgs) == 0 {
		return nil
	}
	// Installed packages need neither a repository query nor apt-get's
	// exclusive dpkg lock during concurrent steady-state tenant syncs.
	missing, err := debianMissing(ctx, d.exec, pkgs)
	if err != nil || len(missing) == 0 {
		return err
	}
	// apt-get install fails the entire batch if any package name is
	// unknown to the apt cache, and host bootstrap asks for every
	// runtime version at once on distros that ship only some of them.
	// Install the known packages, then report the unknown ones so a
	// caller that needs them never sees success.
	available, err := debianAvailable(ctx, d.exec, missing)
	if err != nil {
		return err
	}
	return errors.Join(d.installAvailable(ctx, available), unavailablePackagesError(missing, available))
}

func (d *DebianProvider) installAvailable(ctx context.Context, available []string) error {
	if len(available) == 0 {
		return nil
	}
	if err := maskDistroPHPFPMUnits(ctx, d.exec, available); err != nil {
		return err
	}
	// Retry each download: one dropped mirror connection otherwise fails
	// the whole batch and leaves the host without its mail and DNS stack
	// until the next agent start.
	args := append([]string{"install", "-y", "-o", "Acquire::Retries=3"}, available...)
	res, err := d.exec.Run(ctx, "apt-get", args...)
	if err != nil {
		return fmt.Errorf("apt-get install: %w: %w", ErrPackageInstall, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("apt-get install: %w: exit %d: %s", ErrPackageInstall, res.ExitCode, res.Stderr)
	}
	return nil
}

// debianMissing returns the subset of pkgs that dpkg does NOT report
// in state "ii" (installed). Result preserves input order and does
// not deduplicate — caller is responsible for upstream uniqueness if
// required.
func debianMissing(ctx context.Context, exec Executor, pkgs []string) ([]string, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	// dpkg-query exits non-zero for unknown packages but still
	// prints status for the ones it knows; exit 1 is expected. Parse
	// stdout. Format: "<status> <pkg>" — "ii pkg" is "installed".
	args := append([]string{"-W", "-f=${db:Status-Abbrev} ${Package}\n"}, pkgs...)
	res, err := exec.Run(ctx, "dpkg-query", args...)
	if err := packageQueryError(ctx, "dpkg-query", res, err, true); err != nil {
		return nil, err
	}
	installed := make(map[string]struct{}, len(pkgs))
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.HasPrefix(fields[0], "ii") {
			installed[fields[1]] = struct{}{}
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

// debianAvailable returns packages with an APT candidate. Unlike show,
// policy succeeds for unknown names, so a failed command is a real query
// failure and must never be interpreted as a partially available set.
func debianAvailable(ctx context.Context, exec Executor, pkgs []string) ([]string, error) {
	args := append([]string{"policy"}, pkgs...)
	res, err := runUntranslated(ctx, exec, "apt-cache", args...)
	if err := packageQueryError(ctx, "apt-cache policy", res, err, false); err != nil {
		return nil, err
	}
	known := make(map[string]struct{})
	var name string
	for _, line := range strings.Split(res.Stdout, "\n") {
		if line != "" && line[0] != ' ' && line[0] != '\t' {
			name = strings.TrimSuffix(line, ":")
		}
		if candidate, ok := strings.CutPrefix(strings.TrimSpace(line), "Candidate: "); ok && candidate != "(none)" && candidate != "" {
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

func (d *DebianProvider) RemovePackages(ctx context.Context, pkgs ...string) error {
	args := append([]string{"remove", "-y"}, pkgs...)
	res, err := d.exec.Run(ctx, "apt-get", args...)
	if err != nil {
		return fmt.Errorf("apt-get remove: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("apt-get remove: exit %d: %s", res.ExitCode, res.Stderr)
	}
	return nil
}

func (d *DebianProvider) ServiceStart(ctx context.Context, name string) error {
	return d.systemctl(ctx, "start", name)
}

func (d *DebianProvider) ServiceStop(ctx context.Context, name string) error {
	return d.systemctl(ctx, "stop", name)
}

func (d *DebianProvider) ServiceReload(ctx context.Context, name string) error {
	return d.systemctl(ctx, "reload", name)
}

func (d *DebianProvider) ServiceEnable(ctx context.Context, name string) error {
	return d.systemctl(ctx, "enable", name)
}

func (d *DebianProvider) systemctl(ctx context.Context, action, name string) error {
	res, err := d.exec.Run(ctx, "systemctl", action, name)
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %w", action, name, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("systemctl %s %s: exit %d: %s", action, name, res.ExitCode, res.Stderr)
	}
	return nil
}

func (d *DebianProvider) ConfigPath(service string) string {
	switch service {
	case "nginx":
		return "/etc/nginx/sites-enabled"
	default:
		return fmt.Sprintf("/etc/%s", service)
	}
}

func (d *DebianProvider) LoadMACProfile(ctx context.Context, profile []byte) error {
	// Stub: pipe profile bytes to apparmor_parser -r
	res, err := d.exec.Run(ctx, "apparmor_parser", "-r")
	if err != nil {
		return fmt.Errorf("apparmor_parser -r: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("apparmor_parser -r: exit %d: %s", res.ExitCode, res.Stderr)
	}
	_ = profile
	return nil
}

func (d *DebianProvider) CreateUser(ctx context.Context, username, homeDir string, uid, gid int) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	// uid <= 0 means "let useradd allocate from /etc/login.defs" —
	// the panel doesn't currently track per-tenant UIDs, so the
	// orchestrator passes zero. Forcing -u 0 would collide with
	// root and refuse to create the account; omitting -u lets the
	// distro pick the next free UID from UID_MIN upwards. Caller
	// must read the assigned UID back via LookupUserIDs after.
	idArgs, err := tenantUseraddIDArgs(ctx, d.exec, username, uid, gid)
	if err != nil {
		return err
	}
	args := append([]string{"-m", "-d", homeDir}, idArgs...)
	args = append(args, "-c", tenantUserGECOS, "-s", "/usr/sbin/nologin", username)
	res, err := d.exec.Run(ctx, "useradd", args...)
	if err != nil {
		return fmt.Errorf("useradd %s: %w", username, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("useradd %s: exit %d: %s", username, res.ExitCode, res.Stderr)
	}

	// useradd -m creates the home dir as 0700 by default. nginx runs
	// as www-data and is added to the tenant group, so the home dir
	// must be 0750 for nginx to traverse into public_html. Without
	// this chmod, every PHP/static request 404s with a "stat failed:
	// permission denied" in the nginx error log — confirmed during
	// the first live smoke test.
	res, err = d.exec.Run(ctx, "chmod", "0750", homeDir)
	if err != nil {
		return fmt.Errorf("chmod 0750 %s: %w", homeDir, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("chmod 0750 %s: exit %d: %s", homeDir, res.ExitCode, res.Stderr)
	}
	return nil
}

// AddUserToGroup is idempotent — usermod -aG appends; re-adding an
// existing member is a no-op. The nginx provisioner calls this with
// (web-server user, tenant user) so nginx can read the per-tenant
// php-fpm socket.
func (d *DebianProvider) AddUserToGroup(ctx context.Context, userName, group string) error {
	// userName is the distribution's web server account, which the agent
	// does not own; group is the tenant's and must not be a reserved name.
	if err := ValidateAccountName(userName); err != nil {
		return err
	}
	if err := validateTenantGroup(ctx, d.exec, group); err != nil {
		return err
	}
	res, err := d.exec.Run(ctx, "usermod", "-aG", group, userName)
	if err != nil {
		return fmt.Errorf("usermod -aG %s %s: %w", group, userName, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("usermod -aG %s %s: exit %d: %s", group, userName, res.ExitCode, res.Stderr)
	}
	return nil
}

// WebServerUser is "www-data" on Debian/Ubuntu, the account the
// distro's nginx package runs as.
func (d *DebianProvider) WebServerUser() string { return "www-data" }

func (d *DebianProvider) DeleteUser(ctx context.Context, username string) error {
	return deleteTenantUser(ctx, d.exec, username)
}

func (d *DebianProvider) LockUser(ctx context.Context, username string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	res, err := d.exec.Run(ctx, "usermod", "-L", username)
	if err != nil {
		return fmt.Errorf("usermod -L %s: %w", username, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("usermod -L %s: exit %d: %s", username, res.ExitCode, res.Stderr)
	}
	return nil
}

func (d *DebianProvider) UnlockUser(ctx context.Context, username string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	res, err := d.exec.Run(ctx, "usermod", "-U", username)
	if err != nil {
		return fmt.Errorf("usermod -U %s: %w", username, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("usermod -U %s: exit %d: %s", username, res.ExitCode, res.Stderr)
	}
	return nil
}

func (d *DebianProvider) UserExists(ctx context.Context, username string) bool {
	res, err := d.exec.Run(ctx, "id", username)
	if err != nil {
		return false
	}
	return res.ExitCode == 0
}

func (d *DebianProvider) LookupUserIDs(_ context.Context, username string) (int, int, error) {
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

func (d *DebianProvider) AddNftablesRule(ctx context.Context, uid int) (bool, error) {
	return addTenantNftRules(ctx, d.exec, uid)
}

func (d *DebianProvider) RemoveNftablesRule(ctx context.Context, uid int) error {
	return removeTenantNftRules(ctx, d.exec, uid)
}

func (d *DebianProvider) ValidateServiceConfig(ctx context.Context, name string) error {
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
	res, err := d.exec.Run(ctx, cmd, args...)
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

// nftMissingObject reports whether an nft command failed because the
// target table or chain does not exist (ENOENT). Removing a rule from an
// absent chain is a no-op, so callers treat this as success — keeping
// rule cleanup idempotent on hosts where the phpanel chain was never
// created or has been torn down.
func nftMissingObject(res CmdResult) bool {
	return strings.Contains(strings.ToLower(res.Stderr), "no such file or directory")
}

// parseNftHandle scans nft list output for a rule with the exact comment and extracts the handle number.
// Example line: `  meta skuid 1001 ip daddr 169.254.0.0/16 drop comment "phpanel-uid-1001-metadata" # handle 5`
func parseNftHandle(output, comment string) (int, bool) {
	quotedComment := fmt.Sprintf("comment %q", comment)
	scanner := bufio.NewScanner(bytes.NewBufferString(output))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, quotedComment) {
			continue
		}
		// Find "# handle <N>"
		idx := strings.LastIndex(line, "# handle ")
		if idx == -1 {
			continue
		}
		parts := strings.Fields(line[idx:])
		if len(parts) < 3 {
			continue
		}
		n, err := strconv.Atoi(parts[2])
		if err != nil {
			continue
		}
		return n, true
	}
	return 0, false
}
