package nginx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// defaultLogrotateDir is where per-tenant logrotate policies are
// installed. Overridable via WithLogrotateDir (used by tests).
const defaultLogrotateDir = "/etc/logrotate.d"

// Only metering needs lossless rotation. Rename its log, ask nginx
// to reopen, and leave the old file uncompressed for a full cycle
// so workers can finish writing. Numbered archives match the reader.
//
// Each stanza's su directive matches its directory's ownership. The
// domlogs dir is root-owned with the tenant group, so rotation there runs
// as root with that group. The home log dir is tenant-owned, so rotation
// there drops to the tenant: logrotate never creates, renames, or
// compresses files as root inside a directory the tenant controls. The
// home stanza names its two logs explicitly so logs nginx wrote there
// before the domlogs move stay untouched.
const tenantLogrotateTemplate = `# Managed by phpanel-agent. Do not edit; changes are overwritten.
"%[1]s" {
    su root %[3]s
    daily
    rotate 14
    maxsize 256M
    missingok
    notifempty
    compress
    copytruncate
}
"%[4]s" {
    su root %[3]s
    daily
    rotate 14
    maxsize 256M
    missingok
    notifempty
    nodateext
    compress
    delaycompress
    create 0640 root %[3]s
    postrotate
        if /usr/bin/systemctl is-active --quiet nginx.service; then
            /usr/bin/systemctl kill --kill-whom=main --signal=USR1 nginx.service
        fi
    endscript
}
"%[5]s" "%[2]s" {
    su %[3]s %[3]s
    daily
    rotate 14
    maxsize 256M
    missingok
    notifempty
    compress
    copytruncate
}
`

// WithLogrotateDir overrides the logrotate drop-in directory (default
// /etc/logrotate.d). Returns the receiver for chaining. Tests point
// this at a temp dir.
func (p *Provisioner) WithLogrotateDir(dir string) *Provisioner {
	if dir != "" {
		p.logrotateDir = dir
	}
	return p
}

func tenantLogrotatePath(logrotateDir, username string) string {
	return filepath.Join(logrotateDir, "phpanel-"+username)
}

// validateLogrotateTenant admits a tenant the web stage will apply: its name
// must not be a reserved system account. Provision and a verified Suspend
// add the web server user to the tenant's group.
func validateLogrotateTenant(tenant *provisioner.TenantInfo) error {
	return validateLogrotateTenantName(tenant, platform.ValidateUsername)
}

// validateTeardownTenant admits a tenant whose agent-owned web files are being
// removed. It needs only a path-safe name, so a vhost rendered for a tenant
// whose name is now reserved can still be torn down.
func validateTeardownTenant(tenant *provisioner.TenantInfo) error {
	return validateLogrotateTenantName(tenant, platform.ValidateAccountName)
}

func validateLogrotateTenantName(tenant *provisioner.TenantInfo, validateName func(string) error) error {
	if tenant == nil {
		return fmt.Errorf("logrotate tenant is nil")
	}
	if err := validateName(tenant.Username); err != nil {
		return err
	}
	if !filepath.IsAbs(tenant.HomeDir) || strings.TrimSpace(tenant.HomeDir) != tenant.HomeDir ||
		strings.ContainsAny(tenant.HomeDir, "\x00\r\n\"") {
		return fmt.Errorf("invalid tenant home directory %q", tenant.HomeDir)
	}
	return nil
}

// writeTenantLogrotateConfig installs the per-tenant logrotate policy.
// Idempotent — the rendered content is a pure function of the tenant.
func (p *Provisioner) writeTenantLogrotateConfig(tenant *provisioner.TenantInfo) error {
	if err := validateLogrotateTenant(tenant); err != nil {
		return err
	}
	logDir, err := domlogs.TenantDir(p.domlogsDir, tenant.Username)
	if err != nil {
		return err
	}
	conf := fmt.Sprintf(tenantLogrotateTemplate,
		filepath.Join(logDir, "*-*.log"), provisioner.PHPFPMLogPath(tenant.HomeDir), tenant.Username, filepath.Join(logDir, domlogs.BandwidthLogName),
		provisioner.RuntimeLogPath(tenant.HomeDir))
	path := tenantLogrotatePath(p.logrotateDir, tenant.Username)
	if err := writeLogrotateFileAtomically(path, []byte(conf)); err != nil {
		return fmt.Errorf("write logrotate config %s: %w", path, err)
	}
	return nil
}

// writeLogrotateFileAtomically keeps logrotate from observing a
// truncated policy during reconciliation and replaces an unexpected
// destination symlink instead of following it. The hidden temp name is
// ignored by logrotate's include-directory scan.
func writeLogrotateFileAtomically(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary config: %w", err)
	}
	tmpPath := tmp.Name()
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary config: %w", err)
	}
	if err := tmp.Chmod(0644); err != nil { // #nosec G302 -- logrotate drop-ins are intentionally world-readable
		_ = tmp.Close()
		return fmt.Errorf("set temporary config mode: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("install config: %w", err)
	}
	removeTemp = false
	return nil
}

// removeTenantLogrotateConfig deletes the per-tenant logrotate policy.
// Missing file is not an error — teardown is idempotent.
func (p *Provisioner) removeTenantLogrotateConfig(username string) error {
	if err := platform.ValidateAccountName(username); err != nil {
		return err
	}
	path := tenantLogrotatePath(p.logrotateDir, username)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove logrotate config %s: %w", path, err)
	}
	return nil
}
