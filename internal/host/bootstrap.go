// Package host owns one-time host-level setup the agent does at
// startup: package installation, cgroup v2 subtree-controller
// enablement, nftables `phpanel` table+chain creation. The point
// is that an operator can deploy a fresh agent VM and let it
// converge into a working hosting node, rather than having to
// hand-prep the box.
//
// All operations are idempotent — re-running the bootstrap on an
// already-prepared host changes nothing. Kernel link protection, distro
// PHP-FPM isolation and tenant listener protection are mandatory startup
// prerequisites. Other failures are logged at warn; the relevant provisioner
// will surface a more targeted error on its first run if the
// bootstrap genuinely couldn't satisfy a precondition.
package host

import (
	"context"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
)

// nsjailProfilesFS embeds the bundled seccomp policy files so the
// agent ships them as part of its binary. Layout: one file per
// runtime (php.cfg, python.cfg, node.cfg). On bootstrap they are
// copied to cfg.Runtimes.NsjailProfilesDir (default
// /etc/phpanel/nsjail) where nsjail reads them via the per-tenant
// rendered nsjail config.
//
//go:embed nsjail/*
var nsjailProfilesFS embed.FS

// bootstrapSteps are the steps of Bootstrap that change the host without going
// through the platform or hostCommandOutput. A variable so tests can record
// which of them a node takes.
var bootstrapSteps = struct {
	linkProtection       func(root string) error
	maskDistroPHPFPM     func(context.Context) error
	recoverHostCert      func(certPath, keyPath string, reload func()) error
	phpRepo              func(context.Context, platform.Platform) error
	rspamdRepo           func(context.Context, platform.Platform) error
	cgroupControllers    func(roots ...string) error
	nftables             func(context.Context) error
	waf                  func(ctx context.Context, installer packageInstaller, platformID, modsecDir string) error
	startKnot            func(ctx context.Context, path string, run knotCommandRunner, chown func(string) error, own knotTLSOwner, start func(ctx context.Context, identityChanged bool) error) ([]byte, bool, error)
	knotLimits           func(ctx context.Context, unitDir string, run knotCommandRunner, systemctl func(context.Context, ...string) error) error
	wpCLI                func(context.Context) error
	nsjail               func(context.Context, platform.Platform) error
	mailHost             func(context.Context, config.MailProvisionerConfig, platform.Platform) error
	csm                  func(ctx context.Context, plat platform.Platform, cfg *config.Config, agentID string) error
	nginxBandwidthFormat func() error
	nginxServerNamesHash func(ctx context.Context, plat platform.Platform, confDir string) error
	packageSources       func(context.Context, platform.Platform) error
}{
	linkProtection:       ensureLinkProtection,
	maskDistroPHPFPM:     EnsureDistroPHPFPMMasked,
	recoverHostCert:      recoverHostCert,
	phpRepo:              ensurePhpRepo,
	rspamdRepo:           ensureRspamdRepo,
	cgroupControllers:    enableCgroupControllers,
	nftables:             ensureNftablesPhpanelChain,
	waf:                  ensureWAF,
	startKnot:            startKnotWithTLSIdentity,
	knotLimits:           ensureKnotLimits,
	wpCLI:                ensureWPCli,
	nsjail:               ensureNsjail,
	mailHost:             ensureMailHostConfig,
	csm:                  ensureCSM,
	nginxBandwidthFormat: ensureNginxBandwidthFormat,
	nginxServerNamesHash: nginx.EnsureServerNamesHash,
	packageSources:       ensurePhpanelPackageSources,
}

// RunsTenantCode reports whether accounts on the node run code of their own:
// PHP and the other runtimes, WordPress and scheduled jobs. Bootstrap prepares
// the host for those, and startup and the reconciler guard it against distro
// PHP-FPM pools, only where it is true. "none" is compared as it is written
// because the bootstrap steps around it are.
func RunsTenantCode(cfg *config.Config) bool {
	return cfg.Provisioners.System != "none" && !cfg.IsStatic()
}

// Bootstrap runs the full host preparation flow. cfg drives which
// packages get installed and which subsystems get configured. defs
// is the loaded runtime registry (php/python/node/static); the
// per-runtime debian/rhel package lists are pulled from it so the
// bootstrap stays in sync with the registered runtimes.
// agentID, when non-empty, is the CSM-facing identifier propagated to
// the CSM runtime config. Pre-bootstrap callers pass "" so ensureCSM
// falls back to the hostname; post-bootstrap callers pass the
// registered agent_id loaded from the state store. Bootstrap itself
// must not open the state DB — main holds an exclusive bbolt flock
// for the agent lifetime.
func Bootstrap(ctx context.Context, plat platform.Platform, cfg *config.Config, defs map[string]*runtime.Definition, agentID string, q quota.Backend) error {
	if plat == nil {
		// macOS dev path or unsupported OS. Nothing to bootstrap.
		return nil
	}
	// Check before any host setup can start services or touch tenant data.
	if !strings.EqualFold(strings.TrimSpace(cfg.Provisioners.System), "none") {
		if err := bootstrapSteps.linkProtection(""); err != nil {
			return err
		}
		// Stop existing shared pools before any host setup or tenant work.
		if RunsTenantCode(cfg) {
			if err := bootstrapSteps.maskDistroPHPFPM(ctx); err != nil {
				return err
			}
		}
	}
	var bootstrapErrs []error
	mailEnabled := cfg.Provisioners.Mail.SMTP != "" || cfg.Provisioners.Mail.IMAP != ""
	var hostCertErr error
	if mailEnabled || DAVUsesManagedHostCert(cfg) {
		// Finish interrupted publication before mail can generate a fallback
		// key or the DAV listener opens the pair for its first handshake.
		hostCertErr = bootstrapSteps.recoverHostCert(hostCertPath, hostKeyPath, func() { reloadHostMailServices(ctx) })
		if hostCertErr != nil {
			bootstrapErrs = append(bootstrapErrs, fmt.Errorf("recover host certificate: %w", hostCertErr))
		}
	}

	// Archive keys are fetched with curl and dearmored with gpg, and
	// minimal images (Debian 13 cloud) ship neither.
	if err := ensureRepoTools(ctx, plat); err != nil {
		slog.Warn("host bootstrap: package archive tools missing; third-party archives may not install",
			"error", err)
	}
	// Add the ondrej / sury / Remi PHP archive before installing packages
	// so PHP versions the distro archive lacks resolve. Releases the
	// archive does not serve (Ubuntu 26.04 ships PHP 8.5 itself) get no
	// archive and install PHP from the distro archive.
	if !cfg.IsStatic() {
		if err := bootstrapSteps.phpRepo(ctx, plat); err != nil {
			slog.Warn("host bootstrap: php archive setup failed; non-LTS php versions may not install",
				"error", err)
		}
	}
	if rspamdNeeded(cfg.Provisioners.Mail) {
		if err := bootstrapSteps.rspamdRepo(ctx, plat); err != nil {
			slog.Warn("host bootstrap: rspamd package source setup failed; DKIM signing and spam scanning may be unavailable",
				"error", err)
		}
	}

	pkgs := requiredPackages(cfg, defs, plat.ID(), plat.String())
	if len(pkgs) > 0 {
		slog.Info("host bootstrap: installing packages", "count", len(pkgs), "packages", pkgs)
		if err := installHostPackages(ctx, plat, pkgs); err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("bootstrap packages: %w", errors.Join(err, ctx.Err()))
			}
			// Don't fail startup. The available packages are installed;
			// the union covers every runtime version, and a distro may
			// ship only some of them. A tenant runtime whose packages
			// are missing fails its own provision.
			slog.Warn("host bootstrap: package install incomplete; continuing with whatever is installed", "error", err)
		}
	}

	// Distro php-fpm units run a shared pool as the web server user, which
	// is in every tenant group. Mask them all, including ones installed
	// before the agent; the platform masks a php-fpm package's unit before
	// it installs the package.
	if RunsTenantCode(cfg) {
		if err := bootstrapSteps.maskDistroPHPFPM(ctx); err != nil {
			return err
		}
	}

	// Cgroup v2 subtree controllers — required for the runtime
	// provisioner to write cpu.max / memory.max in per-tenant dirs.
	if cfg.Provisioners.System != "none" {
		if err := bootstrapSteps.cgroupControllers("/sys/fs/cgroup", "/sys/fs/cgroup/phpanel"); err != nil {
			slog.Warn("host bootstrap: cgroup setup failed; runtime provisioner will fail with permission denied",
				"error", err)
		}
	}

	// nftables phpanel table: the tenant listener rule, and the chain
	// the system provisioner's per-tenant output rules go in. Runs after
	// the cgroup setup above, which creates the base the listener rule
	// names.
	if cfg.Provisioners.System != "none" {
		if err := bootstrapSteps.nftables(ctx); err != nil {
			return err
		}
	}

	// /etc/phpanel is created 0700 by the agent install script (so
	// secrets like agent.yaml stay invisible to "ls" by anyone but
	// root). Tenant runtimes spawn under their own uid and need to
	// traverse this directory to reach /etc/phpanel/runtime/<tenant>/
	// at fpm/python/node start time. 0711 keeps files unreadable to
	// non-root listings while still permitting path traversal —
	// agent.yaml is 0600 and the certs / csm dirs are 0700, so
	// individual files remain protected.
	if _, err := os.Stat("/etc/phpanel"); err == nil {
		// #nosec G302 -- 0711 is intentional: tenant uids must
		// traverse /etc/phpanel to reach /etc/phpanel/runtime/<tenant>/
		// at fpm/python/node start. Individual files inside remain
		// 0600/0700 (agent.yaml, certs/, csm/) so contents stay
		// protected; only the dir bit is relaxed.
		if err := os.Chmod("/etc/phpanel", 0o711); err != nil {
			slog.Warn("host bootstrap: chmod /etc/phpanel failed; per-tenant runtimes may hit Permission denied opening fpm pool config",
				"error", err)
		}
	}

	// Tenant runtime sockets live under cfg.Tenants.SocketDir (default
	// /run/phpanel), one private <socket_dir>/<username> directory per
	// tenant that the runtime provisioner creates. The shared dir itself
	// must exist and be agent-owned 0755 so no tenant can create entries
	// in it; the runtime provisioner refuses to launch tenants otherwise.
	// /run is tmpfs on Debian/RHEL so the dir vanishes on every reboot,
	// which is why we ensure it on every agent start rather than treating
	// it as a one-time op. Tightening it also migrates nodes whose earlier
	// agents left it world-writable; the sweep then removes entries other
	// tenants planted under a tenant's name while it was.
	socketDir := cfg.Tenants.SocketDir
	if socketDir == "" {
		socketDir = "/run/phpanel"
	}
	if err := ensureSharedSocketDir(socketDir); err != nil {
		slog.Warn("host bootstrap: socket dir setup failed; tenant runtimes will not launch",
			"path", socketDir, "error", err)
	} else if err := sweepLegacySocketDir(socketDir, lookupTenantUID); err != nil {
		slog.Warn("host bootstrap: socket dir sweep incomplete; the runtime provisioner replaces remaining entries per tenant",
			"path", socketDir, "error", err)
	}
	if nginxProvisionerEnabled(cfg.Provisioners.Web) {
		if err := ensureRHELNginxSELinux(ctx, plat.ID(), socketDir); err != nil {
			slog.Warn("host bootstrap: SELinux nginx policy setup failed; nginx may be unable to serve tenant homes on RHEL",
				"path", socketDir, "error", err)
		}
		// Per-domain WAF host preparation (ModSecurity + OWASP CRS +
		// agent rule tree). Non-fatal: a failure leaves readiness
		// unpublished, and WAF-requesting domains then fail their web
		// provisioning closed instead of serving unprotected.
		if wafBootstrapEnabled(cfg.Provisioners.Security.WAF) {
			if err := bootstrapSteps.waf(ctx, plat, plat.ID(), WAFModsecDir); err != nil {
				slog.Warn("host bootstrap: WAF setup failed; WAF-enabled domains will fail provisioning",
					"error", err)
				bootstrapErrs = append(bootstrapErrs, fmt.Errorf("bootstrap WAF: %w", err))
			}
		} else if err := invalidateWAFReady(WAFModsecDir); err != nil {
			slog.Warn("host bootstrap: WAF disabled but readiness marker could not be cleared",
				"error", err)
			bootstrapErrs = append(bootstrapErrs, fmt.Errorf("disable WAF readiness: %w", err))
		}
	}

	// Knot DNS confdb-mode setup. The agent's Knot provisioner
	// drives `knotc conf-set zone[<zone>]` which only persists
	// when knotd is started with `-C /var/lib/knot/confdb`. The
	// Debian default starts knotd in file-config mode, so every
	// zone the panel pushed vanished on the next restart. Caught
	// 2026-04-30: Knot replied REFUSED to every external query
	// because confdb writes silently no-oped. Idempotent:
	// re-running on a host already in confdb mode is a no-op.
	// Also pins the listen address — the Debian default has the
	// listen directive commented out, so knotd never binds to
	// any external interface.
	if cfg.Provisioners.DNS == "knot" {
		// Repair credentials before restarting: confdb may already name them.
		if pin, created, err := bootstrapSteps.startKnot(ctx, KnotTLSKeyPath, runKnotc, chownToKnot, defaultKnotTLSOwner, ensureKnotConfdbMode); err != nil {
			slog.Warn("host bootstrap: Knot configuration or transfer identity setup failed",
				"error", err)
		} else if created {
			slog.Info("host bootstrap: created Knot transfer identity",
				"pin", base64.StdEncoding.EncodeToString(pin))
		}
		// A static node serves sites too: a DNS flood must leave room for them.
		if cfg.IsStatic() {
			if err := bootstrapSteps.knotLimits(ctx, "/etc/systemd/system", runKnotc, runSystemctl); err != nil {
				slog.Warn("host bootstrap: Knot limits not fully applied; a DNS flood can slow the sites",
					"error", err)
			}
		}
	}

	// wp-cli phar — required by the WordPress installer. Debian
	// doesn't ship it in apt, so fetch the canonical phar to
	// /usr/local/bin/wp. Skipped if `wp` is already on PATH.
	if !cfg.IsStatic() {
		if err := bootstrapSteps.wpCLI(ctx); err != nil {
			slog.Warn("host bootstrap: wp-cli install failed; WordPress installs will fail with 'wp not in PATH'",
				"error", err)
		}
	}

	// nsjail — primary tenant-isolation layer (PID/mount/UTS/IPC
	// namespaces + cgroup + seccomp). Installed from the PH Panel
	// nsjail mirror as a signed deb/rpm; cmd/agent/main.go picks
	// NsjailLauncher iff `nsjail` is on PATH, otherwise falls back
	// to DirectLauncher with a loud warn (see #16 in fleet ROADMAP).
	// Idempotent: skip when nsjail is already on PATH.
	if RunsTenantCode(cfg) {
		if err := bootstrapSteps.nsjail(ctx, plat); err != nil {
			slog.Warn("host bootstrap: nsjail install failed; tenant runtimes will run un-sandboxed via DirectLauncher",
				"error", err)
		}
	}

	// Default seccomp/namespace profiles per runtime — copied from
	// the agent's bundled `configs/nsjail/` into the active config
	// dir so tenants pick them up without operator intervention.
	if RunsTenantCode(cfg) {
		if err := ensureNsjailProfiles(cfg.Runtimes.NsjailProfilesDir); err != nil {
			slog.Warn("host bootstrap: nsjail profile install failed; runtime confinement will lack per-runtime seccomp",
				"path", cfg.Runtimes.NsjailProfilesDir, "error", err)
		}
	}

	// Runtime YAML definitions — php/python/node/static. Materialise
	// the embedded built-in copies under cfg.Runtimes.DefinitionsDir
	// so operators can inspect / override them without rebuilding
	// the agent. Existing files survive untouched so customised
	// runtimes are preserved across upgrades. Skipped under
	// system=none (CI / dev scenarios that don't run tenant
	// provisioning) and on a static node, which reads only the
	// embedded copies.
	if RunsTenantCode(cfg) && cfg.Runtimes.DefinitionsDir != "" {
		written, rerr := runtime.EnsureBuiltinDefinitionsOnDisk(cfg.Runtimes.DefinitionsDir)
		if rerr != nil {
			slog.Warn("host bootstrap: runtime definitions write failed; agent will fall back to embedded copies",
				"path", cfg.Runtimes.DefinitionsDir, "error", rerr)
		} else if len(written) > 0 {
			slog.Info("host bootstrap: runtime definitions materialised",
				"path", cfg.Runtimes.DefinitionsDir, "files", written)
		}
	}

	// Mail stack host config — postfix main.cf snippet, dovecot
	// 99-phpanel.conf, opendkim.conf, vmail user + Maildir base,
	// aggregate hash maps the mail provisioner appends to. Skipped
	// when both mail engines are blank in the config so a non-
	// mail node doesn't grow a vmail user. Idempotent: re-running
	// rewrites the marked block in main.cf and leaves operator
	// edits outside the markers alone.
	if mailEnabled && hostCertErr == nil {
		if err := bootstrapSteps.mailHost(ctx, cfg.Provisioners.Mail, plat); err != nil {
			slog.Warn("host bootstrap: mail config setup failed; per-tenant email will not deliver",
				"error", err)
		}
		// Enable + start, THEN reload. apt-get install of postfix
		// auto-starts the daemon BEFORE the agent's main.cf
		// snippet is in place; ServiceStart on a running unit is
		// a no-op so the daemon would still hold the pre-snippet
		// config in memory until reload. Same shape for dovecot
		// (config differs from Debian default) and opendkim
		// (SOCKET= override only takes effect on restart).
		// Bootstrap returned early on plat == nil at the top of
		// the function, so no nil-check needed here.
		for _, svc := range []string{"postfix", "dovecot", "opendkim"} {
			_ = plat.ServiceEnable(ctx, svc)
			_ = plat.ServiceStart(ctx, svc)
		}
		// postfix supports `reload` for main.cf changes; for
		// master.cf changes a restart is more reliable.
		// opendkim's SOCKET override is read at process start
		// only — restart is the only way to flip the listener.
		// dovecot reads its config tree on reload.
		for _, svc := range []string{"opendkim", "postfix"} {
			if _, err := hostCommandOutput(ctx, "systemctl", "restart", svc); err != nil {
				slog.Warn("host bootstrap: service restart failed",
					"service", svc, "error", err)
			}
		}
		if err := plat.ServiceReload(ctx, "dovecot"); err != nil {
			slog.Warn("host bootstrap: dovecot reload failed", "error", err)
		}
	}

	// CSM (Continuous Security Monitor) — host-level brute-force
	// detection, nftables blocklist, mailbox takeover detection,
	// fanotify file integrity, ModSecurity WAF management. Only
	// installed when explicitly enabled because it brings in a
	// signed third-party APT repo and runs a privileged daemon
	// — opt-in via provisioners.security.csm. See internal/host/
	// csm.go for the rendering logic.
	if csmEnabled(cfg) {
		if err := bootstrapCSM(ctx, plat.ID(), func() error {
			return bootstrapSteps.csm(ctx, plat, cfg, agentID)
		}); err != nil {
			slog.Warn("host bootstrap: CSM stack incomplete; security coverage may be degraded", "error", err)
			bootstrapErrs = append(bootstrapErrs, fmt.Errorf("bootstrap CSM: %w", err))
		}
	}

	// Per-tenant disk quotas. The selected quota backend prepares the
	// home-base filesystem: the VFS backend enables usrquota and runs
	// quotaon; the ZFS backend verifies the home dataset can carry
	// refquota. Idempotent. Non-fatal — a failure is logged and the
	// system provisioner surfaces per-tenant quota errors on converge.
	// See #18 in fleet ROADMAP.
	if cfg.Provisioners.System != "none" && q != nil {
		if q.Name() == "vfsquota" {
			if err := ensureQuotaFormatModule(ctx, plat); err != nil {
				slog.Warn("host bootstrap: kernel quota format module unavailable",
					"error", err)
			}
		}
		if err := q.EnsureReady(ctx); err != nil {
			slog.Warn("host bootstrap: quota subsystem setup failed; per-tenant disk caps may not be enforced",
				"backend", q.Name(), "error", err)
		}
	}

	// nginx phpanel_usage log_format — required so per-vhost
	// `access_log .../bandwidth.log phpanel_usage` directives
	// resolve at config-test time. log_format only applies in
	// http context, so the snippet drops a small file under
	// /etc/nginx/conf.d/ which Debian's default nginx.conf
	// `include`s. Idempotent: last-writer-wins.
	if nginxProvisionerEnabled(cfg.Provisioners.Web) {
		if err := bootstrapSteps.nginxBandwidthFormat(); err != nil {
			slog.Warn("host bootstrap: nginx phpanel_usage log_format setup failed; per-tenant bandwidth accounting will not record",
				"error", err)
		}
		if err := bootstrapSteps.nginxServerNamesHash(ctx, plat, "/etc/nginx/conf.d"); err != nil {
			slog.Warn("host bootstrap: nginx server name hash setup failed; server names longer than about 46 bytes fail nginx -t",
				"error", err)
		}
	}

	// PH Panel package mirror sources. The agent's update
	// reconciler relies on apt / dnf knowing about
	// mirrors.pidginhost.com — drop the apt source list (Debian
	// and Ubuntu) or yum.repos.d entry (AlmaLinux) on every
	// bootstrap. GPG key material is embedded in the agent
	// binary so first-boot doesn't require an out-of-band file
	// copy. The source is removed instead when the binary ships no
	// signing key or the mirror does not serve it. Idempotent.
	if err := bootstrapSteps.packageSources(ctx, plat); err != nil {
		slog.Warn("host bootstrap: phpanel package source setup failed; agent self-update via apt/dnf will be unavailable",
			"error", err)
	}

	// A PostgreSQL cluster member restores migrated dumps through
	// psql, which acts on meta-commands in its input. The member runs
	// the db-only profile with no tenant accounts to drop to, so the
	// client gets an unprivileged account of its own. Without it the
	// import is refused rather than run as root.
	if cfg.DBCluster.IsMember() {
		if err := ensureClusterImportAccount(ctx); err != nil {
			slog.Warn("host bootstrap: cluster import account setup failed; migrated database imports will be refused",
				"error", err)
			bootstrapErrs = append(bootstrapErrs, fmt.Errorf("cluster import account: %w", err))
		}
	}

	// Enable + start services that provisioners reload on every
	// change — without this they wouldn't be running yet on a
	// fresh box.
	if nginxProvisionerEnabled(cfg.Provisioners.Web) {
		_ = plat.ServiceEnable(ctx, "nginx")
		_ = plat.ServiceStart(ctx, "nginx")
	}
	if err := ensureCronRunning(ctx, plat, cfg); err != nil {
		slog.Warn("host bootstrap: cron service unavailable; tenant scheduled jobs will not run", "error", err)
		bootstrapErrs = append(bootstrapErrs, fmt.Errorf("bootstrap cron: %w", err))
	}
	for _, engine := range cfg.Provisioners.DB {
		switch strings.ToLower(strings.TrimSpace(engine)) {
		case "mariadb", "mysql":
			_ = plat.ServiceEnable(ctx, "mariadb")
			_ = plat.ServiceStart(ctx, "mariadb")
		case "postgresql":
			_ = plat.ServiceEnable(ctx, "postgresql")
			_ = plat.ServiceStart(ctx, "postgresql")
		}
	}

	return errors.Join(bootstrapErrs...)
}

// bootstrapCSM converges the independent Redis and CSM steps even when one
// fails, then returns every error so the caller never reports a partial
// security stack as successful.
func bootstrapCSM(ctx context.Context, platformID string, configure func() error) error {
	var errs []error
	if err := ensureRedisRunning(ctx, platformID); err != nil {
		errs = append(errs, fmt.Errorf("start Redis for CSM: %w", err))
		if ctx.Err() != nil {
			return errors.Join(errs...)
		}
	}
	if err := ctx.Err(); err != nil {
		errs = append(errs, fmt.Errorf("configure CSM: %w", err))
		return errors.Join(errs...)
	}
	if configure == nil {
		errs = append(errs, errors.New("configure CSM: nil setup function"))
	} else if err := configure(); err != nil {
		errs = append(errs, fmt.Errorf("configure CSM: %w", err))
	}
	return errors.Join(errs...)
}

// requiredPackages computes the union of (a) baseline tools the
// system provisioner uses (nftables, quota), (b) the web-server and
// its log rotation package, (c) the configured DB engines, (d) the
// mail stack if enabled, and (e) per-runtime packages from each Definition.
func requiredPackages(cfg *config.Config, defs map[string]*runtime.Definition, distroID, platformName string) []string {
	var pkgs []string
	isRHEL := distroID == "rhel"

	if cfg.Provisioners.System != "none" {
		// curl is needed for the wp-cli phar download in
		// ensureWPCli and the nsjail signing-key fetch; quota for
		// per-tenant disk caps; nftables for the tenant firewall
		// rules; restic is the backup/restore engine; gnupg dearmors
		// the nsjail signing key on apt-based hosts. The cron
		// provisioner writes /etc/cron.d, which only a cron daemon
		// runs; Debian 13 cloud images ship none. A static node has
		// no such provisioner, and systemd timers rotate its logs.
		gnupg, cron := "gnupg", "cron"
		if isRHEL {
			gnupg, cron = "gnupg2", "cronie"
		}
		pkgs = append(pkgs, "nftables", "quota", "curl", "restic", gnupg)
		if RunsTenantCode(cfg) {
			pkgs = append(pkgs, cron)
		}
	}
	if nginxProvisionerEnabled(cfg.Provisioners.Web) {
		pkgs = append(pkgs, "nginx", "logrotate")
	}
	if cfg.Provisioners.DNS == "knot" {
		// nftables: a Knot node can join the DNS cluster, whose 853
		// enforcement check reads the live ruleset with nft.
		if isRHEL {
			pkgs = append(pkgs, "knot", "knot-utils", "nftables")
		} else {
			pkgs = append(pkgs, "knot", "knot-dnsutils", "nftables")
		}
	}
	for _, engine := range cfg.Provisioners.DB {
		switch strings.ToLower(strings.TrimSpace(engine)) {
		case "mariadb":
			if isRHEL {
				pkgs = append(pkgs, "mariadb-server", "mariadb")
			} else {
				pkgs = append(pkgs, "mariadb-server", "mariadb-client")
			}
		case "mysql":
			if isRHEL {
				pkgs = append(pkgs, "mariadb-server", "mariadb")
			} else {
				pkgs = append(pkgs, "default-mysql-server", "default-mysql-client")
			}
		case "postgresql":
			if isRHEL {
				pkgs = append(pkgs, "postgresql-server", "postgresql")
			} else {
				pkgs = append(pkgs, "postgresql", "postgresql-client")
			}
		}
	}
	if cfg.Provisioners.Mail.SMTP == "postfix" {
		// dovecot-lmtpd is the LMTP delivery backend Postfix's
		// virtual_transport hands off to — without it virtual mail
		// queues forever. opendkim verifies inbound signatures;
		// openssl ships with the host cert renderer.
		pkgs = append(pkgs, "postfix", "openssl", "opendkim", "opendkim-tools")
		// postsrsd rewrites forwarded senders (SRS). The supported
		// postsrsd releases are Debian-family packages; RHEL nodes run
		// without SRS.
		if !isRHEL {
			pkgs = append(pkgs, "postsrsd")
		}
	}
	if cfg.Provisioners.Mail.IMAP == "dovecot" {
		if isRHEL {
			pkgs = append(pkgs, "dovecot", "dovecot-pigeonhole")
		} else {
			pkgs = append(pkgs, "dovecot-imapd", "dovecot-pop3d", "dovecot-lmtpd", "dovecot-sieve")
		}
	}
	// rspamd signs DKIM on every Postfix node, with or without spam
	// filtering.
	if rspamdNeeded(cfg.Provisioners.Mail) {
		pkgs = append(pkgs, "rspamd")
	}
	// Redis (redis-server on Debian, valkey on RHEL) is a shared
	// dependency: rspamd's spam filtering uses it as its stat/Bayes
	// backend and CSM connects to 127.0.0.1:6379 unconditionally.
	// Install it whenever EITHER consumer is enabled. Coupling it to
	// rspamd alone left CSM-only nodes with no redis and a perpetual
	// connect-refused loop.
	if redisRequired(cfg) {
		if isRHEL {
			pkgs = append(pkgs, "valkey")
		} else {
			pkgs = append(pkgs, "redis-server")
		}
	}

	// Runtime packages — each runtime registers its own list per exact
	// distro or platform family. The agent installs every version supported
	// on this host so per-tenant runtime selection works without redeploying.
	for _, def := range defs {
		if def == nil {
			continue
		}
		for i := range def.Versions {
			v := &def.Versions[i]
			if v.Packages == nil {
				continue
			}
			versionPackages, supported := v.PackagesForPlatform(platformName, distroID)
			if !supported {
				continue
			}
			pkgs = append(pkgs, versionPackages...)
		}
	}
	return dedupe(pkgs)
}

func nginxProvisionerEnabled(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), "nginx")
}

func dedupe(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

var hostCommandOutput = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput() // #nosec G204 -- test seam; callers pass constant program names and controlled args
}

// hostCommandOutputEnv is hostCommandOutput with env as the child's
// complete environment.
var hostCommandOutputEnv = func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- test seam; callers pass constant program names and controlled args
	cmd.Env = env
	return cmd.CombinedOutput()
}

func ensureRHELNginxSELinux(ctx context.Context, platformID, socketDir string) error {
	if platformID != "rhel" {
		return nil
	}
	out, err := hostCommandOutput(ctx, "getenforce")
	if err != nil {
		return fmt.Errorf("getenforce: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if strings.EqualFold(strings.TrimSpace(string(out)), "disabled") {
		return nil
	}
	out, err = hostCommandOutput(ctx, "setsebool", "-P", "httpd_enable_homedirs", "on")
	if err != nil {
		return fmt.Errorf("setsebool -P httpd_enable_homedirs on: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if socketDir != "" {
		out, err = hostCommandOutput(ctx, "chcon", "-t", "httpd_var_run_t", socketDir)
		if err != nil {
			return fmt.Errorf("chcon httpd_var_run_t %s: %w (%s)", socketDir, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// enableCgroupControllers writes "+cpu +memory +io +pids" to the
// root cgroup's subtree_control AND to the phpanel sub-cgroup. The
// kernel rejects writes for controllers that don't exist on this
// kernel build, so each writer call is per-controller and tolerant
// of partial success.
//
// Idempotent: writing "+cpu" when cpu is already enabled returns
// EBUSY which we treat as success.
func enableCgroupControllers(roots ...string) error {
	for _, root := range roots {
		if err := os.MkdirAll(root, 0755); err != nil { // #nosec G301 -- cgroup mount points are world-traversable by kernel convention
			return fmt.Errorf("mkdir %s: %w", root, err)
		}
		path := filepath.Join(root, "cgroup.subtree_control")
		// Single write of the full set is what the kernel docs
		// suggest; on partial failure we fall back to per-controller
		// writes so operators on minimal kernels still get the
		// controllers their kernel supports.
		if err := os.WriteFile(path, []byte("+cpu +memory +io +pids"), 0644); err == nil { // #nosec G306 -- cgroup.subtree_control kernel file
			continue
		}
		for _, c := range []string{"+cpu", "+memory", "+io", "+pids"} {
			_ = os.WriteFile(path, []byte(c), 0644) // #nosec G306 -- per-controller fallback; kernel rejects unsupported controllers and we skip them silently
		}
	}
	return nil
}

// ErrTenantListenerProtection makes missing tenant network isolation fatal.
var ErrTenantListenerProtection = errors.New("tenant listener protection required")

// ensureNftablesPhpanelChain creates the `inet phpanel` table with its
// `input` chain, which holds the tenant listener rule, and its `output`
// chain, where the system provisioner appends per-tenant skuid drop rules.
// Both `nft add table` and `nft add chain` succeed silently when the object
// already exists.
func ensureNftablesPhpanelChain(ctx context.Context) error {
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("%w: nft not in PATH: %w", ErrTenantListenerProtection, err)
	}
	cmds := [][]string{
		{"nft", "add", "table", "inet", "phpanel"},
		{"nft", "add", "chain", "inet", "phpanel", "input", "{ type filter hook input priority 0 ; policy accept ; }"},
		{"nft", "add", "chain", "inet", "phpanel", "output", "{ type filter hook output priority 0 ; policy accept ; }"},
	}
	for _, c := range cmds {
		out, err := exec.CommandContext(ctx, c[0], c[1:]...).CombinedOutput() // #nosec G204 -- fixed-arg invocations of the nft binary; no user input
		if err != nil {
			return fmt.Errorf("%w: %s: %w (%s)", ErrTenantListenerProtection, strings.Join(c, " "), err, string(out))
		}
	}
	if err := loadTenantListenerRule(ctx, "phpanel", "phpanel"); err != nil {
		return fmt.Errorf("%w: %w", ErrTenantListenerProtection, err)
	}
	// Existing table and chain attributes can leave a loaded rule inactive.
	out, err := exec.CommandContext(ctx, "nft", "list", "chain", "inet", "phpanel", "input").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: inspect input chain: %w (%s)", ErrTenantListenerProtection, err, strings.TrimSpace(string(out)))
	}
	if !hasTenantListenerRule(string(out)) {
		return fmt.Errorf("%w: input chain does not match the required protection", ErrTenantListenerProtection)
	}
	if err := requireActiveTenantTable(ctx, platform.NewRealExecutor()); err != nil {
		return fmt.Errorf("%w: %w", ErrTenantListenerProtection, err)
	}
	return nil
}

// tenantListenerComment marks the input-chain rule that refuses tenant
// listeners.
const tenantListenerComment = "phpanel-tenant-listeners"

// tenantListenerRuleset replaces table's input chain with one rule: a new
// inbound connection or datagram for a socket opened below the level-1
// cgroup is dropped. Every tenant process runs below /sys/fs/cgroup/phpanel
// and every runtime serves a unix socket, so tenants need no TCP or UDP
// listener. The rule matches the socket's cgroup because the input hook sees
// no owner uid for a new inbound connection. It names the level-1 base, not
// each tenant leaf, because nft resolves the path to a cgroup id when the
// rule loads and leaves are recreated; the base is created before this runs
// and never removed. The flush also clears the per-uid input rules older
// agents added, which never matched.
func tenantListenerRuleset(table, cgroup string) string {
	return fmt.Sprintf("flush chain inet %[1]s input\nadd rule inet %[1]s input socket cgroupv2 level 1 %[2]q ct state new counter drop comment %[3]q\n",
		table, cgroup, tenantListenerComment)
}

// loadTenantListenerRule loads tenantListenerRuleset in one nft
// transaction, so the chain is never left empty by a failed load.
func loadTenantListenerRule(ctx context.Context, table, cgroup string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-") // #nosec G204 -- fixed nft invocation; the ruleset is built from agent constants
	cmd.Stdin = strings.NewReader(tenantListenerRuleset(table, cgroup))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("load tenant listener rule: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// knotHost names the files and commands Knot bootstrap uses.
type knotHost struct {
	configPath, defaultsPath, confdbPath string
	listenAddrs                          func() ([]string, error)
	owner                                func() (uid, gid int, err error)
	knotc                                knotCommandRunner
	systemctl                            func(ctx context.Context, args ...string) error
	// daemonArgs returns the running knotd's arguments, nil when it is not running.
	daemonArgs func(ctx context.Context) ([]string, error)
}

var systemKnotHost = knotHost{
	configPath:   "/etc/knot/knot.conf",
	defaultsPath: "/etc/default/knot",
	confdbPath:   "/var/lib/knot/confdb",
	listenAddrs:  knotListenAddrs,
	owner:        knotOwner,
	knotc:        runKnotc,
	systemctl:    runSystemctl,
	daemonArgs:   runningKnotdArgs,
}

// ensureKnotConfdbMode imports the file-based knot config into a
// confdb (LMDB-backed configuration database) and rewrites
// /etc/default/knot so the systemd unit launches knotd with `-C
// /var/lib/knot/confdb`. After this, knotc conf-set / conf-commit
// against the running daemon persist across restarts — required
// by the agent's DNS provisioner.
//
// Also uncomments the `listen:` directive in /etc/knot/knot.conf
// (Debian default leaves it commented, so knotd binds nowhere) and
// points it at every IPv4 and IPv6 unicast address the host owns,
// except loopback and link-local. systemd-
// resolved keeps its 127.0.0.53:53 stub; Knot answers public
// queries on the public IP.
//
// All steps are idempotent. An existing confdb is checked for an
// operator-set server.listen and repaired only when that item is missing.
// /etc/default/knot already has -C → rewrite skips. An active server listen
// in the text config is also preserved.
//
// knotd is restarted only when something it reads at startup changed:
// KNOTD_ARGS, a fresh confdb import, repaired confdb access, the transfer
// identity files (identityChanged), or a running daemon not on confdb. An
// unchanged start leaves it serving, so transfers and the cluster resume are
// not cut; a stopped knotd is started.
func ensureKnotConfdbMode(ctx context.Context, identityChanged bool) error {
	if _, err := exec.LookPath("knotc"); err != nil {
		return fmt.Errorf("knotc not in PATH: %w", err)
	}
	return systemKnotHost.ensureConfdbMode(ctx, identityChanged)
}

func (h knotHost) ensureConfdbMode(ctx context.Context, identityChanged bool) error {
	publicIPs, err := h.listenAddrs()
	if err != nil {
		return fmt.Errorf("enumerate host addresses: %w", err)
	}
	if len(publicIPs) == 0 {
		return fmt.Errorf("no unicast address to bind knotd to")
	}
	listenRestart := knotRestart(h.confdbPath + ".listen-restart-pending")
	pending, err := listenRestart.needed()
	if err != nil {
		return err
	}
	restart := identityChanged || pending

	// 1. Patch /etc/knot/knot.conf to bind the public IPs (only
	//    if listen: is still commented out). knotd on confdb does not
	//    read it, so it needs no restart: step 3 imports it.
	cfgBytes, err := os.ReadFile(h.configPath) // #nosec G304 -- agent-managed file
	if err != nil {
		return fmt.Errorf("read knot.conf: %w", err)
	}
	var binds []string
	for _, ip := range publicIPs {
		binds = append(binds, ip+"@53")
	}
	patched, _ := patchKnotListen(string(cfgBytes), binds)
	// An unchanged retry must finish any directory sync that failed after rename.
	if _, err := provisioner.ReplaceSystemFile(h.configPath, []byte(patched), 0o644); err != nil {
		return fmt.Errorf("write knot.conf: %w", err)
	}

	// 2. Switch /etc/default/knot to confdb mode if it isn't already.
	defBytes, err := os.ReadFile(h.defaultsPath) // #nosec G304 -- agent-managed file
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", h.defaultsPath, err)
	}
	if !strings.Contains(string(defBytes), h.confdbPath) {
		defBytes = []byte("KNOTD_ARGS=\"-C " + h.confdbPath + "\"\n")
	}
	argsChanged, err := provisioner.ReplaceSystemFile(h.defaultsPath, defBytes, 0o644)
	if err != nil {
		return fmt.Errorf("write %s: %w", h.defaultsPath, err)
	}
	restart = restart || argsChanged

	// 3. Import the file config into confdb if confdb doesn't
	//    exist yet. knotd must be stopped during import — we stop
	//    it, import, then start so systemd picks up the new
	//    KNOTD_ARGS.
	if _, err := os.Stat(h.confdbPath); os.IsNotExist(err) {
		// Stop knotd cleanly before mucking with its db.
		_ = h.systemctl(ctx, "stop", "knot")
		out, ierr := h.knotc(ctx, "conf-import", h.configPath)
		if ierr != nil && !strings.Contains(string(out), "is not empty") {
			return fmt.Errorf("knotc conf-import: %w (%s)", ierr, string(out))
		}
		restart = true
	}

	// 3a. knotc conf-import creates the confdb owned by whichever
	//     user invoked it (root, since the agent runs as root). The
	//     knot daemon runs as the `knot` system user and refuses to
	//     open a database it can't read, failing with "operation not
	//     permitted". chown the whole confdb directory tree to the
	//     knot user so subsequent restarts succeed.
	//     The directory is closed to other users: it holds TSIG secrets.
	if uid, gid, err := h.owner(); err == nil {
		repaired, err := secureKnotConfdbDir(h.confdbPath, uid, gid)
		if err != nil {
			return err
		}
		restart = restart || repaired
	}

	// 4. (Re)start knotd. start is a no-op on a running daemon and waits
	//    for one that is still starting.
	if !restart {
		args, err := h.daemonArgs(ctx)
		if err != nil {
			slog.Warn("host bootstrap: cannot inspect the running knotd; restarting it", "error", err)
		}
		restart = err != nil || args != nil && !knotdUsesConfdb(args, h.confdbPath)
	}
	verb := "start"
	if restart {
		verb = "restart"
	}
	if err := h.systemctl(ctx, verb, "knot"); err != nil {
		return fmt.Errorf("systemctl %s knot: %w", verb, err)
	}
	if pending {
		if err := listenRestart.complete(); err != nil {
			return err
		}
	}

	// 4a. Repair hosts whose confdb was imported before the text-config
	// patch recognized their distro's commented listen form. Since confdb
	// takes precedence over knot.conf, changing the file cannot repair those
	// hosts on its own. A dynamic server.listen change requires a restart.
	listenChanged, err := ensureKnotListenConfdb(ctx, binds, func(ctx context.Context, args ...string) ([]byte, error) {
		if len(args) > 1 && args[0] == "conf-set" && args[1] == "server.listen" {
			if err := listenRestart.mark(); err != nil {
				return nil, err
			}
		}
		return h.knotc(ctx, args...)
	})
	if err != nil {
		return fmt.Errorf("ensure Knot confdb listen: %w", err)
	}
	if listenChanged {
		if err := h.systemctl(ctx, "restart", "knot"); err != nil {
			return fmt.Errorf("systemctl restart knot after listen update: %w", err)
		}
		if err := listenRestart.complete(); err != nil {
			return err
		}
	}

	// 5. Put the shared template settings on the default template:
	//    semantic checks off (with Knot's default on, zone-commit
	//    refuses the apex NS that seedDefaultSOA points at the apex
	//    itself), plus storage and journal settings the agent's
	//    cluster templates copy. Values already set are kept, so an
	//    operator can turn semantic checks back on.
	if err := ensureKnotDefaultTemplate(ctx, h.knotc); err != nil {
		slog.Warn("host bootstrap: Knot default template settings not applied", "error", err)
	}
	return nil
}

// knotdUsesConfdb reports whether knotd's arguments open confdb.
func knotdUsesConfdb(args []string, confdb string) bool {
	for i, a := range args {
		switch {
		case a == "-C"+confdb || a == "--confdb="+confdb:
			return true
		case (a == "-C" || a == "--confdb") && i+1 < len(args) && args[i+1] == confdb:
			return true
		}
	}
	return false
}

// runningKnotdArgs reads the command line of the knot unit's main process,
// nil when the unit runs none.
func runningKnotdArgs(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--property=MainPID", "--value", "knot").Output() // #nosec G204 -- fixed args
	if err != nil {
		return nil, fmt.Errorf("systemctl show knot: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return nil, fmt.Errorf("knot main PID %q: %w", strings.TrimSpace(string(out)), err)
	}
	if pid == 0 {
		return nil, nil
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)) // #nosec G304 -- procfs entry of a numeric PID
	if err != nil {
		return nil, fmt.Errorf("read knotd command line: %w", err)
	}
	return strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00"), nil
}

// runSystemctl runs systemctl and keeps its output in the error.
func runSystemctl(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput() // #nosec G204 -- fixed binary; callers pass fixed unit names and verbs
	if err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// knotListenAddrs returns the host addresses knotd binds. Binding the
// wildcard would collide with systemd-resolved on 127.0.0.53:53, so each
// address is listed.
func knotListenAddrs() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var ips []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if knotListenIP(ip) {
				ips = append(ips, ip.String())
			}
		}
	}
	return ips, nil
}

// knotListenIP reports whether knotd should bind ip: any IPv4 or IPv6
// unicast address except loopback and link-local. Link-local IPv4 shows
// up on BMC USB network interfaces and is never a nameserver address.
// shortcut: IPv6 privacy (temporary) addresses also pass; read the
// address flags if a node ever enables use_tempaddr.
func knotListenIP(ip net.IP) bool {
	return ip != nil && ip.IsGlobalUnicast()
}

// ensureNsjail installs the nsjail package from the PH Panel mirror
// when it is not already on PATH. Debian / Ubuntu hosts go through
// apt with a signed-by keyring; RHEL family hosts go through dnf
// with a gpg-checked yum repo. Helpers live in nsjail_repo.go.
//
// Idempotent: PATH lookup short-circuits when nsjail is already
// installed; repo writes are last-writer-wins; package install is
// safe to repeat.
func ensureNsjail(ctx context.Context, plat platform.Platform) error {
	if _, err := exec.LookPath("nsjail"); err == nil {
		return nil
	}
	if err := installNsjailRepo(ctx, plat); err != nil {
		return fmt.Errorf("nsjail repo: %w", err)
	}
	if err := installNsjailPackage(ctx, plat); err != nil {
		return fmt.Errorf("nsjail install: %w", err)
	}
	return nil
}

// ensureNsjailProfiles writes the default seccomp policy files
// shipped with the agent into the runtime profile directory. The
// per-tenant nsjail config (rendered by RenderNsjailConfig) does
// the namespace + cgroup + bind-mount work; these profile files
// add the per-runtime syscall allowlist that nsjail loads via
// `seccomp_policy_file`.
//
// Profiles are embedded at compile time via embed.FS so they ship
// inside the agent binary — operators don't need to copy
// configs/nsjail/ around manually.
//
// Idempotent: per-file write is unconditional (last-writer-wins) so
// a binary upgrade automatically refreshes the profiles on the next
// agent start. Operator overrides should live in a sibling
// directory and be referenced from the runtime def explicitly.
func ensureNsjailProfiles(profilesDir string) error {
	if profilesDir == "" {
		profilesDir = "/etc/phpanel/nsjail"
	}
	if err := os.MkdirAll(profilesDir, 0755); err != nil { // #nosec G301 -- /etc/phpanel/nsjail must be readable by nsjail at process spawn time
		return fmt.Errorf("mkdir %s: %w", profilesDir, err)
	}
	entries, err := nsjailProfilesFS.ReadDir("nsjail")
	if err != nil {
		return fmt.Errorf("read embedded profiles: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		body, err := nsjailProfilesFS.ReadFile("nsjail/" + e.Name())
		if err != nil {
			return fmt.Errorf("read embedded profile %s: %w", e.Name(), err)
		}
		dst := filepath.Join(profilesDir, e.Name())
		if err := os.WriteFile(dst, body, 0644); err != nil { // #nosec G306 -- nsjail reads as root, profile contents are not secret
			return fmt.Errorf("write %s: %w", dst, err)
		}
	}
	return nil
}

// ensureNginxBandwidthFormat writes the `phpanel_usage` log_format
// snippet under /etc/nginx/conf.d/ so per-vhost `access_log
// .../bandwidth.log phpanel_usage` directives resolve. Format is
// "<unix-epoch-seconds>|<configured server name>|<bytes_sent>".
// Use the configured name rather than a client-supplied Host header.
// Bytes stay last for agents reading files during a rolling upgrade.
//
// Idempotent: writes the file unconditionally on every boot so
// agent upgrades that change the format pick up the new contents
// without an operator action.
func ensureNginxBandwidthFormat() error {
	const (
		path = "/etc/nginx/conf.d/phpanel-bandwidth-format.conf"
		body = "# Managed by phpanel-agent.\n" +
			"# Per-tenant bandwidth accounting feeds internal/usage/bandwidth.go.\n" +
			"log_format phpanel_usage '$msec|$server_name|$bytes_sent';\n"
	)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil { // #nosec G301 -- /etc/nginx/conf.d is the OS-standard nginx include dir
		return fmt.Errorf("mkdir conf.d: %w", err)
	}
	// Every vhost names this format: a partial file would fail nginx -t
	// for the whole host.
	_, err := provisioner.WriteFileIfChanged(path, []byte(body), 0o644)
	return err
}

// ensureWPCli installs the wp-cli phar to /usr/local/bin/wp when
// `wp` isn't already on PATH. Debian doesn't ship wp-cli in apt,
// and the WordPress installer fails fast with "wp-cli not installed"
// when the binary is missing — that surfaces an obvious "broken
// agent" error to tenants who are otherwise just clicking the
// Install WordPress button.
//
// Idempotent: PATH lookup short-circuits when wp is already there.
// Downloads to a temp file then renames atomically so a partial
// download never leaves a half-written /usr/local/bin/wp.
func ensureWPCli(ctx context.Context) error {
	if _, err := exec.LookPath("wp"); err == nil {
		return nil
	}
	const url = "https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar"
	// Stage the download in the destination directory so the final
	// atomic rename stays inside one filesystem. /tmp is tmpfs on
	// Debian, /usr/local/bin is ext4 — os.Rename across the boundary
	// fails with EXDEV ("invalid cross-device link").
	tmp := "/usr/local/bin/.wp.download"
	out, err := exec.CommandContext(ctx, "curl", "-fsSL", "-o", tmp, url).CombinedOutput() // #nosec G204 -- fixed URL, fixed args
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("curl wp-cli.phar: %w (%s)", err, string(out))
	}
	if err := os.Chmod(tmp, 0755); err != nil { // #nosec G302 -- intentionally world-executable; wp-cli is a CLI run by every tenant
		return fmt.Errorf("chmod wp-cli.phar: %w", err)
	}
	if err := os.Rename(tmp, "/usr/local/bin/wp"); err != nil {
		return fmt.Errorf("rename wp-cli.phar: %w", err)
	}
	return nil
}
