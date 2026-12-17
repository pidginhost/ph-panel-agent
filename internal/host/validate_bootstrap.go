package host

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

// BootstrapValidationStatus is the machine-readable result of a
// single release-matrix host validation check.
type BootstrapValidationStatus string

const (
	ValidationStatusPass BootstrapValidationStatus = "pass"
	ValidationStatusFail BootstrapValidationStatus = "fail"
	ValidationStatusSkip BootstrapValidationStatus = "skip"
)

// BootstrapValidationCheck captures one host-bootstrap assertion.
type BootstrapValidationCheck struct {
	Name   string                    `json:"name"`
	Status BootstrapValidationStatus `json:"status"`
	Detail string                    `json:"detail,omitempty"`
}

// BootstrapValidationReport is the full host-bootstrap validation result.
type BootstrapValidationReport struct {
	Platform string                     `json:"platform"`
	Checks   []BootstrapValidationCheck `json:"checks"`
}

// OK reports whether the host can count as a passing validation row.
func (r BootstrapValidationReport) OK() bool {
	if len(r.Checks) == 0 {
		return false
	}
	for _, check := range r.Checks {
		if check.Status == ValidationStatusFail {
			return false
		}
	}
	return true
}

// BootstrapValidationOptions controls ValidateBootstrap.
type BootstrapValidationOptions struct {
	Platform    platform.Platform
	Config      *config.Config
	RuntimeDefs map[string]*phpruntime.Definition
	Executor    platform.Executor

	// Root redirects absolute file checks under a fixture root for
	// unit tests. Production callers leave it empty.
	Root string
}

// ValidateBootstrap verifies the host-level prerequisites that the
// supported-distro release matrix must record on each disposable
// validation VM. It intentionally checks the converged host state,
// not just the agent's intent, so a row cannot pass from local unit
// tests or an unrun bootstrap script.
func ValidateBootstrap(ctx context.Context, opts BootstrapValidationOptions) BootstrapValidationReport {
	exec := opts.Executor
	if exec == nil {
		exec = platform.NewRealExecutor()
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = &config.Config{}
	}

	report := BootstrapValidationReport{Platform: "unknown"}
	if opts.Platform != nil {
		report.Platform = opts.Platform.String()
	}
	add := func(name string, status BootstrapValidationStatus, detail string) {
		report.Checks = append(report.Checks, BootstrapValidationCheck{
			Name:   name,
			Status: status,
			Detail: strings.TrimSpace(detail),
		})
	}

	if opts.Platform == nil {
		add("supported distro", ValidationStatusFail, "platform detection failed")
		return report
	}

	static := cfg.IsStatic()
	validateSupportedDistro(opts.Platform, add)
	validatePhpanelPackageSource(opts, add)
	if static {
		validateStaticNode(ctx, opts.Platform, exec, cfg, add)
	} else {
		validatePHPPackageSource(opts, add)
	}
	validateRequiredPackages(ctx, opts, exec, cfg, add)
	if !static {
		validateCronHost(ctx, opts.Platform, exec, cfg, add)
	}
	validateWAFHost(ctx, opts, exec, cfg, add)
	if !static || redisRequired(cfg) {
		validateRedisHost(ctx, opts.Platform, exec, cfg, add)
	}
	validateQuota(ctx, exec, cfg, add)
	validateNftables(ctx, exec, cfg, add)
	validateLinkProtection(opts, cfg, add)
	if !static {
		validateMailHost(ctx, opts, exec, cfg, add)
		validateNsjail(ctx, opts, exec, cfg, add)
		validatePHPRuntimes(ctx, exec, opts.Platform, opts.RuntimeDefs, add)
		validateDistroPHPFPM(ctx, exec, cfg, add)
	}
	validateAgentPackageAvailability(ctx, exec, opts.Platform, add)

	return report
}

type addValidationCheck func(name string, status BootstrapValidationStatus, detail string)

func validateSupportedDistro(plat platform.Platform, add addValidationCheck) {
	suite := strings.ToLower(strings.TrimSpace(plat.String()))
	switch suite {
	case "ubuntu-26.04", "ubuntu-24.04", "debian-13", "debian-13.0":
		add("supported distro", ValidationStatusPass, suite)
	default:
		add("supported distro", ValidationStatusFail, fmt.Sprintf("%s is not in the first-release matrix", plat.String()))
	}
}

func validatePhpanelPackageSource(opts BootstrapValidationOptions, add addValidationCheck) {
	if !isOpenPGPPublicKey(phpanelSigningKey) {
		add("phpanel package source", ValidationStatusFail, errNoPhpanelSigningKey.Error()+"; agent self-update has no package source")
		return
	}
	if err := nonEmptyRootedFile(opts.Root, keyringPath); err != nil {
		add("phpanel package source", ValidationStatusFail, err.Error())
		return
	}
	switch opts.Platform.ID() {
	case "debian":
		source, err := readRootedFile(opts.Root, aptSourceFile)
		if err != nil {
			add("phpanel package source", ValidationStatusFail, err.Error())
			return
		}
		want := fmt.Sprintf("deb [signed-by=%s] %s/apt/%s %s main",
			keyringPath, mirrorBaseURL, normalizeDebianSuite(opts.Platform.String()), updateChannelStable)
		if !strings.Contains(strings.TrimSpace(string(source)), want) {
			add("phpanel package source", ValidationStatusFail, "apt source does not target "+want)
			return
		}
	case "rhel":
		source, err := readRootedFile(opts.Root, yumRepoFile)
		if err != nil {
			add("phpanel package source", ValidationStatusFail, err.Error())
			return
		}
		body := string(source)
		for _, want := range []string{
			"baseurl=" + mirrorBaseURL + "/rpm/almalinux-10/" + updateChannelStable,
			"gpgcheck=1",
			"gpgkey=file://" + keyringPath,
		} {
			if !strings.Contains(body, want) {
				add("phpanel package source", ValidationStatusFail, "yum repo missing "+want)
				return
			}
		}
	default:
		add("phpanel package source", ValidationStatusFail, "unsupported platform family "+opts.Platform.ID())
		return
	}
	add("phpanel package source", ValidationStatusPass, "signed PH Panel package source configured")
}

func validatePHPPackageSource(opts BootstrapValidationOptions, add addValidationCheck) {
	if opts.Platform.ID() != "debian" {
		add("php package source", ValidationStatusSkip, "managed PHP archive is only configured on Debian-family hosts")
		return
	}
	suite := strings.ToLower(strings.TrimSpace(opts.Platform.String()))
	var sourcePath, repo, codename string
	switch {
	case strings.HasPrefix(suite, "ubuntu-"):
		sourcePath = phpAptUbuntuList
		repo = phpAptUbuntuRepo
		codename = ubuntuCodename(suite)
	case strings.HasPrefix(suite, "debian-"):
		sourcePath = phpAptDebianList
		repo = phpAptDebianRepo
		codename = debianCodename(suite)
	default:
		add("php package source", ValidationStatusSkip, "no managed PHP archive for "+suite)
		return
	}
	if codename == "" {
		if suite != "ubuntu-26.04" {
			add("php package source", ValidationStatusFail, "no PHP archive codename mapping for "+suite)
			return
		}
		// The archive does not serve this release; PHP comes from the
		// distro archive. A leftover list fails every apt-get update.
		if _, err := os.Lstat(rootedPath(opts.Root, sourcePath)); err == nil {
			add("php package source", ValidationStatusFail, sourcePath+" targets a release the PHP archive does not serve; apt-get update fails")
		} else if !os.IsNotExist(err) {
			add("php package source", ValidationStatusFail, fmt.Sprintf("inspect %s: %v", sourcePath, err))
		} else {
			add("php package source", ValidationStatusSkip, suite+" installs PHP from the distro archive")
		}
		return
	}
	if err := nonEmptyRootedFile(opts.Root, phpAptKeyring); err != nil {
		add("php package source", ValidationStatusFail, err.Error())
		return
	}
	source, err := readRootedFile(opts.Root, sourcePath)
	if err != nil {
		add("php package source", ValidationStatusFail, err.Error())
		return
	}
	want := fmt.Sprintf("deb [signed-by=%s] %s %s main", phpAptKeyring, repo, codename)
	if !strings.Contains(strings.TrimSpace(string(source)), want) {
		add("php package source", ValidationStatusFail, "PHP source does not target "+want)
		return
	}
	add("php package source", ValidationStatusPass, "PHP archive configured for "+codename)
}

func validateRequiredPackages(ctx context.Context, opts BootstrapValidationOptions, exec platform.Executor, cfg *config.Config, add addValidationCheck) {
	pkgs := requiredPackages(cfg, nil, opts.Platform.ID(), opts.Platform.String())
	runtimePkgs, err := requiredRuntimePackages(ctx, exec, opts.Platform, opts.RuntimeDefs)
	if err != nil {
		add("required packages", ValidationStatusFail, err.Error())
		return
	}
	pkgs = dedupe(append(pkgs, runtimePkgs...))
	if len(pkgs) == 0 {
		add("required packages", ValidationStatusSkip, "no host-managed packages required by config")
		return
	}
	missing, err := missingPackages(ctx, exec, opts.Platform.ID(), pkgs)
	if err != nil {
		add("required packages", ValidationStatusFail, err.Error())
		return
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		add("required packages", ValidationStatusFail, "missing packages: "+strings.Join(missing, ", "))
		return
	}
	add("required packages", ValidationStatusPass, fmt.Sprintf("%d package prerequisites installed", len(pkgs)))
}

// requiredRuntimePackages keeps non-PHP prerequisites mandatory. Only PHP
// versions can be omitted based on package availability: validatePHPRuntimes
// reports those versions and rejects a host with no installable PHP version.
func requiredRuntimePackages(ctx context.Context, exec platform.Executor, plat platform.Platform, defs map[string]*phpruntime.Definition) ([]string, error) {
	var out []string
	for name, def := range defs {
		if def == nil {
			continue
		}
		for i := range def.Versions {
			pkgs, supported := def.Versions[i].PackagesForPlatform(plat.String(), plat.ID())
			if !supported || len(pkgs) == 0 {
				continue
			}
			if name != "php" {
				out = append(out, pkgs...)
				continue
			}
			available, err := platform.AvailablePackages(ctx, exec, plat.ID(), pkgs)
			if err != nil {
				return nil, fmt.Errorf("query %s %s packages: %w", def.Name, def.Versions[i].ID, err)
			}
			if len(available) == len(pkgs) {
				out = append(out, pkgs...)
			}
		}
	}
	return out, nil
}

func validateWAFHost(ctx context.Context, opts BootstrapValidationOptions, exec platform.Executor, cfg *config.Config, add addValidationCheck) {
	if !strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Web), "nginx") {
		add("nginx WAF", ValidationStatusSkip, "nginx provisioner disabled")
		return
	}
	if !wafBootstrapEnabled(cfg.Provisioners.Security.WAF) {
		validateWAFNotReady(opts.Root, "WAF host preparation disabled", add)
		return
	}
	if opts.Platform.ID() != "debian" {
		validateWAFNotReady(opts.Root, "nginx ModSecurity packaging is unavailable on "+opts.Platform.ID(), add)
		return
	}
	missing, err := missingPackages(ctx, exec, opts.Platform.ID(), wafDebianPackages)
	if err != nil {
		add("nginx WAF", ValidationStatusFail, err.Error())
		return
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		add("nginx WAF", ValidationStatusFail, "missing packages: "+strings.Join(missing, ", "))
		return
	}
	requiredFiles := append(debianWAFHostLayout.requiredFiles(),
		filepath.Join(WAFModsecDir, wafReadyMarker),
		filepath.Join(WAFModsecDir, "modsecurity.conf"),
		filepath.Join(WAFModsecDir, "crs.conf"),
		filepath.Join(WAFModsecDir, "csm-pack.conf"),
	)
	for _, path := range requiredFiles {
		if err := nonEmptyRootedFile(opts.Root, path); err != nil {
			add("nginx WAF", ValidationStatusFail, err.Error())
			return
		}
	}
	markerPath := filepath.Join(WAFModsecDir, wafReadyMarker)
	marker, err := readRootedFile(opts.Root, markerPath)
	if err != nil {
		add("nginx WAF", ValidationStatusFail, err.Error())
		return
	}
	if string(marker) != wafReadyMarkerContent {
		add("nginx WAF", ValidationStatusFail, markerPath+" has an unsupported readiness version")
		return
	}
	add("nginx WAF", ValidationStatusPass, "ModSecurity module, CRS, and managed config tree ready")
}

func validateWAFNotReady(root, skipDetail string, add addValidationCheck) {
	markerPath := filepath.Join(WAFModsecDir, wafReadyMarker)
	_, err := os.Lstat(rootedPath(root, markerPath))
	if os.IsNotExist(err) {
		add("nginx WAF", ValidationStatusSkip, skipDetail)
		return
	}
	if err != nil {
		add("nginx WAF", ValidationStatusFail, fmt.Sprintf("inspect %s: %v", markerPath, err))
		return
	}
	add("nginx WAF", ValidationStatusFail, markerPath+" remains published while WAF host preparation is unavailable")
}

func validateRedisHost(ctx context.Context, plat platform.Platform, exec platform.Executor, cfg *config.Config, add addValidationCheck) {
	if !redisRequired(cfg) {
		add("redis service", ValidationStatusSkip, "rspamd and CSM disabled")
		return
	}
	if plat == nil {
		add("redis service", ValidationStatusFail, "platform detection failed")
		return
	}
	unit, err := redisServiceUnit(plat.ID())
	if err != nil {
		add("redis service", ValidationStatusFail, err.Error())
		return
	}
	for _, action := range []string{"is-enabled", "is-active"} {
		if err := systemctlOK(ctx, exec, action, unit); err != nil {
			add("redis service", ValidationStatusFail, err.Error())
			return
		}
	}
	add("redis service", ValidationStatusPass, unit+" enabled and active")
}

func validateCronHost(ctx context.Context, plat platform.Platform, exec platform.Executor, cfg *config.Config, add addValidationCheck) {
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.System), "none") {
		add("cron service", ValidationStatusSkip, "system provisioner disabled")
		return
	}
	if plat == nil {
		add("cron service", ValidationStatusFail, "platform detection failed")
		return
	}
	unit, err := cronServiceUnit(plat.ID())
	if err != nil {
		add("cron service", ValidationStatusFail, err.Error())
		return
	}
	for _, action := range []string{"is-enabled", "is-active"} {
		if err := systemctlOK(ctx, exec, action, unit); err != nil {
			add("cron service", ValidationStatusFail, err.Error())
			return
		}
	}
	add("cron service", ValidationStatusPass, unit+" enabled and active")
}

func validateQuota(ctx context.Context, exec platform.Executor, cfg *config.Config, add addValidationCheck) {
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.System), "none") {
		add("quota enforcement", ValidationStatusSkip, "system provisioner disabled")
		return
	}
	homeBase := cfg.Tenants.HomeBase
	if homeBase == "" {
		homeBase = "/home"
	}

	// ZFS enforces per-tenant quotas through dataset refquota, not the
	// VFS quota subsystem; quotaon would wrongly report failure there.
	if mountFSType(ctx, exec, homeBase) == "zfs" {
		validateZFSQuota(ctx, exec, homeBase, add)
		return
	}

	findmnt, err := exec.Run(ctx, "findmnt", "-no", "TARGET", "--target", homeBase)
	if err != nil {
		add("quota enforcement", ValidationStatusFail,
			fmt.Sprintf("resolve quota filesystem for %s: %v", homeBase, err))
		return
	}
	if findmnt.ExitCode != 0 {
		detail := strings.TrimSpace(findmnt.Stderr)
		if detail == "" {
			detail = fmt.Sprintf("findmnt exited %d", findmnt.ExitCode)
		}
		add("quota enforcement", ValidationStatusFail,
			fmt.Sprintf("resolve quota filesystem for %s: %s", homeBase, detail))
		return
	}
	fields := strings.Fields(findmnt.Stdout)
	if len(fields) == 0 {
		add("quota enforcement", ValidationStatusFail,
			"resolve quota filesystem for "+homeBase+": findmnt returned an empty target")
		return
	}
	target := fields[0]
	envExec, ok := exec.(platform.EnvExecutor)
	if !ok {
		add("quota enforcement", ValidationStatusFail, "quotaon: executor cannot set LC_ALL=C for parseable output")
		return
	}
	// Verbose state distinguishes enforcement from accounting alone on
	// filesystems such as XFS. The parsed text must not be translated.
	res, err := envExec.RunEnv(ctx, append(os.Environ(), "LC_ALL=C"), "quotaon", "-p", "-u", "-v", target)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		add("quota enforcement", ValidationStatusFail, "quotaon failed: "+err.Error())
		return
	}
	// quotaon -p prints the state and exits non-zero when quotas are on,
	// so only the printed state says whether enforcement is active.
	if !quotaPrintShowsOn(res.Stdout, target) {
		detail := strings.TrimSpace(strings.TrimSpace(res.Stdout) + " " + strings.TrimSpace(res.Stderr))
		if detail == "" {
			detail = fmt.Sprintf("quotaon -p printed no state (exit %d)", res.ExitCode)
		}
		add("quota enforcement", ValidationStatusFail, "user quotas are not on for "+target+": "+detail)
		return
	}
	add("quota enforcement", ValidationStatusPass, "user quotas active on "+target)
}

// quotaPrintShowsOn accepts enforced user quotas from `quotaon -p -u -v`.
// The legacy quota API only prints "on"; the extended API distinguishes
// "on (enforced)" from "on (accounting)", which does not enforce limits.
func quotaPrintShowsOn(out, target string) bool {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "user quota on "+target+" (") &&
			(strings.HasSuffix(line, ") is on") || strings.HasSuffix(line, ") is on (enforced)")) {
			return true
		}
	}
	return false
}

// mountFSType returns the filesystem type backing path via findmnt, or
// "" when it cannot be determined.
func mountFSType(ctx context.Context, exec platform.Executor, path string) string {
	res, err := exec.Run(ctx, "findmnt", "-no", "FSTYPE", "--target", path)
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	return strings.TrimSpace(res.Stdout)
}

// validateZFSQuota confirms the home base resolves to a ZFS dataset
// that can carry the per-tenant refquota children.
func validateZFSQuota(ctx context.Context, exec platform.Executor, homeBase string, add addValidationCheck) {
	src := ""
	if res, err := exec.Run(ctx, "findmnt", "-no", "SOURCE", "--target", homeBase); err == nil && res.ExitCode == 0 {
		if s := strings.TrimSpace(res.Stdout); s != "" {
			src = strings.Fields(s)[0]
		}
	}
	if src == "" {
		add("quota enforcement", ValidationStatusFail, "could not resolve ZFS dataset for "+homeBase)
		return
	}
	res, err := exec.Run(ctx, "zfs", "list", "-H", "-o", "name", src)
	if err != nil {
		add("quota enforcement", ValidationStatusFail, "zfs list failed: "+err.Error())
		return
	}
	if res.ExitCode != 0 {
		add("quota enforcement", ValidationStatusFail, strings.TrimSpace(res.Stderr))
		return
	}
	add("quota enforcement", ValidationStatusPass, "ZFS dataset refquota available on "+src)
}

func validateNftables(ctx context.Context, exec platform.Executor, cfg *config.Config, add addValidationCheck) {
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.System), "none") {
		add("nftables chain", ValidationStatusSkip, "system provisioner disabled")
		return
	}
	res, err := exec.Run(ctx, "nft", "list", "chain", "inet", "phpanel", "input")
	if err != nil {
		add("nftables chain", ValidationStatusFail, "nft failed: "+err.Error())
		return
	}
	if res.ExitCode != 0 {
		add("nftables chain", ValidationStatusFail, strings.TrimSpace(res.Stderr))
		return
	}
	if !hasTenantListenerRule(res.Stdout) {
		add("nftables chain", ValidationStatusFail, "inet phpanel input chain does not match the required tenant listener protection; agent startup loads the rule")
		return
	}
	if err := requireActiveTenantTable(ctx, exec); err != nil {
		add("nftables chain", ValidationStatusFail, err.Error())
		return
	}
	add("nftables chain", ValidationStatusPass, "inet phpanel input chain refuses tenant listeners")
}

// A dormant table unhooks every chain, but a chain listing omits table flags.
func requireActiveTenantTable(ctx context.Context, exec platform.Executor) error {
	res, err := exec.Run(ctx, "nft", "-j", "list", "tables", "inet")
	if err != nil {
		return fmt.Errorf("inspect nftables tables: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("inspect nftables tables: exit %d (%s)", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	if !hasActiveNftablesTable(res.Stdout, "phpanel") {
		return fmt.Errorf("inet phpanel table is missing, dormant or unreadable")
	}
	return nil
}

func hasActiveNftablesTable(listing, name string) bool {
	var tables struct {
		Nftables []struct {
			Table *struct {
				Family string          `json:"family"`
				Name   string          `json:"name"`
				Flags  json.RawMessage `json:"flags"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(listing), &tables); err != nil {
		return false
	}
	found := false
	for _, entry := range tables.Nftables {
		table := entry.Table
		if table == nil || table.Family != "inet" || table.Name != name {
			continue
		}
		if found {
			return false
		}
		found = true
		var flags []string
		if len(table.Flags) > 0 {
			if err := json.Unmarshal(table.Flags, &flags); err != nil {
				// Older nft releases print a single flag as a string.
				var flag string
				if err := json.Unmarshal(table.Flags, &flag); err != nil {
					return false
				}
				flags = []string{flag}
			}
		}
		if slices.Contains(flags, "dormant") {
			return false
		}
	}
	return found
}

// A substring can hide extra matches or an earlier verdict. Require the
// entire managed chain, including its active input hook. A removed cgroup
// prints as a numeric id, which must not satisfy the named base.
var tenantListenerChainPattern = regexp.MustCompile(`^table inet phpanel \{ chain input \{ ` +
	`type filter hook input priority (filter|0); policy accept; ` +
	`socket cgroupv2 level 1 "phpanel" ct state new counter packets [0-9]+ bytes [0-9]+ ` +
	`drop comment "` + tenantListenerComment + `" \} \}$`)

func hasTenantListenerRule(listing string) bool {
	return tenantListenerChainPattern.MatchString(strings.Join(strings.Fields(listing), " "))
}

func validateMailHost(ctx context.Context, opts BootstrapValidationOptions, exec platform.Executor, cfg *config.Config, add addValidationCheck) {
	if strings.TrimSpace(cfg.Provisioners.Mail.SMTP) == "" && strings.TrimSpace(cfg.Provisioners.Mail.IMAP) == "" {
		add("mail host config", ValidationStatusSkip, "mail provisioners disabled")
		return
	}
	requiredFiles := []string{
		postfixIncludeFile,
		dovecotConfFile,
		"/etc/phpanel/mail/domains",
		"/etc/phpanel/mail/mailboxes",
		"/etc/phpanel/mail/aliases",
		"/etc/phpanel/mail/passwd",
		mailDataDir + "/" + suspendedRecipientsMap,
		mailDataDir + "/" + suspendedTransportMap,
		mailDataDir + "/" + suspendedLoginsMap,
	}
	for _, path := range requiredFiles {
		if _, err := readRootedFile(opts.Root, path); err != nil {
			add("mail host config", ValidationStatusFail, err.Error())
			return
		}
	}
	postfixBody, _ := readRootedFile(opts.Root, postfixIncludeFile)
	for _, want := range []string{
		"virtual_mailbox_domains",
		"virtual_mailbox_maps",
		"virtual_alias_maps",
		// Mailbox suspension: without these Postfix keeps serving a
		// suspended mailbox.
		"check_recipient_access hash:" + mailDataDir + "/" + suspendedRecipientsMap,
		"check_sasl_access hash:" + mailDataDir + "/" + suspendedLoginsMap,
		suspendedTransportTable,
	} {
		if !strings.Contains(string(postfixBody), want) {
			add("mail host config", ValidationStatusFail, postfixIncludeFile+" missing "+want)
			return
		}
	}
	dovecotBody, _ := readRootedFile(opts.Root, dovecotConfFile)
	// Dovecot 2.3 names the mail store with mail_location; 2.4 splits it
	// into mail_driver and mail_path.
	if !dovecotMailStoreConfigured(string(dovecotBody)) {
		add("mail host config", ValidationStatusFail, dovecotConfFile+" missing mail_location (2.3) or mail_driver and mail_path (2.4)")
		return
	}
	for _, want := range []string{"passdb", "userdb"} {
		if !strings.Contains(string(dovecotBody), want) {
			add("mail host config", ValidationStatusFail, dovecotConfFile+" missing "+want)
			return
		}
	}
	services := []string{"postfix", "dovecot", "opendkim"}
	if rspamdNeeded(cfg.Provisioners.Mail) {
		services = append(services, "rspamd")
	}
	// Bootstrap points main.cf at postsrsd only while it answers; from
	// then on a stopped daemon defers inbound mail.
	if strings.Contains(string(postfixBody), srsMapsFor(1).forward) || strings.Contains(string(postfixBody), srsMapsFor(2).forward) {
		services = append(services, "postsrsd")
	}
	for _, svc := range services {
		if err := systemctlOK(ctx, exec, "is-enabled", svc); err != nil {
			add("mail host config", ValidationStatusFail, err.Error())
			return
		}
		if err := systemctlOK(ctx, exec, "is-active", svc); err != nil {
			add("mail host config", ValidationStatusFail, err.Error())
			return
		}
	}
	add("mail host config", ValidationStatusPass, strings.Join(services, "/")+" config and units ready")
}

// dovecotMailStoreConfigured checks assignments in the agent's fragment.
// Comments and later empty assignments must not satisfy a required setting.
func dovecotMailStoreConfigured(body string) bool {
	settings := make(map[string]bool)
	for _, line := range strings.Split(body, "\n") {
		line, _, _ = strings.Cut(line, "#")
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		switch name {
		case "mail_location", "mail_driver", "mail_path":
			value = strings.TrimSpace(value)
			settings[name] = value != "" && value != `""` && value != "''"
		}
	}
	return settings["mail_location"] || (settings["mail_driver"] && settings["mail_path"])
}

func validateNsjail(ctx context.Context, opts BootstrapValidationOptions, exec platform.Executor, cfg *config.Config, add addValidationCheck) {
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.System), "none") {
		add("nsjail", ValidationStatusSkip, "system provisioner disabled")
		return
	}
	if err := validateNsjailPackageSource(opts); err != nil {
		add("nsjail", ValidationStatusFail, err.Error())
		return
	}
	res, err := exec.Run(ctx, "nsjail", "--help")
	if err != nil {
		add("nsjail", ValidationStatusFail, "nsjail --help failed: "+err.Error())
		return
	}
	if res.ExitCode != 0 {
		add("nsjail", ValidationStatusFail, strings.TrimSpace(res.Stderr))
		return
	}
	profileDir := cfg.Runtimes.NsjailProfilesDir
	if profileDir == "" {
		profileDir = "/etc/phpanel/nsjail"
	}
	for _, profile := range requiredNsjailProfiles(opts.RuntimeDefs) {
		if _, err := readRootedFile(opts.Root, filepath.Join(profileDir, profile)); err != nil {
			add("nsjail", ValidationStatusFail, err.Error())
			return
		}
	}
	add("nsjail", ValidationStatusPass, "nsjail binary, package source, and runtime profiles ready")
}

func validateNsjailPackageSource(opts BootstrapValidationOptions) error {
	switch opts.Platform.ID() {
	case "debian":
		if err := nonEmptyRootedFile(opts.Root, nsjailAptKeyring); err != nil {
			return err
		}
		source, err := readRootedFile(opts.Root, nsjailAptSource)
		if err != nil {
			return err
		}
		want := fmt.Sprintf("%s %s main", nsjailAptRepoURL, nsjailDebianSuite(opts.Platform.String()))
		if !strings.Contains(string(source), want) {
			return fmt.Errorf("nsjail apt source does not target %s", want)
		}
	case "rhel":
		source, err := readRootedFile(opts.Root, nsjailYumRepo)
		if err != nil {
			return err
		}
		major := nsjailRHELMajor(opts.Platform.String())
		for _, want := range []string{
			"baseurl=" + nsjailRPMRepoBase + "/el" + major + "/$basearch",
			"gpgcheck=1",
			"gpgkey=" + nsjailKeyURL,
		} {
			if !strings.Contains(string(source), want) {
				return fmt.Errorf("nsjail yum repo missing %s", want)
			}
		}
	default:
		return fmt.Errorf("unsupported platform family %s", opts.Platform.ID())
	}
	return nil
}

// validatePHPRuntimes checks the PHP versions this host can install, judged
// by the same installed-package and source queries InstallPackages uses. A
// version the distro does not offer is noted, not failed: the panel must not place tenants on it. A
// version it offers must have its platform binary executable, because
// bootstrap installs every offered version. A version with no packages is an
// operator-provided binary and is always expected.
func validatePHPRuntimes(ctx context.Context, exec platform.Executor, plat platform.Platform, defs map[string]*phpruntime.Definition, add addValidationCheck) {
	const name = "php runtime binaries"
	def := defs["php"]
	if def == nil || len(def.Versions) == 0 {
		add(name, ValidationStatusSkip, "no php runtime definitions loaded")
		return
	}
	var missing, unoffered []string
	expected := 0
	for i := range def.Versions {
		version := &def.Versions[i]
		if len(version.Packages) > 0 {
			pkgs, supported := version.PackagesForPlatform(plat.String(), plat.ID())
			if !supported {
				unoffered = append(unoffered, version.ID)
				continue
			}
			available, err := platform.AvailablePackages(ctx, exec, plat.ID(), pkgs)
			if err != nil {
				add(name, ValidationStatusFail, fmt.Sprintf("query php %s packages: %v", version.ID, err))
				return
			}
			if len(available) < len(pkgs) {
				unoffered = append(unoffered, version.ID)
				continue
			}
		}
		expected++
		binary := strings.TrimSpace(version.BinaryForPlatform(def.Name, plat.ID()))
		if binary == "" {
			missing = append(missing, version.ID+": empty binary")
			continue
		}
		res, err := exec.Run(ctx, "test", "-x", binary)
		if err != nil {
			missing = append(missing, version.ID+": "+err.Error())
			continue
		}
		if res.ExitCode != 0 {
			missing = append(missing, version.ID+": "+binary)
		}
	}
	note := ""
	if len(unoffered) > 0 {
		note = "; not offered on " + plat.String() + ": " + strings.Join(unoffered, ", ")
	}
	switch {
	case len(missing) > 0:
		add(name, ValidationStatusFail, "missing executable runtimes: "+strings.Join(missing, ", ")+note)
	case expected == 0:
		add(name, ValidationStatusFail, "no php runtime version is installable"+note)
	default:
		add(name, ValidationStatusPass, fmt.Sprintf("%d php runtime binaries executable%s", expected, note))
	}
}

func validateAgentPackageAvailability(ctx context.Context, exec platform.Executor, plat platform.Platform, add addValidationCheck) {
	switch plat.ID() {
	case "debian":
		res, err := exec.Run(ctx, "apt-cache", "policy", "phpanel-agent")
		if err != nil {
			add("agent package availability", ValidationStatusFail, "apt-cache policy failed: "+err.Error())
			return
		}
		if res.ExitCode != 0 || strings.Contains(res.Stdout, "Candidate: (none)") || !strings.Contains(res.Stdout, "Candidate:") {
			add("agent package availability", ValidationStatusFail, strings.TrimSpace(res.Stdout+res.Stderr))
			return
		}
	case "rhel":
		res, err := exec.Run(ctx, "dnf", "repoquery", "phpanel-agent")
		if err != nil {
			add("agent package availability", ValidationStatusFail, "dnf repoquery failed: "+err.Error())
			return
		}
		if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
			add("agent package availability", ValidationStatusFail, strings.TrimSpace(res.Stdout+res.Stderr))
			return
		}
	default:
		add("agent package availability", ValidationStatusFail, "unsupported platform family "+plat.ID())
		return
	}
	add("agent package availability", ValidationStatusPass, "phpanel-agent package visible to package manager")
}

func missingPackages(ctx context.Context, exec platform.Executor, platformID string, pkgs []string) ([]string, error) {
	switch platformID {
	case "debian":
		args := append([]string{"-W", "-f=${db:Status-Abbrev} ${Package}\n"}, pkgs...)
		res, err := exec.Run(ctx, "dpkg-query", args...)
		if err != nil {
			return nil, fmt.Errorf("dpkg-query: %w", err)
		}
		installed := make(map[string]bool)
		for _, line := range strings.Split(res.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasPrefix(fields[0], "ii") {
				installed[fields[1]] = true
			}
		}
		var missing []string
		for _, pkg := range pkgs {
			if !installed[pkg] {
				missing = append(missing, pkg)
			}
		}
		return missing, nil
	case "rhel":
		var missing []string
		for _, pkg := range pkgs {
			res, err := exec.Run(ctx, "rpm", "-q", pkg)
			if err != nil {
				return nil, fmt.Errorf("rpm -q %s: %w", pkg, err)
			}
			if res.ExitCode != 0 {
				missing = append(missing, pkg)
			}
		}
		return missing, nil
	default:
		return nil, fmt.Errorf("unsupported platform family %s", platformID)
	}
}

func systemctlOK(ctx context.Context, exec platform.Executor, action, service string) error {
	res, err := exec.Run(ctx, "systemctl", action, service)
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %w", action, service, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("systemctl %s %s: exit %d: %s", action, service, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func requiredNsjailProfiles(defs map[string]*phpruntime.Definition) []string {
	seen := make(map[string]bool)
	for _, def := range defs {
		if def == nil {
			continue
		}
		for _, version := range def.Versions {
			profile := strings.TrimSpace(version.NsjailProfile)
			if profile != "" {
				seen[profile] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for profile := range seen {
		out = append(out, profile)
	}
	sort.Strings(out)
	return out
}

func nonEmptyRootedFile(root, path string) error {
	body, err := readRootedFile(root, path)
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return fmt.Errorf("%s is empty", path)
	}
	return nil
}

func readRootedFile(root, path string) ([]byte, error) {
	body, err := os.ReadFile(rootedPath(root, path)) // #nosec G304 -- validator reads fixed agent-managed paths, optionally redirected under a test root
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return body, nil
}

func rootedPath(root, path string) string {
	if root == "" {
		return path
	}
	clean := filepath.Clean(path)
	clean = strings.TrimPrefix(clean, string(filepath.Separator))
	return filepath.Join(root, clean)
}
