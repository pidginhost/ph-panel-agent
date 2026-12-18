package nginx

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// defaultSuspendedDir is the base directory under which per-domain
// suspended placeholder pages are written (docroot = <dir>/<domain>).
// Kept out of the nginx config tree so a suspended page is never mistaken
// for a vhost include. Overridable via WithSuspendedDir (used by tests).
const defaultSuspendedDir = "/etc/phpanel/suspended"

type Provisioner struct {
	configDir    string
	socketDir    string
	certDir      string
	suspendedDir string
	logrotateDir string
	modsecDir    string
	domlogsDir   string
	pageCacheDir string
	// staticDir holds the rules file of each static site; staticACMEBase
	// the challenge directory of each static domain (see solver).
	sharedRequestZone bool
	staticDir         string
	staticACMEBase    string
	static            staticState
	activations       staticQueue
	platform          platform.Platform // nil in tests = skip validate/reload
	reloadPending     bool
	// Tests that assign a directory to their unprivileged process's group
	// substitute its ID floor, as in the system provisioner.
	checkIDs func(uid, gid int) error
}

// configMutationMu serializes every in-process writer of nginx vhosts and
// their supporting WAF files. The SSL provisioner uses LockConfigMutation too:
// both provisioners target the same global nginx namespace and may be entered
// concurrently by SyncState, ApplyChange, and background reconciliation.
var configMutationMu sync.Mutex

// LockConfigMutation acquires the process-wide nginx configuration mutation
// lock and returns its unlock function. Callers must invoke the returned
// function exactly once, normally via defer.
func LockConfigMutation() func() {
	configMutationMu.Lock()
	return configMutationMu.Unlock
}

func NewProvisioner(configDir, socketDir, certDir string, plat platform.Platform) *Provisioner {
	return &Provisioner{
		configDir: configDir, socketDir: socketDir, certDir: certDir,
		suspendedDir: defaultSuspendedDir, logrotateDir: defaultLogrotateDir,
		modsecDir: DefaultModsecDir, domlogsDir: domlogs.DefaultBaseDir,
		pageCacheDir: DefaultPageCacheDir,
		staticDir:    DefaultStaticDir, staticACMEBase: solver.StaticWebrootBase,
		static:   newStaticState(),
		platform: plat,
		checkIDs: platform.CheckTenantIDs,
		// Disk config can already be newer than nginx after an agent restart
		// following a failed reload. One startup reload closes that gap.
		reloadPending: true,
	}
}

// WithModsecDir overrides the ModSecurity config tree (default
// DefaultModsecDir). Tests point this at a temp dir.
func (p *Provisioner) WithModsecDir(dir string) *Provisioner {
	if strings.TrimSpace(dir) != "" {
		p.modsecDir = dir
	}
	return p
}

// WithSuspendedDir overrides the base directory for suspended placeholder
// pages (default /etc/phpanel/suspended). Returns the receiver for
// chaining. Tests point this at a temp dir so the rendered page and its
// docroot land somewhere writable.
func (p *Provisioner) WithSuspendedDir(dir string) *Provisioner {
	if strings.TrimSpace(dir) != "" {
		p.suspendedDir = dir
	}
	return p
}

// WithDomlogsDir overrides the root-owned base under which nginx writes
// each tenant's access, error, and bandwidth logs (default
// domlogs.DefaultBaseDir). Tests point this at a temp dir.
func (p *Provisioner) WithDomlogsDir(dir string) *Provisioner {
	if strings.TrimSpace(dir) != "" {
		p.domlogsDir = dir
	}
	return p
}

func (p *Provisioner) Name() string { return "web" }

// vhostDirs returns the trees this provisioner renders tenant vhosts with.
func (p *Provisioner) vhostDirs() VHostDirs {
	return VHostDirs{
		ConfigDir:         p.configDir,
		SocketDir:         p.socketDir,
		CertDir:           p.certDir,
		ModsecDir:         p.modsecDir,
		DomlogsDir:        p.domlogsDir,
		StaticDir:         p.staticDir,
		SharedRequestZone: p.sharedRequestZone,
	}
}

// ManagesOwnTLS returns false — nginx does not manage its own certificates.
func (p *Provisioner) ManagesOwnTLS() bool { return false }

func (p *Provisioner) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	// A live version is read by a worker running as the tenant, which must
	// never hold up the node-wide lock.
	reads := p.readStaticReleases(ctx, tenant)
	unlock := LockConfigMutation()
	defer unlock()
	defer p.releaseStaticReads(reads)

	if err := validateLogrotateTenant(tenant); err != nil {
		return nil, err
	}
	// Reject invalid site controls before changing files active workers
	// still use. Reuse the renderer so preflight and publication agree.
	if err := validateTenantVHosts(tenant, p.vhostDirs()); err != nil {
		return nil, err
	}
	if err := p.preflightWAF(tenant); err != nil {
		return nil, err
	}

	// Every rendered vhost points access_log/error_log at this dir, so
	// nginx would refuse to reload without it. Fail closed.
	logDir, err := p.ensureTenantLogDir(ctx, tenant)
	if err != nil {
		return nil, err
	}

	// Add the web-server user (www-data on Debian, nginx on RHEL) to
	// the tenant group so it can traverse the home dir (chmod 0750)
	// and the tenant socket dir (chmod 0750) and connect to the
	// per-tenant php-fpm socket (chmod 0660, listen.group = tenant).
	// usermod -aG is idempotent, so re-running is safe. Skipped when
	// platform is nil (test path). Without the membership nginx serves
	// only 502/404 for the tenant, so a failure here fails the
	// provision instead of reporting success.
	if err := p.ensureWebServerTenantGroup(ctx, tenant.Username); err != nil {
		return nil, err
	}
	if err := p.writeTenantLogrotateConfig(tenant); err != nil {
		return nil, err
	}

	// nginx -t refusing the rules of a live version must not fail the
	// pass: staticRecovery checks it again with them held back.
	recovery := &staticRecovery{p: p, tenant: tenant.Username}
	pass, err := recovery.writeAndCheck(ctx, tenant, reads, logDir)
	if err != nil {
		return pass.result, err
	}
	if p.reloadPending {
		if p.platform != nil {
			if err := ReloadNode(ctx, p.platform); err != nil {
				recovery.failed()
				return pass.result, fmt.Errorf("nginx reload: %w", err)
			}
		}
		p.reloadPending = false
		p.NginxReloaded()
	}
	p.staticRulesAccepted(tenant.Username, pass.current)
	result := pass.result

	// nginx no longer loads a zone for a cache that was turned off.
	if !provisioner.TenantPageCache(tenant) {
		if err := p.removeTenantPageCache(tenant.Username); err != nil {
			return result, err
		}
	}

	// Remove stale htpasswd and error page files only once nginx validated
	// the vhosts that stopped naming them: a reverted vhost still does.
	// Challenge directories follow the same rule.
	if err := p.removeStaticACMEDirs(notStaticDomains(tenant)); err != nil {
		return result, err
	}
	if err := p.cleanupProtectedDirectoryFiles(tenant, pass.authFiles); err != nil {
		return result, err
	}
	if err := p.cleanupErrorPageFiles(tenant, pass.errorPageDirs); err != nil {
		return result, err
	}

	// Keep compatibility socket links: reload only signals nginx, and old
	// workers can still dispatch through their previous backend paths. The
	// runtime provisioner owns the aliases and removes them at pool teardown.

	p.forgetStaticDomains(tenant.Username)
	return result, nil
}

// vhostPass is one attempt at writing and loading a tenant's vhosts.
type vhostPass struct {
	result        *provisioner.Result
	authFiles     map[string]struct{}
	errorPageDirs map[string][]errorPageData
	// fromLive and current are what writeStaticRules returned.
	fromLive, current []string
	// checked is set when nginx -t ran; checkErr is its failure, after
	// which the change is reverted when nginx refused it.
	checked  bool
	checkErr error
}

// writeVHosts writes the tenant's nginx config in one change and checks it
// with nginx -t; the reload is the caller's. A failed check is the pass's
// checkErr, not its error. A pass that stopped before its check has no
// result.
func (p *Provisioner) writeVHosts(ctx context.Context, tenant *provisioner.TenantInfo, reads map[string]staticRead, logDir string) (pass *vhostPass, retErr error) {
	change, pendingBefore := p.newChange(), p.reloadPending
	var fromLive []string
	// A pass that stops before its check leaves the vhosts it wrote, but no
	// rules nginx has not accepted.
	defer func() {
		if err := change.abandon(); err != nil {
			retErr = errors.Join(retErr, err)
		}
		if pass == nil {
			pass = &vhostPass{fromLive: fromLive}
		}
	}()
	result := &provisioner.Result{}
	sharedConfigChanged, err := EnsureSharedHTTPConfig(change, p.configDir, p.sharedRequestZone)
	if err != nil {
		return nil, fmt.Errorf("ensure shared nginx config: %w", err)
	}
	p.markReloadPending(sharedConfigChanged)
	var tenantZoneChanged bool
	if !p.sharedRequestZone {
		tenantZoneChanged, err = WriteTenantZoneConfig(change, p.configDir, tenant)
	} else {
		tenantZoneChanged, err = RemoveTenantZoneConfig(change, p.configDir, tenant.Username)
	}
	if err != nil {
		return nil, fmt.Errorf("write tenant zone config: %w", err)
	}
	p.markReloadPending(tenantZoneChanged)
	// Publish a zone before its first reference. Keep an existing zone
	// until the last reference is gone, even on a partial write.
	cacheEnabled := provisioner.TenantPageCache(tenant)
	supportingConfigChanged := sharedConfigChanged || tenantZoneChanged
	if cacheEnabled {
		changed, err := p.writeTenantPageCacheConfig(change, tenant)
		if err != nil {
			return nil, err
		}
		p.markReloadPending(changed)
		supportingConfigChanged = supportingConfigChanged || changed
	}

	formerSites, err := p.removeDroppedVHosts(change, tenant, result)
	if err != nil {
		return nil, err
	}
	// A static vhost on disk without its rules file fails nginx -t for the
	// whole node: every rules file goes in before the vhosts of the pass.
	fromLive, current, err := p.writeStaticRules(change, tenant, reads, result)
	if err != nil {
		return nil, err
	}

	authFiles := make(map[string]struct{})
	errorPageDirs := make(map[string][]errorPageData)

	// Write/update vhosts for current domains
	for _, domain := range tenant.Domains {
		certChanged, err := p.prepareCertificateConfig(change, domain.Name, domain.SSLEnabled)
		if err != nil {
			return nil, err
		}
		protected, err := p.writeProtectedDirectoryFiles(ctx, tenant, domain)
		if err != nil {
			return nil, err
		}
		for _, item := range protected {
			authFiles[item.UserFile] = struct{}{}
		}
		errorDir, errorPages, err := p.writeErrorPageFiles(tenant, domain)
		if err != nil {
			return nil, err
		}
		if len(errorPages) > 0 {
			errorPageDirs[errorDir] = errorPages
		}
		// The SSL provisioner rewrites TLS vhosts through the same renderer,
		// so both write identical bytes for a converged domain.
		vhost, err := RenderVHostWithDirs(tenant, domain, p.vhostDirs())
		if err != nil {
			return nil, fmt.Errorf("render vhost %s: %w", domain.Name, err)
		}

		wafMode, err := provisioner.NormalizeWAFMode(domain.WAFMode)
		if err != nil {
			return nil, fmt.Errorf("vhost %s: %w", domain.Name, err)
		}
		// Install enabled rules before the vhost that references them. For off,
		// keep the old rules until after the reference has been removed.
		domainChanged := false
		if wafMode != provisioner.WAFModeOff {
			wafChanged, err := p.writeWAFRulesFile(change, domain.Name, wafMode)
			if err != nil {
				return nil, err
			}
			domainChanged = wafChanged
			p.markReloadPending(wafChanged)
		}
		// The vhost may stop including a site's rules, by leaving static
		// or by moving to another site.
		if err := p.collectIncludedStaticSite(domain.Name, formerSites); err != nil {
			return nil, err
		}
		confPath := filepath.Join(p.configDir, domain.Name+".conf")
		vhostChanged, err := change.Write(confPath, []byte(vhost), 0644)
		if err != nil {
			return nil, fmt.Errorf("write vhost %s: %w", confPath, err)
		}
		p.noteDomainVHost(change, tenant, domain, vhostChanged)
		p.markReloadPending(vhostChanged)
		if wafMode == provisioner.WAFModeOff {
			wafRemoved, err := p.removeWAFRulesFile(change, domain.Name)
			if err != nil {
				return nil, err
			}
			domainChanged = wafRemoved
			p.markReloadPending(wafRemoved)
		}
		// Unchanged vhosts and includes must not report drift on every pass.
		domainChanged = domainChanged || vhostChanged || certChanged
		if domainChanged {
			result.Changed++
			result.Messages = append(result.Messages, "vhost reconciled: "+domain.Name)
		}
	}

	// Write/update vhosts for subdomains. Coerced into DomainInfo so
	// the template and certificate-lookup paths are shared; subdomain
	// is semantically a vhost with FQDN + document root + optional
	// SSL, which is exactly DomainInfo's contract.
	for _, sub := range tenant.Subdomains {
		certChanged, err := p.prepareCertificateConfig(change, sub.Name, sub.SSLEnabled)
		if err != nil {
			return nil, err
		}
		vhost, err := renderSubdomainVHost(tenant, sub, p.socketDir, p.certDir, p.modsecDir, p.domlogsDir)
		if err != nil {
			return nil, fmt.Errorf("render subdomain vhost %s: %w", sub.Name, err)
		}
		subWAFMode, err := provisioner.SubdomainWAFMode(tenant, sub.Name)
		if err != nil {
			return nil, fmt.Errorf("subdomain vhost %s: %w", sub.Name, err)
		}
		subdomainChanged := false
		if subWAFMode != provisioner.WAFModeOff {
			wafChanged, err := p.writeWAFRulesFile(change, sub.Name, subWAFMode)
			if err != nil {
				return nil, err
			}
			subdomainChanged = wafChanged
			p.markReloadPending(wafChanged)
		}
		if err := p.collectIncludedStaticSite(sub.Name, formerSites); err != nil {
			return nil, err
		}
		confPath := filepath.Join(p.configDir, sub.Name+".conf")
		subChanged, err := change.Write(confPath, []byte(vhost), 0644)
		if err != nil {
			return nil, fmt.Errorf("write subdomain vhost %s: %w", confPath, err)
		}
		p.noteStaticVHost(change, tenant.Username, sub.Name, "", false, subChanged)
		p.markReloadPending(subChanged)
		if subWAFMode == provisioner.WAFModeOff {
			wafRemoved, err := p.removeWAFRulesFile(change, sub.Name)
			if err != nil {
				return nil, err
			}
			subdomainChanged = wafRemoved
			p.markReloadPending(wafRemoved)
		}
		subdomainChanged = subdomainChanged || subChanged || certChanged
		if subdomainChanged {
			result.Changed++
			result.Messages = append(result.Messages, "vhost reconciled: "+sub.Name)
		}
	}
	// Only now does no vhost of the pass include the rules of a site the
	// tenant stopped serving.
	if err := p.removeUnusedStaticRules(change, tenant.Username, formerSites, staticInUse(tenant), result); err != nil {
		return nil, err
	}
	if !cacheEnabled {
		removed, err := p.removePageCacheConfig(change, tenant.Username)
		if err != nil {
			return nil, err
		}
		supportingConfigChanged = supportingConfigChanged || removed
	}
	if supportingConfigChanged && result.Changed == 0 {
		result.Changed++
		result.Messages = append(result.Messages, "supporting nginx config reconciled")
	}

	pass = &vhostPass{result: result, authFiles: authFiles, errorPageDirs: errorPageDirs, fromLive: fromLive, current: current}
	if err := p.applyRHELSELinuxContexts(ctx, tenant, logDir); err != nil {
		return pass, err
	}

	if p.reloadPending {
		pass.checked = true
		pass.checkErr = p.validate(ctx, change, pendingBefore)
	}
	return pass, nil
}

// removeDroppedVHosts removes, in change, the vhosts and WAF rules of the
// domains and subdomains the tenant dropped. Subdomains live in the same
// per-vhost .conf namespace as domains (keyed by fully-qualified name), so
// the cleanup path is symmetric. It returns the static sites whose rules the
// removed vhosts included.
func (p *Provisioner) removeDroppedVHosts(change *ConfigChange, tenant *provisioner.TenantInfo, result *provisioner.Result) (map[string]bool, error) {
	sites := map[string]bool{}
	for _, removed := range []struct {
		kind  string
		names []string
	}{
		{kind: "domain", names: domainNames(tenant.RemovedDomains)},
		{kind: "subdomain", names: subdomainNames(tenant.RemovedSubdomains)},
	} {
		for _, name := range removed.names {
			if err := p.collectIncludedStaticSite(name, sites); err != nil {
				return nil, err
			}
			confPath := filepath.Join(p.configDir, name+".conf")
			vhostRemoved, err := change.Remove(confPath)
			if err != nil {
				return nil, fmt.Errorf("remove stale %s vhost %s: %w", removed.kind, confPath, err)
			}
			p.noteStaticVHost(change, tenant.Username, name, "", false, vhostRemoved)
			p.noteAccountVHost(change, name, accountVHost{}, vhostRemoved)
			p.markReloadPending(vhostRemoved)
			wafRemoved, err := p.removeWAFRulesFile(change, name)
			if err != nil {
				return nil, err
			}
			if vhostRemoved || wafRemoved {
				result.Changed++
				result.Messages = append(result.Messages, "vhost removed ("+removed.kind+" dropped): "+name)
				p.markReloadPending(wafRemoved)
			}
		}
	}
	return sites, nil
}

// ensureTenantLogDir prepares the root-owned per-tenant directory nginx
// writes the tenant's logs into. nginx's master opens those files as root,
// so they never live under the tenant-writable home.
func (p *Provisioner) ensureTenantLogDir(ctx context.Context, tenant *provisioner.TenantInfo) (string, error) {
	gid, err := p.tenantGroupID(ctx, tenant)
	if err != nil {
		return "", err
	}
	dir, err := domlogs.EnsureTenantDir(p.domlogsDir, tenant.Username, gid)
	if err != nil {
		return "", fmt.Errorf("prepare tenant log dir: %w", err)
	}
	return dir, nil
}

// tenantGroupID validates both IDs before returning the tenant's primary
// group. A web-only pass has no system stage to enforce the floor, and the
// logrotate policy drops to this account. Without a platform (development),
// the supplied group is retained or -1 leaves it unchanged.
func (p *Provisioner) tenantGroupID(ctx context.Context, tenant *provisioner.TenantInfo) (int, error) {
	if p.platform == nil {
		if tenant.GID > 0 {
			return tenant.GID, nil
		}
		return -1, nil
	}
	uid, gid := tenant.UID, tenant.GID
	if uid <= 0 || gid <= 0 {
		var err error
		uid, gid, err = p.platform.LookupUserIDs(ctx, tenant.Username)
		if err != nil {
			return 0, fmt.Errorf("%w: resolve tenant account for web: %w", platform.ErrUnsafeTenantIdentity, err)
		}
	}
	if err := p.checkIDs(uid, gid); err != nil {
		return 0, fmt.Errorf("tenant %s web identity: %w", tenant.Username, err)
	}
	return gid, nil
}

func (p *Provisioner) ensureWebServerTenantGroup(ctx context.Context, username string) error {
	if p.platform == nil {
		return nil
	}
	webUser := p.platform.WebServerUser()
	if err := p.platform.AddUserToGroup(ctx, webUser, username); err != nil {
		return fmt.Errorf("add web-server user %s to tenant group %s: %w", webUser, username, err)
	}
	return nil
}

// pinnedDirOperand names, inside the child, the directory passed as its
// descriptor 3. /proc/self/fd/3 jumps to that open directory without looking
// its path up again, and the trailing "." makes the final component a real
// directory, so chcon -P walks it instead of stopping at a link.
const pinnedDirOperand = "/proc/self/fd/3/."

// selinuxCommandOutput runs a labelling command; extra becomes the child's
// descriptors 3 and up.
var selinuxCommandOutput = func(ctx context.Context, extra []*os.File, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- test seam; the only caller runs the constant program chcon with fixed flags and agent-resolved paths
	cmd.ExtraFiles = extra
	return cmd.CombinedOutput()
}

// selinuxLabel is one tree the RHEL pass relabels.
type selinuxLabel struct {
	typ  string
	path string
	// dir is set for a tenant document root: the directory opened from the
	// tenant home without following links. chcon reaches it through this
	// descriptor, never through path.
	dir *os.File
}

// applyRHELSELinuxContexts relabels the tenant's log dir, document roots and
// error page dirs for nginx. The log and error page dirs are agent-owned and
// labelled by path. A document root is tenant-owned, and a root process that
// resolved its path could be steered anywhere by a link at any component, so
// every document root is opened from the tenant home one entry at a time
// without following links before any chcon runs. A link refuses the whole
// pass. chcon then gets the opened directory as its descriptor 3 and walks it
// physically (-P), labelling links themselves (-h).
func (p *Provisioner) applyRHELSELinuxContexts(ctx context.Context, tenant *provisioner.TenantInfo, logDir string) (retErr error) {
	if p.platform == nil || p.platform.ID() != "rhel" {
		return nil
	}
	var labels []selinuxLabel
	defer func() {
		for _, label := range labels {
			if label.dir != nil {
				retErr = errors.Join(retErr, label.dir.Close())
			}
		}
	}()
	roots := &documentRootOpener{homeDir: tenant.HomeDir}
	defer func() { retErr = errors.Join(retErr, roots.close()) }()

	addPath := func(typ, path string) error {
		if _, err := os.Stat(path); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("stat SELinux context path %s: %w", path, err)
		}
		labels = append(labels, selinuxLabel{typ: typ, path: path})
		return nil
	}
	addDocumentRoot := func(vhost, documentRoot string) error {
		docRoot, err := provisioner.ResolveDocumentRoot(tenant.HomeDir, documentRoot)
		if err != nil {
			return fmt.Errorf("SELinux context for %s: %w", vhost, err)
		}
		dir, err := roots.open(docRoot)
		if err != nil {
			return fmt.Errorf("SELinux context for %s: %w", vhost, err)
		}
		if dir != nil {
			labels = append(labels, selinuxLabel{typ: "httpd_sys_content_t", path: docRoot, dir: dir})
		}
		return nil
	}

	if err := addPath("httpd_log_t", logDir); err != nil {
		return err
	}
	for _, domain := range tenant.Domains {
		if err := addDocumentRoot(domain.Name, domain.DocumentRoot); err != nil {
			return err
		}
		if domain.StaticSite != nil || hasRenderableErrorPage(domain.ErrorPages) {
			errorPageDir, err := p.errorPageDir(tenant, domain.Name)
			if err != nil {
				return err
			}
			if err := addPath("httpd_sys_content_t", errorPageDir); err != nil {
				return err
			}
		}
	}
	for _, sub := range tenant.Subdomains {
		if err := addDocumentRoot(sub.Name, sub.DocumentRoot); err != nil {
			return err
		}
	}

	for _, label := range labels {
		operand, extra := label.path, []*os.File(nil)
		if label.dir != nil {
			operand, extra = pinnedDirOperand, []*os.File{label.dir}
		}
		out, err := selinuxCommandOutput(ctx, extra, "chcon", "-h", "-R", "-P", "-t", label.typ, operand)
		if err != nil {
			return fmt.Errorf("chcon %s %s: %w (%s)", label.typ, label.path, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// documentRootOpener opens tenant document roots below one tenant home,
// opening the home itself once, on first use.
type documentRootOpener struct {
	homeDir string
	home    *tenantfs.Dir
	// missing records that the home does not exist, so no document root
	// below it does either.
	missing bool
}

// open returns a descriptor for docRoot, a path ResolveDocumentRoot returned
// for this home, reached from the home one entry at a time without following
// links. A link at any component fails with tenantfs.ErrSymlink. A document
// root that does not exist yet returns a nil file and no error.
func (o *documentRootOpener) open(docRoot string) (*os.File, error) {
	if o.home == nil && !o.missing {
		home, err := tenantfs.OpenRoot(filepath.Clean(o.homeDir))
		if errors.Is(err, fs.ErrNotExist) {
			o.missing = true
		} else if err != nil {
			return nil, fmt.Errorf("open tenant home: %w", err)
		}
		o.home = home
	}
	if o.missing {
		return nil, nil
	}
	rel, err := filepath.Rel(o.home.Path(), docRoot)
	if err != nil {
		return nil, fmt.Errorf("document root %s: %w", docRoot, err)
	}
	names, err := tenantfs.SplitPath(rel)
	if err != nil {
		return nil, fmt.Errorf("document root %s: %w", docRoot, err)
	}
	if len(names) == 0 {
		// ResolveDocumentRoot never returns the home itself; relabelling
		// the whole home recursively is never intended.
		return nil, fmt.Errorf("%w: document root %s is the tenant home", provisioner.ErrUnsafeDocumentRoot, docRoot)
	}
	dir, err := o.home.OpenPath(names...)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open document root %s: %w", docRoot, err)
	}
	file, fileErr := dir.File()
	if err := errors.Join(fileErr, dir.Close()); err != nil {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
		return nil, fmt.Errorf("open document root %s: %w", docRoot, err)
	}
	return file, nil
}

func (o *documentRootOpener) close() error {
	if o.home == nil {
		return nil
	}
	return o.home.Close()
}

func (p *Provisioner) Deprovision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	unlock := LockConfigMutation()
	defer unlock()
	change, pendingBefore := p.newChange(), p.reloadPending

	if err := validateTeardownTenant(tenant); err != nil {
		return nil, err
	}
	if err := validateTenantWAFDomainNames(tenant); err != nil {
		return nil, err
	}
	result := &provisioner.Result{}
	// Every static site of the tenant loses its rules once its vhosts are
	// gone, including one only a vhost from before a restart still names.
	staticSites := map[string]bool{}
	for _, want := range staticWants(tenant) {
		staticSites[want.site] = true
	}

	for _, domain := range tenant.Domains {
		if err := p.collectIncludedStaticSite(domain.Name, staticSites); err != nil {
			return nil, err
		}
		confPath := filepath.Join(p.configDir, domain.Name+".conf")
		vhostRemoved, err := change.Remove(confPath)
		if err != nil {
			return nil, fmt.Errorf("remove vhost %s: %w", confPath, err)
		}
		p.noteStaticVHost(change, tenant.Username, domain.Name, "", false, vhostRemoved)
		p.noteAccountVHost(change, domain.Name, accountVHost{}, vhostRemoved)
		p.markReloadPending(vhostRemoved)
		wafRemoved, err := p.removeWAFRulesFile(change, domain.Name)
		if err != nil {
			return nil, err
		}
		if vhostRemoved || wafRemoved {
			result.Changed++
			result.Messages = append(result.Messages, "vhost removed: "+domain.Name)
			p.markReloadPending(wafRemoved)
		}
	}
	for _, sub := range tenant.Subdomains {
		if err := p.collectIncludedStaticSite(sub.Name, staticSites); err != nil {
			return nil, err
		}
		confPath := filepath.Join(p.configDir, sub.Name+".conf")
		vhostRemoved, err := change.Remove(confPath)
		if err != nil {
			return nil, fmt.Errorf("remove subdomain vhost %s: %w", confPath, err)
		}
		p.noteStaticVHost(change, tenant.Username, sub.Name, "", false, vhostRemoved)
		p.markReloadPending(vhostRemoved)
		wafRemoved, err := p.removeWAFRulesFile(change, sub.Name)
		if err != nil {
			return nil, err
		}
		if vhostRemoved || wafRemoved {
			result.Changed++
			result.Messages = append(result.Messages, "vhost removed: "+sub.Name)
			p.markReloadPending(wafRemoved)
		}
	}

	if err := p.removeUnusedStaticRules(change, tenant.Username, staticSites, nil, result); err != nil {
		return nil, err
	}

	tenantZoneRemoved, err := RemoveTenantZoneConfig(change, p.configDir, tenant.Username)
	if err != nil {
		return nil, err
	}
	pageCacheRemoved, err := p.removePageCacheConfig(change, tenant.Username)
	if err != nil {
		return nil, err
	}
	if tenantZoneRemoved || pageCacheRemoved {
		p.markReloadPending(true)
		if result.Changed == 0 {
			result.Changed++
			result.Messages = append(result.Messages, "tenant nginx config removed")
		}
	}
	if p.reloadPending {
		// A failed reload means nginx may keep serving the removed
		// vhosts from its in-memory config; surface it so the retry
		// re-runs the reload instead of reporting a clean delete.
		if err := p.validateAndReload(ctx, change, pendingBefore); err != nil {
			return result, fmt.Errorf("nginx reload after deprovision: %w", err)
		}
		p.reloadPending = false
		p.NginxReloaded()
	}

	// A rejected removal can restore vhosts that still write tenant logs.
	if err := p.removeTenantLogrotateConfig(tenant.Username); err != nil {
		return result, err
	}
	if err := p.cleanupProtectedDirectoryFiles(tenant, map[string]struct{}{}); err != nil {
		return result, err
	}
	if err := p.cleanupErrorPageFiles(tenant, nil); err != nil {
		return result, err
	}

	if err := p.removeTenantPageCache(tenant.Username); err != nil {
		return result, err
	}

	// Drop the tenant's logs only once nginx no longer loads a vhost that
	// writes them; a failed reload above leaves them for the retry.
	if err := domlogs.RemoveTenantDir(p.domlogsDir, tenant.Username); err != nil {
		return result, fmt.Errorf("remove tenant log dir: %w", err)
	}
	if err := p.removeStaticACMEDirs(append(domainNames(tenant.Domains), domainNames(tenant.RemovedDomains)...)); err != nil {
		return result, err
	}
	p.forgetStaticDomains(tenant.Username)

	return result, nil
}

func (p *Provisioner) markReloadPending(changed bool) {
	if changed {
		p.reloadPending = true
	}
}

func removeFileIfExists(path string) (bool, error) {
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Suspend replaces every tenant vhost with a maintenance vhost that
// serves a branded "account suspended" placeholder page under a 503
// status. The page is rendered once from tenant.Branding (nil → generic
// page) and written per domain to <suspendedDir>/<domain>/index.html; the
// vhost roots at that dir and uses the standard error_page pattern so the
// HTML body is returned WITH the 503 code:
//
//	location / { return 503; }         # every request errors 503
//	error_page 503 /index.html;        # intercept → internal redirect
//	location = /index.html { internal; } # servable only via that redirect
//
// nginx preserves the original 503 status while serving the intercepted
// file, so clients receive the branded page with HTTP 503. Resume() calls
// Provision(), which overwrites <domain>.conf with the live vhost, so the
// suspended root is never referenced by an active vhost.
func (p *Provisioner) Suspend(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	unlock := LockConfigMutation()
	defer unlock()
	change, pendingBefore := p.newChange(), p.reloadPending

	if err := validateTeardownTenant(tenant); err != nil {
		return nil, err
	}
	if err := validateTenantWAFDomainNames(tenant); err != nil {
		return nil, err
	}
	// Check every name before withdrawing or replacing any vhost.
	for _, domain := range tenant.Domains {
		if err := validateAliases(domain); err != nil {
			return nil, fmt.Errorf("suspend: %w", err)
		}
	}
	// A failed system suspension still withdraws the vhost, but it must
	// not grant access to an unverified account or rotate files in its home.
	// System.Suspend publishes IDs only after proving ownership and locking it.
	if platform.ValidateUsername(tenant.Username) == nil && platform.CheckTenantIDs(tenant.UID, tenant.GID) == nil {
		if err := p.ensureWebServerTenantGroup(ctx, tenant.Username); err != nil {
			return nil, err
		}
		if err := p.writeTenantLogrotateConfig(tenant); err != nil {
			return nil, err
		}
	} else if err := p.removeTenantLogrotateConfig(tenant.Username); err != nil {
		return nil, err
	}
	result := &provisioner.Result{}

	page, err := renderSuspendedPage(tenant.Branding)
	if err != nil {
		return nil, fmt.Errorf("render suspended page: %w", err)
	}

	// A domain dropped while the tenant is suspended, or in the change that
	// suspends it, is withdrawn here: no later pass sees that removal.
	staticSites, err := p.removeDroppedVHosts(change, tenant, result)
	if err != nil {
		return nil, err
	}
	// No suspended vhost includes rules: they go once the vhosts that did
	// are replaced, and Resume rebuilds them from the live version.
	for _, want := range staticWants(tenant) {
		staticSites[want.site] = true
	}

	// Suspended tenants also reconcile after an upgrade. Rewrite their
	// subdomain vhosts so none retain legacy tenant-writable log paths.
	domains := append([]provisioner.DomainInfo(nil), tenant.Domains...)
	for _, sub := range tenant.Subdomains {
		domains = append(domains, provisioner.DomainInfo{Name: sub.Name, SSLEnabled: sub.SSLEnabled})
	}

	// The suspended docroots are agent-owned, but they get the same symlink
	// guard as live vhosts so no tenant vhost the agent writes can serve a
	// link to a file with a different owner.
	symlinkCheckFrom := filepath.Clean(p.suspendedDir)
	for _, domain := range domains {
		docRoot := filepath.Join(p.suspendedDir, domain.Name)
		if err := os.MkdirAll(docRoot, 0755); err != nil { // #nosec G301 -- nginx worker must traverse+read the suspended docroot
			return nil, fmt.Errorf("create suspended docroot %s: %w", docRoot, err)
		}
		indexPath := filepath.Join(docRoot, "index.html")
		pageChanged, err := writeManagedFileAtomically(indexPath, page, 0o644)
		if err != nil {
			return nil, fmt.Errorf("write suspended page %s: %w", indexPath, err)
		}

		// Keep every alias on its owner's suspension page. Silently
		// dropping a name would send its requests to the default vhost.
		serverNames := strings.Join(append([]string{domain.Name}, domain.Aliases...), " ")
		serverIdentity := "server_name " + serverNames + ";"
		if p.sharedRequestZone {
			serverIdentity += "\n    set $ph_account " + tenant.Username + ";"
		}
		listens := accountListens(tenant, domain.Name)
		var suspended string
		certChanged := false
		if domain.SSLEnabled && hasCertificate(p.certDir, domain.Name) {
			certChanged, err = p.prepareCertificateConfig(change, domain.Name, true)
			if err != nil {
				return nil, err
			}
			certificates, err := certificateDirectives(p.certDir, domain.Name)
			if err != nil {
				return nil, fmt.Errorf("render suspended certificates for %s: %w", domain.Name, err)
			}
			// SSL domain with cert — serve the branded 503 on both HTTP and HTTPS
			suspended = fmt.Sprintf(`# Suspended by phpanel-agent
server {
%[6]s
    %[1]s
    root %[2]s;
    disable_symlinks if_not_owner from=%[3]s;
    error_page 503 /index.html;
    location = /index.html { internal; }
    location / { return 503; }
}
server {
%[5]s
    %[1]s
    %[4]s
    root %[2]s;
    disable_symlinks if_not_owner from=%[3]s;
    error_page 503 /index.html;
    location = /index.html { internal; }
    location / { return 503; }
}
`, serverIdentity, docRoot, symlinkCheckFrom, certificates,
				TLSListen(legacyHTTP2.Load(), listens.TLS...), httpListen(listens.HTTP))
		} else {
			suspended = fmt.Sprintf(`# Suspended by phpanel-agent
server {
%[4]s
    %[1]s
    root %[2]s;
    disable_symlinks if_not_owner from=%[3]s;
    error_page 503 /index.html;
    location = /index.html { internal; }
    location / { return 503; }
}
`, serverIdentity, docRoot, symlinkCheckFrom, httpListen(listens.HTTP))
		}
		if err := p.collectIncludedStaticSite(domain.Name, staticSites); err != nil {
			return nil, err
		}
		confPath := filepath.Join(p.configDir, domain.Name+".conf")
		suspendChanged, err := change.Write(confPath, []byte(suspended), 0644)
		if err != nil {
			return nil, fmt.Errorf("write suspended vhost %s: %w", confPath, err)
		}
		p.noteStaticVHost(change, tenant.Username, domain.Name, "", false, suspendChanged)
		p.noteAccountVHost(change, domain.Name, accountVHost{id: tenant.ID, suspended: true}, suspendChanged)
		p.markReloadPending(suspendChanged)
		if pageChanged || suspendChanged || certChanged {
			result.Changed++
		}
	}

	if err := p.removeUnusedStaticRules(change, tenant.Username, staticSites, nil, result); err != nil {
		return nil, err
	}

	removed, err := p.removePageCacheConfig(change, tenant.Username)
	if err != nil {
		return nil, err
	}
	if removed && result.Changed == 0 {
		result.Changed++
	}
	if p.reloadPending {
		if err := p.validateAndReload(ctx, change, pendingBefore); err != nil {
			return result, err
		}
		p.reloadPending = false
		p.NginxReloaded()
	}
	if err := p.removeTenantPageCache(tenant.Username); err != nil {
		return result, err
	}
	if err := p.removeStaticACMEDirs(domainNames(tenant.RemovedDomains)); err != nil {
		return result, err
	}
	p.forgetStaticDomains(tenant.Username)

	// Suspended vhosts no longer use authentication files. Keep them until
	// reload succeeds in case nginx still serves the active vhost.
	if err := p.cleanupProtectedDirectoryFiles(tenant, nil); err != nil {
		return result, err
	}
	return result, nil
}

// Preparation follows input preflight so invalid tenants cannot change the
// certificate layout while their vhosts are being checked for renderability.
func (p *Provisioner) prepareCertificateConfig(change *ConfigChange, domain string, enabled bool) (bool, error) {
	if !enabled || !hasCertificate(p.certDir, domain) {
		return false, nil
	}
	swap, err := provisioner.PrepareCertPairConfig(filepath.Join(p.certDir, domain))
	if swap != nil {
		change.Record(swap.Undo, swap.Redo)
		p.markReloadPending(true)
	}
	if err != nil {
		return swap != nil, fmt.Errorf("prepare certificate config for %s: %w", domain, err)
	}
	return swap != nil, nil
}

func (p *Provisioner) Resume(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return p.Provision(ctx, tenant)
}

func (p *Provisioner) Validate(ctx context.Context) error {
	if _, err := os.Stat(p.configDir); err != nil {
		return fmt.Errorf("nginx config dir not accessible: %w", err)
	}
	return nil
}

// validate runs nginx -t over a pass's change. A reverted change put disk
// back to its state before the pass, and with it the pending reload.
func (p *Provisioner) validate(ctx context.Context, change *ConfigChange, pendingBefore bool) error {
	err := change.Validate(ctx, p.platform)
	if errors.Is(err, ErrConfigReverted) {
		p.reloadPending = pendingBefore
	}
	return err
}

func (p *Provisioner) validateAndReload(ctx context.Context, change *ConfigChange, pendingBefore bool) error {
	if err := p.validate(ctx, change, pendingBefore); err != nil {
		return err
	}
	if p.platform == nil {
		return nil
	}
	if err := ReloadNode(ctx, p.platform); err != nil {
		return fmt.Errorf("nginx reload: %w", err)
	}
	return nil
}
