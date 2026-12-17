package ssl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

type CertInfo struct {
	Domain   string
	CertPath string
	KeyPath  string
}

type Provisioner struct {
	certDir   string
	configDir string // nginx sites-enabled
	socketDir string
	platform  platform.Platform
	acme      *ACMEHelper // nil when ACME is not configured
	bundles   *acme.BundleStore
	certMu    *sync.Mutex
	reloadMu  sync.Mutex
	reloadDue bool
	modsecDir string
	// domlogsDir is the root-owned tree the web provisioner points tenant
	// logs at; TLS rewrites must render the same log paths.
	domlogsDir string
	// issueQueue receives tenants whose certificates a deferred apply left
	// pending; nil leaves them to the next periodic reconcile pass.
	issueQueue *provisioner.IssueQueue
	// static is the web provisioner's record of static sites; nil when
	// none is wired, as in tests of other domain kinds.
	static StaticSites
}

// StaticSites is the web provisioner's record of static sites. A TLS
// rewrite renders with its rules directory and reports the vhosts it writes
// and the reloads it does, so the web provisioner knows which rules files
// nginx -t must find and when nginx serves a site.
type StaticSites interface {
	StaticDir() string
	SharedRequestZone() bool
	// TLSVHostWritten runs in change once the domain's TLS vhost is
	// written, under the nginx config lock.
	TLSVHostWritten(change *nginx.ConfigChange, tenant *provisioner.TenantInfo, domain provisioner.DomainInfo, changed bool)
	// NginxReloaded runs after each reload, under the nginx config lock.
	NginxReloaded()
}

// SetStaticSites wires the web provisioner's record of static sites into
// TLS rewrites, the ACME helper's included.
func (p *Provisioner) SetStaticSites(s StaticSites) {
	p.static = s
	if p.acme != nil {
		p.acme.static = s
	}
}

// SetIssueQueue routes tenants with certificates pending after a deferred
// apply to background issuance.
func (p *Provisioner) SetIssueQueue(q *provisioner.IssueQueue) {
	p.issueQueue = q
}

// SetACMEHelper enables ACME certificate issuance on this provisioner.
func (p *Provisioner) SetACMEHelper(h *ACMEHelper) {
	p.acme = h
	if h != nil {
		// The provisioner owns nginx policy, so its WAF and tenant log roots
		// must also govern the helper's post-issuance vhost rewrites.
		// NewACMEHelper applies production defaults, which must not override
		// a provisioner configured with different agent-owned trees.
		h.cfg.ModsecDir = p.modsecDir
		h.cfg.DomlogsDir = p.domlogsDir
		if h.cfg.BundleStore != nil {
			p.bundles = h.cfg.BundleStore
		}
		p.certMu = h.cfg.CertMu
		h.static = p.static
	}
}

// SetBundleStore enables bundle cleanup even when certificate issuance is
// disabled. Existing metadata must not depend on an active ACME account to be
// removable during tenant teardown.
func (p *Provisioner) SetBundleStore(store *acme.BundleStore) {
	p.bundles = store
}

// HasACMEIssueFailures keeps cleanup scheduled after the last SSL domain leaves.
func (p *Provisioner) HasACMEIssueFailures(tenantID string) (bool, error) {
	if p.bundles == nil {
		return false, nil
	}
	failures, err := p.bundles.ListIssueFailuresByTenant(tenantID)
	return len(failures) > 0, err
}

func NewProvisioner(certDir, configDir, socketDir string, plat platform.Platform) *Provisioner {
	return &Provisioner{
		certDir: certDir, configDir: configDir, socketDir: socketDir,
		platform: plat, modsecDir: nginx.DefaultModsecDir,
		domlogsDir: domlogs.DefaultBaseDir,
	}
}

// WithModsecDir overrides the agent-owned ModSecurity tree. Production uses
// nginx.DefaultModsecDir; tests use a temporary directory.
func (p *Provisioner) WithModsecDir(dir string) *Provisioner {
	if strings.TrimSpace(dir) != "" {
		p.modsecDir = dir
		if p.acme != nil {
			p.acme.cfg.ModsecDir = dir
		}
	}
	return p
}

// WithDomlogsDir overrides the root-owned tenant log tree. Production uses
// domlogs.DefaultBaseDir; tests use the same temporary directory they give
// the web provisioner.
func (p *Provisioner) WithDomlogsDir(dir string) *Provisioner {
	if strings.TrimSpace(dir) != "" {
		p.domlogsDir = dir
		if p.acme != nil {
			p.acme.cfg.DomlogsDir = dir
		}
	}
	return p
}

func (p *Provisioner) Name() string { return "ssl" }

// vhostDirs returns the trees TLS vhost rewrites render with. They match the
// web provisioner's, so a rewrite reproduces the vhost the web pass wrote.
func (p *Provisioner) vhostDirs() nginx.VHostDirs {
	dirs := nginx.VHostDirs{
		ConfigDir:  p.configDir,
		SocketDir:  p.socketDir,
		CertDir:    p.certDir,
		ModsecDir:  p.modsecDir,
		DomlogsDir: p.domlogsDir,
	}
	if p.static != nil {
		dirs.StaticDir = p.static.StaticDir()
		dirs.SharedRequestZone = p.static.SharedRequestZone()
	}
	return dirs
}

func (p *Provisioner) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (result *provisioner.Result, retErr error) {
	unlock := nginx.LockConfigMutation()
	configLocked := true
	defer func() {
		if configLocked {
			unlock()
		}
	}()

	result = &provisioner.Result{}
	// Read once so the pending messages and the issuance below agree when
	// an ACME email arrives mid-pass.
	acmeReady := p.acme != nil && p.acme.ready()

	for _, removed := range tenant.RemovedDomains {
		if _, err := certDomainDir(p.certDir, removed.Name); err != nil {
			return nil, err
		}
	}
	for _, domain := range tenant.Domains {
		if domain.SSLEnabled {
			if _, err := certDomainDir(p.certDir, domain.Name); err != nil {
				return nil, err
			}
			if (len(domain.CustomCert) == 0) != (len(domain.CustomKey) == 0) {
				return nil, fmt.Errorf("custom certificate and key must both be provided for %s", domain.Name)
			}
			// The TLS vhost rewrite and the HTTP-01 webroot both use the
			// name, aliases and document root, so check them before any
			// certificate or vhost changes.
			if err := nginx.ValidateVHostInputs(tenant, domain); err != nil {
				return nil, err
			}
			if len(domain.CustomCert) > 0 {
				if err := verifyCustomCertificate(certificateNames(domain), domain.CustomCert, domain.CustomKey); err != nil {
					return nil, fmt.Errorf("custom certificate for %s: %w", domain.Name, err)
				}
			}
		}
	}
	for _, domain := range tenant.Domains {
		if domain.SSLEnabled {
			if err := nginx.ValidateWAFVHostReady(p.modsecDir, domain); err != nil {
				return nil, err
			}
		}
	}
	// Cleanup must not block certificate work, and certificate errors must
	// not skip cleanup. Register it after preflight so invalid input causes
	// no mutations, and retain both errors if certificate work also fails.
	defer func() {
		if err := forgetIssueFailures(p.bundles, tenant); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}()

	if err := p.removeDroppedCerts(tenant); err != nil {
		return nil, err
	}

	for _, domain := range tenant.Domains {
		if !domain.SSLEnabled {
			continue
		}

		// If core sent custom cert bytes, install them and rewrite vhost
		if len(domain.CustomCert) > 0 && len(domain.CustomKey) > 0 {
			if err := p.applyCustomCertificate(ctx, tenant, domain, result); err != nil {
				return nil, err
			}
			continue
		}

		info, err := p.GetCertificateInfo(ctx, domain.Name)
		if err != nil {
			return nil, fmt.Errorf("inspect certificate for %s: %w", domain.Name, err)
		}
		if info != nil {
			result.Messages = append(result.Messages, "cert exists: "+domain.Name)
			continue
		}

		// Without a ready ACME helper, just log pending; otherwise batch issuance happens after the loop
		if !acmeReady {
			result.Messages = append(result.Messages, "cert needed (ACME pending): "+domain.Name)
		}
	}

	// Run ACME batch issuance for all SSL domains without custom certs.
	// It runs under the tenant's lock, so it never races a Deprovision or
	// Suspend of the tenant; a reconcile pass runs DNS-01 orders between
	// its passes instead, outside the lock (provisioner.IssueBatch). A panel-driven apply (ApplyChange, SyncState)
	// defers the CA work: domains that need a certificate come back pending,
	// the tenant is queued, and the reconciler issues them on its own pass
	// (provisioner.DeferCertificateIssuance). The change then neither waits
	// for the CA nor fails for a CA-side refusal.
	if acmeReady {
		// Certificate issuance can spend minutes on CA and DNS round-trips.
		// Release the global nginx lock before that network I/O; ACMEHelper
		// reacquires it only for final vhost rewrites, and the reload below
		// takes it again so neither operation can bisect a web/WAF mutation.
		unlock()
		configLocked = false
		var acmeErrs []error
		acmeResult, acmeErr := p.acme.Provision(ctx, tenant)
		if acmeResult != nil {
			result.Changed += acmeResult.Changed
			result.Messages = append(result.Messages, acmeResult.Messages...)
			if acmeResult.Changed > 0 || acmeResult.ReloadRequired {
				p.markReloadDue()
			}
			// A reconcile pass with an issue batch runs its own requested
			// orders and queues what it could not finish.
			if len(acmeResult.Pending) > 0 && provisioner.IssueBatchFrom(ctx) == nil {
				p.issueQueue.Add(tenant.ID)
			}
		}
		// Reload before surfacing any issuance error so domains that DID get
		// a cert this pass serve it immediately. A failed reload remains due
		// and is retried even after the certificate itself has converged.
		reloadUnlock := nginx.LockConfigMutation()
		reloadErr := p.validateAndReload(ctx, nil)
		reloadUnlock()
		if reloadErr != nil {
			acmeErrs = append(acmeErrs, fmt.Errorf("reload after ACME: %w", reloadErr))
		}
		if acmeErr != nil {
			acmeErrs = append(acmeErrs, fmt.Errorf("ACME provision: %w", acmeErr))
		}
		if err := errors.Join(acmeErrs...); err != nil {
			return result, err
		}
	}

	return result, nil
}

// applyCustomCertificate installs a panel-supplied certificate and rewrites
// the domain's vhost for it. Both run as one recorded nginx change: if nginx
// rejects the result, the previous certificate and vhost come back before
// the config lock is released, so the rejection fails only this domain.
func (p *Provisioner) applyCustomCertificate(ctx context.Context, tenant *provisioner.TenantInfo, domain provisioner.DomainInfo, result *provisioner.Result) error {
	// The rewritten vhost names the tenant's log files; the web
	// provisioner prepares their directory earlier in the pass.
	// Refuse before touching the certificate when it has not, or
	// nginx -t would fail for every tenant on the host.
	if err := domlogs.RequireTenantDir(p.domlogsDir, tenant.Username); err != nil {
		return fmt.Errorf("tls vhost %s: %w", domain.Name, err)
	}
	// A concurrent install can prune the pair needed by a rejected change.
	// The caller already holds the nginx config lock.
	if p.certMu != nil {
		p.certMu.Lock()
		defer p.certMu.Unlock()
	}
	change := nginx.NewConfigChange()
	certChanged, err := p.installCustomCertificate(change, tenant.ID, domain.Name, domain.CustomCert, domain.CustomKey)
	// Installation can change files before metadata cleanup, rendering
	// or the vhost write fails. Retain that activation work immediately:
	// the next reconcile may find every file already up to date.
	if certChanged {
		p.markReloadDue()
	}
	if err != nil {
		return fmt.Errorf("install custom cert %s: %w", domain.Name, err)
	}
	// Rewrite the vhost through the web provisioner's renderer: the
	// certificate now exists, so it renders the TLS server block with
	// the same protected directories, error pages, WAF rules and log
	// paths the web pass wrote, and a converged vhost stays untouched.
	vhost, err := nginx.RenderVHostWithDirs(tenant, domain, p.vhostDirs())
	if err != nil {
		return fmt.Errorf("render tls vhost %s: %w", domain.Name, err)
	}
	confPath := filepath.Join(p.configDir, domain.Name+".conf")
	vhostChanged, err := change.Write(confPath, []byte(vhost), 0644)
	if err != nil {
		return fmt.Errorf("write tls vhost %s: %w", confPath, err)
	}
	if p.static != nil {
		p.static.TLSVHostWritten(change, tenant, domain, vhostChanged)
	}
	if vhostChanged {
		p.markReloadDue()
	}
	// Also retries a reload that failed on an earlier pass.
	if err := p.validateAndReload(ctx, change); err != nil {
		return fmt.Errorf("reload nginx after cert install %s: %w", domain.Name, err)
	}
	switch {
	case certChanged:
		result.Changed++
		result.Messages = append(result.Messages, "custom cert installed: "+domain.Name)
	case vhostChanged:
		result.Changed++
		result.Messages = append(result.Messages, "tls vhost reconciled: "+domain.Name)
	default:
		result.Messages = append(result.Messages, "custom cert current: "+domain.Name)
	}
	return nil
}

func (p *Provisioner) Deprovision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	unlock := nginx.LockConfigMutation()
	defer unlock()

	result := &provisioner.Result{}
	names := make([]string, 0, len(tenant.Domains)+len(tenant.Subdomains))
	seenNames := make(map[string]struct{}, cap(names))
	for _, domain := range tenant.Domains {
		if _, seen := seenNames[domain.Name]; !seen {
			seenNames[domain.Name] = struct{}{}
			names = append(names, domain.Name)
		}
	}
	// Subdomains carry their own vhost-level certs; without this they
	// leaked on disk forever after tenant deletion.
	for _, sub := range tenant.Subdomains {
		if _, seen := seenNames[sub.Name]; !seen {
			seenNames[sub.Name] = struct{}{}
			names = append(names, sub.Name)
		}
	}

	domainDirs := make([]string, len(names))
	for i, name := range names {
		domainDir, err := certDomainDir(p.certDir, name)
		if err != nil {
			return nil, err
		}
		domainDirs[i] = domainDir
	}

	if p.certMu != nil {
		p.certMu.Lock()
		defer p.certMu.Unlock()
	}

	var cleanupErrs []error
	for i, name := range names {
		domainDir := domainDirs[i]
		if _, err := os.Lstat(domainDir); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			cleanupErrs = append(cleanupErrs, fmt.Errorf("inspect certs for %s: %w", name, err))
			continue
		}
		if err := os.RemoveAll(domainDir); err != nil && !os.IsNotExist(err) {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("remove certs for %s: %w", name, err))
			continue
		}
		result.Changed++
		result.Messages = append(result.Messages, "certs removed: "+name)
	}
	// Delete the tenant's ACME bundle records explicitly. The
	// background renewer prunes them lazily, but it is disabled when
	// the web server manages its own TLS — leaving the encrypted
	// records in bbolt forever.
	if p.bundles != nil {
		deleted, err := p.bundles.DeleteByTenant(tenant.ID)
		result.Changed += deleted
		if deleted > 0 {
			result.Messages = append(result.Messages, fmt.Sprintf("ACME bundles removed: %d", deleted))
		}
		if err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("delete ACME bundles: %w", err))
		}
		if err := p.bundles.DeleteIssueFailuresByTenant(tenant.ID); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("delete ACME issuance backoff: %w", err))
		}
	}
	if err := errors.Join(cleanupErrs...); err != nil {
		return result, err
	}
	return result, nil
}

// removeDroppedCerts deletes the certificate directories of the domains the
// tenant dropped. Every name is checked before the first removal. The caller
// holds the nginx config lock, and the orchestrator runs ssl only after web
// withdrew the vhosts that name these files.
func (p *Provisioner) removeDroppedCerts(tenant *provisioner.TenantInfo) error {
	dirs := make([]string, len(tenant.RemovedDomains))
	for i, removed := range tenant.RemovedDomains {
		dir, err := certDomainDir(p.certDir, removed.Name)
		if err != nil {
			return err
		}
		dirs[i] = dir
	}
	for i, dir := range dirs {
		if err := os.RemoveAll(dir); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale certs for %s: %w", tenant.RemovedDomains[i].Name, err)
		}
	}
	return nil
}

func (p *Provisioner) Suspend(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	unlock := nginx.LockConfigMutation()
	defer unlock()
	// Reject malformed removals before any retry records can be cleared.
	for _, removed := range tenant.RemovedDomains {
		if _, err := certDomainDir(p.certDir, removed.Name); err != nil {
			return nil, err
		}
	}
	// Certificates and retry state of managed domains stay during suspension.
	// Those of a domain dropped meanwhile go: no later pass sees the removal.
	return &provisioner.Result{}, errors.Join(p.removeDroppedCerts(tenant), forgetIssueFailures(p.bundles, tenant))
}

func (p *Provisioner) Resume(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return p.Provision(ctx, tenant)
}

func (p *Provisioner) Validate(ctx context.Context) error {
	if err := os.MkdirAll(p.certDir, 0755); err != nil { // #nosec G301 -- cert dir; file-level perms restrict key access
		return fmt.Errorf("cert dir: %w", err)
	}
	return nil
}

// validateAndReload runs nginx -t over change and reloads when a reload is
// due. The caller holds the nginx config lock. A reverted change leaves the
// reload due: another tenant's ACME pass may have marked it meanwhile, and a
// reload of the restored config is harmless. A reload is reported to the
// web provisioner's record of static sites.
func (p *Provisioner) validateAndReload(ctx context.Context, change *nginx.ConfigChange) error {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()
	if !p.reloadDue && !change.Unvalidated() {
		return nil
	}
	if err := change.Validate(ctx, p.platform); err != nil {
		return err
	}
	if p.platform != nil {
		if err := nginx.ReloadNode(ctx, p.platform); err != nil {
			return fmt.Errorf("reload nginx: %w", err)
		}
	}
	p.reloadDue = false
	if p.static != nil {
		p.static.NginxReloaded()
	}
	return nil
}

func (p *Provisioner) markReloadDue() {
	p.reloadMu.Lock()
	p.reloadDue = true
	p.reloadMu.Unlock()
}

func (p *Provisioner) InstallCertificate(_ context.Context, domain string, cert, key []byte) error {
	unlock := nginx.LockConfigMutation()
	defer unlock()
	if err := p.withCertLock(func() error {
		_, err := installCert(nil, p.certDir, domain, cert, key)
		return err
	}); err != nil {
		return fmt.Errorf("install certificate for %s: %w", domain, err)
	}
	return nil
}

func (p *Provisioner) GetCertificateInfo(_ context.Context, domain string) (*CertInfo, error) {
	domainDir, err := certDomainDir(p.certDir, domain)
	if err != nil {
		return nil, err
	}
	certPath := filepath.Join(domainDir, "cert.pem")
	keyPath := filepath.Join(domainDir, "key.pem")
	if _, err := os.Stat(certPath); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if _, err := os.Stat(keyPath); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return &CertInfo{Domain: domain, CertPath: certPath, KeyPath: keyPath}, nil
}

// Renewal metadata must follow the certificate if nginx rejects it.
// The caller holds CertMu through installation, validation and restoration.
func (p *Provisioner) installCustomCertificate(change *nginx.ConfigChange, tenantID, domain string, cert, key []byte) (bool, error) {
	changed, err := installCert(change, p.certDir, domain, cert, key)
	if err != nil || p.bundles == nil {
		return changed, err
	}
	records, err := p.bundles.ListByTenant(tenantID)
	if err != nil {
		return changed, fmt.Errorf("list ACME bundle metadata: %w", err)
	}
	for _, record := range records {
		for _, name := range record.Domains {
			if name != domain {
				continue
			}
			if err := p.bundles.Delete(record.BundleID); err != nil {
				return changed, fmt.Errorf("remove ACME bundle metadata: %w", err)
			}
			change.Record(
				func() error { return p.bundles.Put(record) },
				func() error { return p.bundles.Delete(record.BundleID) },
			)
			break
		}
	}
	return changed, nil
}

func (p *Provisioner) withCertLock(fn func() error) error {
	if p.certMu != nil {
		p.certMu.Lock()
		defer p.certMu.Unlock()
	}
	return fn()
}
