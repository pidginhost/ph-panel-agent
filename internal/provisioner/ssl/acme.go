package ssl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/challenge"

	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/control"
	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// SolverFactory returns the appropriate challenge solver for the given
// challenge type, DNS provider, and domain webroots.
type SolverFactory func(challengeType, dnsProvider string, domainRoots map[string]solver.Webroot) challenge.Provider

// DomainClassifier returns the challenge type and DNS provider for a domain.
type DomainClassifier func(d provisioner.DomainInfo) (challengeType, dnsProvider string)

// ChallengeBundle groups domains that share a challenge class.
type ChallengeBundle struct {
	ChallengeType string
	DNSProvider   string
	Domains       []provisioner.DomainInfo
}

// PartitionByChallengeClass groups SSL-enabled domains without custom certs
// by their challenge type and DNS provider.
func PartitionByChallengeClass(domains []provisioner.DomainInfo, classify DomainClassifier) []ChallengeBundle {
	type classKey struct{ ct, dp string }
	groups := make(map[classKey][]provisioner.DomainInfo)
	order := []classKey{}

	for _, d := range domains {
		if !d.SSLEnabled || len(d.CustomCert) > 0 {
			continue
		}
		ct, dp := classify(d)
		key := classKey{ct, dp}
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		groups[key] = append(groups[key], d)
	}

	bundles := make([]ChallengeBundle, 0, len(groups))
	for _, key := range order {
		// Keep aliases with their site. A site too large even on its own
		// is isolated so the client rejects only that order before registration.
		count := 0
		for _, d := range groups[key] {
			size := 1 + len(d.Aliases)
			if count == 0 || count+size > acme.MaxOrderNames {
				bundles = append(bundles, ChallengeBundle{ChallengeType: key.ct, DNSProvider: key.dp})
				count = 0
			}
			current := &bundles[len(bundles)-1]
			current.Domains = append(current.Domains, d)
			count += size
		}
	}
	return bundles
}

// certificateNames returns the site's primary name and any aliases sharing
// its certificate. Alias names never become installation directories.
func certificateNames(d provisioner.DomainInfo) []string {
	return append([]string{d.Name}, d.Aliases...)
}

// ACMEHelperConfig holds dependencies for the ACME helper.
type ACMEHelperConfig struct {
	Issuer         acme.CertIssuer
	BundleStore    *acme.BundleStore
	CertDir        string
	ConfigDir      string
	SocketDir      string
	ModsecDir      string
	DomlogsDir     string
	Platform       platform.Platform
	SolverFor      SolverFactory
	ClassifyDomain DomainClassifier
	RenewalWindow  time.Duration

	// Issue 4: shared cert write mutex
	CertMu *sync.Mutex // shared with Renewer; nil in tests

	// Issue 5: ManagesOwnTLS gate
	ManagesOwnTLS bool

	// Ready reports whether issuance can run now. The agent builds the
	// helper before an ACME email is configured so a later SetFleetConfig
	// push enables issuance without a restart; until Ready returns true
	// the SSL provisioner treats ACME as absent. Nil means always ready.
	Ready func() bool

	// EventEmitter, if non-nil, publishes a `cert_renewed` event on
	// the agent→panel control stream for every initial issuance the
	// helper completes. The panel's applyCertRenewed handler reads
	// the event and rolls forward domains.ssl_expires_at /
	// ssl_issuer / ssl_fingerprint, which is how the admin SPA flips
	// "cert provisioning…" off. The background acme.Renewer already
	// emits the same event on renewal; without this hook the initial
	// issuance never propagated and the badge stuck on the first
	// install of a tenant.
	EventEmitter acme.EventEmitter
	// Now is the clock issuance backoff reads. Nil means time.Now.
	Now func() time.Time
}

// ACMEHelper handles ACME certificate provisioning within the SSL provisioner.
type ACMEHelper struct {
	cfg ACMEHelperConfig
	// static is the owning SSL provisioner's StaticSites.
	static StaticSites
}

// ACMEProvisionResult carries the public provisioning result plus the
// internal signal the owning SSL provisioner needs to reload nginx after a
// vhost-only reconciliation.
type ACMEProvisionResult struct {
	*provisioner.Result
	ReloadRequired bool
	// Pending lists domains whose certificate waits for background issuance
	// because ctx deferred CA work (provisioner.DeferCertificateIssuance).
	Pending []string
}

// NewACMEHelper returns a new ACMEHelper.
func NewACMEHelper(cfg ACMEHelperConfig) *ACMEHelper {
	if cfg.RenewalWindow == 0 {
		cfg.RenewalWindow = 30 * 24 * time.Hour
	}
	if cfg.ModsecDir == "" {
		cfg.ModsecDir = nginx.DefaultModsecDir
	}
	if cfg.DomlogsDir == "" {
		cfg.DomlogsDir = domlogs.DefaultBaseDir
	}
	return &ACMEHelper{cfg: cfg}
}

func (h *ACMEHelper) ready() bool {
	return h.cfg.Ready == nil || h.cfg.Ready()
}

func (h *ACMEHelper) now() time.Time {
	if h.cfg.Now != nil {
		return h.cfg.Now()
	}
	return time.Now()
}

// Issuance backoff. A domain the CA refused, typically one whose DNS does
// not point at the node yet, is not retried on every push and reconcile
// pass: that kept the hostname at the CA's failed-validation limit (Let's
// Encrypt allows 5 an hour) and made every push for the tenant wait for the
// CA. The cap keeps a domain that was just delegated from waiting long.
const (
	issueBackoffBase = 15 * time.Minute
	issueBackoffCap  = time.Hour
)

func issueBackoff(failures int) time.Duration {
	wait := issueBackoffBase
	for i := 1; i < failures && wait < issueBackoffCap; i++ {
		wait *= 2
	}
	return min(wait, issueBackoffCap)
}

// Provision issues ACME certificates for SSL-enabled domains without custom certs.
func (h *ACMEHelper) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*ACMEProvisionResult, error) {
	if err := forgetIssueFailures(h.cfg.BundleStore, tenant); err != nil {
		return nil, err
	}
	// Issue 5: skip if web server manages own TLS
	if h.cfg.ManagesOwnTLS {
		return &ACMEProvisionResult{Result: &provisioner.Result{}}, nil
	}

	result := &ACMEProvisionResult{Result: &provisioner.Result{}}

	// Reconciliation failures collected across issuance, installation,
	// metadata, vhost, and cleanup work. A non-empty list fails the provision:
	// returning nil here made the orchestrator report a tenant as
	// converged with no certificate on disk. Returning the error does
	// not make failed issuance successful during its retry cooldown.
	var reconcileErrs []error

	// Load existing bundles for reconciliation
	existingBundles, err := h.cfg.BundleStore.ListByTenant(tenant.ID)
	if err != nil {
		return nil, fmt.Errorf("load existing bundles: %w", err)
	}
	existingByID := make(map[string]*acme.BundleRecord, len(existingBundles))
	for _, eb := range existingBundles {
		existingByID[eb.BundleID] = eb
	}

	// Keep failed sites out of future shared orders, including after a
	// restart. Split inside each original group to preserve later boundaries.
	isolated := make(map[string]bool)
	for _, rec := range existingBundles {
		if rec.Isolated && len(rec.Domains) == 1 {
			isolated[rec.Domains[0]] = true
		}
	}
	var bundles []ChallengeBundle
	for _, group := range PartitionByChallengeClass(tenant.Domains, h.cfg.ClassifyDomain) {
		shared := ChallengeBundle{ChallengeType: group.ChallengeType, DNSProvider: group.DNSProvider}
		for _, d := range group.Domains {
			if isolated[d.Name] {
				bundles = append(bundles, ChallengeBundle{ChallengeType: group.ChallengeType, DNSProvider: group.DNSProvider, Domains: []provisioner.DomainInfo{d}})
			} else {
				shared.Domains = append(shared.Domains, d)
			}
		}
		if len(shared.Domains) > 0 {
			bundles = append(bundles, shared)
		}
	}

	// Only valid or successfully installed and persisted bundles can replace
	// old renewal records. An attempted ID may already have stale metadata.
	desiredBundleIDs := make(map[string]struct{})

	for _, bundle := range bundles {
		if len(reconcileErrs) > 0 && acme.IsRateLimited(reconcileErrs[len(reconcileErrs)-1]) {
			break
		}
		domainNames := make([]string, len(bundle.Domains))
		var aliases []string
		for i, d := range bundle.Domains {
			domainNames[i] = d.Name
			aliases = append(aliases, certificateNames(d)[1:]...)
		}
		names := slices.Concat(domainNames, aliases)
		bundleID := acme.BundleID(tenant.ID, bundle.ChallengeType, bundle.DNSProvider, names)

		// Keep failed domains on individual issuance until installation and
		// metadata persistence finish. Read before the valid-cert shortcuts
		// so a retry after a cleanup error can still resolve the alert.
		retrying, err := h.anyIssueFailure(tenant.ID, bundle.Domains)
		if err != nil {
			return result, errors.Join(append(reconcileErrs, err)...)
		}
		if retrying {
			reconcileErrs = append(reconcileErrs, h.fallbackIndividual(
				ctx, tenant, bundle, existingByID, desiredBundleIDs, result,
			)...)
			continue
		}

		// Skip if cert exists and is valid
		if h.bundleCertsValid(bundle.Domains, existingByID[bundleID]) {
			desiredBundleIDs[bundleID] = struct{}{}
			result.Messages = append(result.Messages, fmt.Sprintf("ACME certs valid: %v", domainNames))
			continue
		}

		// A previous SAN failure may have converged as one certificate per
		// domain. Keep those records desired and avoid contacting the CA again
		// until at least one individual certificate needs renewal.
		allIndividualsValid := len(bundle.Domains) > 1
		for _, d := range bundle.Domains {
			individualID := acme.BundleID(tenant.ID, bundle.ChallengeType, bundle.DNSProvider, certificateNames(d))
			if !h.bundleCertsValid([]provisioner.DomainInfo{d}, existingByID[individualID]) {
				allIndividualsValid = false
				break
			}
		}
		if allIndividualsValid {
			for _, d := range bundle.Domains {
				individualID := acme.BundleID(tenant.ID, bundle.ChallengeType, bundle.DNSProvider, certificateNames(d))
				desiredBundleIDs[individualID] = struct{}{}
			}
			result.Messages = append(result.Messages, fmt.Sprintf("ACME individual certs valid: %v", domainNames))
			continue
		}

		// A panel-driven apply does no CA work; the reconciler issues the
		// certificate in the background.
		if provisioner.CertificateIssuanceDeferred(ctx) {
			markPending(result, domainNames)
			continue
		}

		// Build solver. The HTTP-01 solver writes challenge files as root,
		// so a bundle whose webroot is unsafe is refused before the CA is
		// contacted.
		domainRoots, err := webroots(tenant.HomeDir, bundle.Domains)
		if err != nil {
			reconcileErrs = append(reconcileErrs, err)
			continue
		}
		provider := h.cfg.SolverFor(bundle.ChallengeType, bundle.DNSProvider, domainRoots)

		// Issue cert
		certPEM, keyPEM, requested, err := h.issue(ctx, bundleID, names, bundle.ChallengeType, provider)
		if requested {
			markPending(result, domainNames)
			continue
		}
		if acme.IsRateLimited(err) {
			reconcileErrs = append(reconcileErrs, fmt.Errorf("issue cert bundle %v: %w", domainNames, err))
			break
		}
		if err != nil && len(bundle.Domains) == 1 {
			// That request was the domain's own: asking again one domain at
			// a time would spend a second failed authorization of the five
			// per hour the CA allows each hostname.
			slog.Warn("cert issuance failed", "domain", domainNames[0], "error", err)
			result.Messages = append(result.Messages, fmt.Sprintf("ACME failed: %s: %v", domainNames[0], err))
			reconcileErrs = append(reconcileErrs, fmt.Errorf("issue cert %s: %w", domainNames[0], err))
			// An attempt cut short by agent shutdown is not the CA's answer.
			if ctx.Err() == nil {
				if recordErr := h.recordIssueFailure(tenant.ID, bundleID, domainNames[0], nil, err); recordErr != nil {
					reconcileErrs = append(reconcileErrs, recordErr)
				}
			}
			continue
		}
		if err != nil && ctx.Err() != nil {
			// Shutdown stopped the attempt; the next start issues again.
			reconcileErrs = append(reconcileErrs, fmt.Errorf("issue cert bundle %v: %w", domainNames, err))
			continue
		}
		if err != nil {
			slog.Warn("SAN bundle issuance failed, falling back to individual certs",
				"domains", domainNames, "error", err)
			reconcileErrs = append(reconcileErrs, h.fallbackIndividual(
				ctx, tenant, bundle, existingByID, desiredBundleIDs, result,
			)...)
			continue
		}

		// Install cert to all covered domain directories
		installed := 0
		expiresAt := acme.ParseCertExpiry(certPEM)
		installErr := h.withCertMutation(func() error {
			for _, d := range bundle.Domains {
				changed, err := installCert(nil, h.cfg.CertDir, d.Name, certPEM, keyPEM)
				result.ReloadRequired = result.ReloadRequired || changed
				if err != nil {
					return fmt.Errorf("install cert %s: %w", d.Name, err)
				}
				installed++
			}
			if err := h.cfg.BundleStore.Put(&acme.BundleRecord{
				BundleID:       bundleID,
				TenantID:       tenant.ID,
				TenantUsername: tenant.Username,
				Domains:        domainNames,
				Isolated:       len(domainNames) == 1 && isolated[domainNames[0]],
				StaticAliases:  aliases,
				ChallengeType:  bundle.ChallengeType,
				DNSProvider:    bundle.DNSProvider,
				IssuedAt:       time.Now(),
				ExpiresAt:      expiresAt,
			}); err != nil {
				return fmt.Errorf("store bundle metadata: %w", err)
			}
			return nil
		})
		result.Changed += installed
		if installErr != nil {
			reconcileErrs = append(reconcileErrs, installErr)
			continue
		}

		desiredBundleIDs[bundleID] = struct{}{}

		h.emitCertIssued(bundleID, domainNames, expiresAt, certPEM)
		if len(domainNames) > 1 {
			// Removing or disabling a domain discards its retry state. If it
			// later returns in a SAN bundle, also resolve its individual alert.
			for _, domain := range bundle.Domains {
				individualID := acme.BundleID(tenant.ID, bundle.ChallengeType, bundle.DNSProvider, certificateNames(domain))
				h.emitCertIssued(individualID, []string{domain.Name}, expiresAt, certPEM)
			}
		}

		result.Messages = append(result.Messages, fmt.Sprintf("ACME cert issued: %v", domainNames))
	}

	// CA requests stay outside the nginx lock. Publication and vhost rewrites
	// must serialize with web/WAF convergence. The rewrites are
	// checked with nginx -t before the lock is released, so a rejected one
	// comes back out before any other pass validates the node's config.
	func() {
		unlock := nginx.LockConfigMutation()
		defer unlock()
		change := nginx.NewConfigChange()
		rewritten := false
		for _, d := range tenant.Domains {
			if !d.SSLEnabled || len(d.CustomCert) > 0 {
				continue
			}
			if h.certExistsOnDisk(d.Name) {
				changed, err := h.rewriteVhost(change, tenant, d)
				rewritten = rewritten || changed
				if err != nil {
					reconcileErrs = append(reconcileErrs, err)
				}
			}
		}
		if !change.Unvalidated() {
			return
		}
		if err := change.Validate(ctx, h.cfg.Platform); err != nil {
			reconcileErrs = append(reconcileErrs, fmt.Errorf("tls vhost rewrite: %w", err))
			if errors.Is(err, nginx.ErrConfigReverted) {
				rewritten = false
			}
		}
		result.ReloadRequired = result.ReloadRequired || rewritten
	}()

	// Issue 2: Build set of all domains in desired bundles for cleanup
	desiredDomains := make(map[string]struct{})
	for _, bundle := range bundles {
		for _, d := range bundle.Domains {
			desiredDomains[d.Name] = struct{}{}
		}
	}
	// Custom certificates and subdomain vhosts can still use the
	// same directory after a domain leaves an ACME bundle.
	retained := make(map[string]struct{})
	for _, d := range tenant.Domains {
		if len(d.CustomCert) > 0 {
			retained[d.Name] = struct{}{}
		}
	}

	for _, sub := range tenant.Subdomains {
		if sub.SSLEnabled {
			retained[sub.Name] = struct{}{}
		}
	}

	// A challenge change gives existing certificates new bundle IDs. Only
	// completed replacements that are still persisted can retire their old
	// renewal records. Deferral and failed attempts leave those records needed.
	replacementDomains := make(map[string]struct{})
	for id := range desiredBundleIDs {
		record, err := h.cfg.BundleStore.Get(id)
		if err != nil {
			reconcileErrs = append(reconcileErrs, fmt.Errorf("load replacement bundle %s: %w", id, err))
			return result, errors.Join(reconcileErrs...)
		}
		if record != nil {
			for _, domain := range record.Domains {
				replacementDomains[domain] = struct{}{}
			}
		}
	}

	// A name the account still has, with TLS now off, keeps a vhost the web
	// stage already wrote without the certificate.
	ownDomains := make(map[string]struct{}, len(tenant.Domains))
	for _, d := range tenant.Domains {
		ownDomains[d.Name] = struct{}{}
	}

	// Clean up obsolete bundles + stale cert files on disk (Issue 2)
	for _, eb := range existingBundles {
		if _, desired := desiredBundleIDs[eb.BundleID]; !desired {
			cleanupErr := h.withCertMutation(func() error {
				var errs []error
				needsReplacement := false
				// Remove stale cert files for domains not in any desired bundle.
				for _, domain := range eb.Domains {
					if _, inDesired := desiredDomains[domain]; inDesired {
						if _, replaced := replacementDomains[domain]; !replaced {
							needsReplacement = true
						}
						continue
					}
					if _, keep := retained[domain]; keep {
						continue
					}
					// The obsolete bundle belongs to this account, but a
					// different account may still use the certificate directory.
					if provisioner.KeptSitesFrom(ctx).HeldByOther(tenant.ID, domain) {
						continue
					}
					_, disabled := ownDomains[domain]
					if _, err := removeUnusedCert(h.cfg.CertDir, h.cfg.ConfigDir, domain, disabled); err != nil {
						errs = append(errs, fmt.Errorf("remove obsolete certs for %s: %w", domain, err))
					}
				}
				// Keep the record until active domains have replacements and
				// filesystem cleanup succeeds, so failures remain retryable.
				if len(errs) == 0 && !needsReplacement {
					if err := h.cfg.BundleStore.Delete(eb.BundleID); err != nil {
						errs = append(errs, fmt.Errorf("delete obsolete bundle %s: %w", eb.BundleID, err))
					}
				}
				return errors.Join(errs...)
			})
			if cleanupErr != nil {
				reconcileErrs = append(reconcileErrs, cleanupErr)
			}
		}
	}

	if len(reconcileErrs) > 0 {
		return result, errors.Join(reconcileErrs...)
	}
	return result, nil
}

// fallbackIndividual retries a failed SAN bundle one domain at a time
// and returns one error per domain that still ended up without an
// installed certificate, so Provision can surface the failure instead
// of reporting success.
func (h *ACMEHelper) fallbackIndividual(
	ctx context.Context,
	tenant *provisioner.TenantInfo,
	bundle ChallengeBundle,
	existingByID map[string]*acme.BundleRecord,
	desiredBundleIDs map[string]struct{},
	result *ACMEProvisionResult,
) []error {
	var failed []error
	for _, d := range bundle.Domains {
		domainRoots, err := webroots(tenant.HomeDir, []provisioner.DomainInfo{d})
		if err != nil {
			failed = append(failed, err)
			continue
		}
		ct, dp := bundle.ChallengeType, bundle.DNSProvider
		names := certificateNames(d)
		bundleID := acme.BundleID(tenant.ID, ct, dp, names)
		previous, err := h.cfg.BundleStore.GetIssueFailure(tenant.ID, d.Name)
		if err != nil {
			failed = append(failed, fmt.Errorf("read issuance backoff %s: %w", d.Name, err))
			continue
		}
		if h.bundleCertsValid([]provisioner.DomainInfo{d}, existingByID[bundleID]) {
			desiredBundleIDs[bundleID] = struct{}{}
			if previous != nil {
				dir, err := certDomainDir(h.cfg.CertDir, d.Name)
				if err != nil {
					failed = append(failed, err)
					continue
				}
				certPEM, err := os.ReadFile(filepath.Join(dir, "cert.pem")) // #nosec G304 -- dir comes from certDomainDir, confined to the agent cert dir
				if err != nil {
					failed = append(failed, fmt.Errorf("read issued cert %s: %w", d.Name, err))
					continue
				}
				if err := h.finishIssue(tenant.ID, bundleID, d.Name, previous, certPEM); err != nil {
					failed = append(failed, err)
				}
			}
			result.Messages = append(result.Messages, fmt.Sprintf("ACME cert valid (individual): %s", d.Name))
			continue
		}
		if previous != nil && h.now().Before(previous.NextAttempt) {
			// The failure stands until the CA is asked again. A deferred apply
			// does not fail on it: the CA's answer belongs to the background
			// pass, and the cert_renewal_failed alert already reports it.
			result.Messages = append(result.Messages, fmt.Sprintf("ACME retry after %s: %s", previous.NextAttempt.UTC().Format(time.RFC3339), d.Name))
			if !provisioner.CertificateIssuanceDeferred(ctx) {
				failed = append(failed, fmt.Errorf("issue cert %s: retrying after %s: %s", d.Name, previous.NextAttempt.UTC().Format(time.RFC3339), previous.LastError))
			}
			continue
		}
		if provisioner.CertificateIssuanceDeferred(ctx) {
			markPending(result, []string{d.Name})
			continue
		}
		provider := h.cfg.SolverFor(ct, dp, domainRoots)
		certPEM, keyPEM, requested, err := h.issue(ctx, bundleID, names, ct, provider)
		if requested {
			markPending(result, []string{d.Name})
			continue
		}
		if acme.IsRateLimited(err) {
			failed = append(failed, fmt.Errorf("issue cert %s: %w", d.Name, err))
			break
		}
		if err != nil {
			slog.Warn("individual cert issuance failed", "domain", d.Name, "error", err)
			result.Messages = append(result.Messages, fmt.Sprintf("ACME failed: %s: %v", d.Name, err))
			failed = append(failed, fmt.Errorf("issue cert %s: %w", d.Name, err))
			// An attempt cut short by agent shutdown is not the CA's answer.
			if ctx.Err() == nil {
				if recordErr := h.recordIssueFailure(tenant.ID, bundleID, d.Name, previous, err); recordErr != nil {
					failed = append(failed, recordErr)
				}
			}
			continue
		}
		expiresAt := acme.ParseCertExpiry(certPEM)
		if err := h.withCertMutation(func() error {
			changed, err := installCert(nil, h.cfg.CertDir, d.Name, certPEM, keyPEM)
			result.ReloadRequired = result.ReloadRequired || changed
			if err != nil {
				return err
			}
			result.Changed++
			if err := h.cfg.BundleStore.Put(&acme.BundleRecord{
				BundleID:       bundleID,
				TenantID:       tenant.ID,
				TenantUsername: tenant.Username,
				Domains:        []string{d.Name},
				Isolated:       existingByID[bundleID] != nil && existingByID[bundleID].Isolated,
				StaticAliases:  names[1:],
				ChallengeType:  ct,
				DNSProvider:    dp,
				IssuedAt:       time.Now(),
				ExpiresAt:      expiresAt,
			}); err != nil {
				result.Messages = append(result.Messages, fmt.Sprintf("ACME cert installed without metadata: %s", d.Name))
				return fmt.Errorf("store fallback bundle metadata %s: %w", d.Name, err)
			}
			return nil
		}); err != nil {
			slog.Warn("install cert failed", "domain", d.Name, "error", err)
			failed = append(failed, fmt.Errorf("install cert %s: %w", d.Name, err))
			continue
		}
		desiredBundleIDs[bundleID] = struct{}{}
		if err := h.finishIssue(tenant.ID, bundleID, d.Name, previous, certPEM); err != nil {
			failed = append(failed, err)
		}
		result.Messages = append(result.Messages, fmt.Sprintf("ACME cert issued (individual): %s", d.Name))
	}
	return failed
}

// issue asks the CA for a certificate. Inside a reconcile pass that carries
// a provisioner.IssueBatch, a DNS-01 order is not run under the tenant lock:
// the first call requests it and reports requested, and a later pass uses
// its result. HTTP-01 writes into the tenant's document root, so it keeps
// running inside the pass.
func (h *ACMEHelper) issue(ctx context.Context, bundleID string, names []string, challengeType string, provider challenge.Provider) (cert, key []byte, requested bool, err error) {
	batch := provisioner.IssueBatchFrom(ctx)
	if batch == nil || challengeType != "dns-01" {
		cert, key, err = h.cfg.Issuer.Issue(ctx, names, challengeType, provider)
		return cert, key, false, err
	}
	if res, ok := batch.Result(bundleID); ok {
		return res.Cert, res.Key, false, res.Err
	}
	batch.Request(bundleID, func(ctx context.Context) ([]byte, []byte, error) {
		return h.cfg.Issuer.Issue(ctx, names, challengeType, provider)
	})
	return nil, nil, true, nil
}

// markPending records domains ready for background issuance. A cooling-down
// domain is not pending: it must not queue another immediate pass.
func markPending(result *ACMEProvisionResult, names []string) {
	result.Pending = append(result.Pending, names...)
	result.Messages = append(result.Messages, fmt.Sprintf("ACME certificate pending: %v", names))
}

// anyIssueFailure reports whether the CA refused any of domains before.
func (h *ACMEHelper) anyIssueFailure(tenantID string, domains []provisioner.DomainInfo) (bool, error) {
	for _, d := range domains {
		f, err := h.cfg.BundleStore.GetIssueFailure(tenantID, d.Name)
		if err != nil {
			return false, fmt.Errorf("read issuance backoff %s: %w", d.Name, err)
		}
		if f != nil {
			return true, nil
		}
	}
	return false, nil
}

// recordIssueFailure schedules the next issuance attempt for domain and
// reports the failure as the renewer does: the panel raises its renewal
// alert from cert_renewal_failed and clears it on the cert_renewed that
// emitCertIssued sends for the same bundle.
func (h *ACMEHelper) recordIssueFailure(tenantID, bundleID, domain string, previous *acme.IssueFailure, issueErr error) error {
	failures := 1
	firstFailure := h.now()
	if previous != nil {
		failures = previous.Failures + 1
		if previous.BundleID != "" {
			bundleID = previous.BundleID
		}
		if !previous.FirstFailure.IsZero() {
			firstFailure = previous.FirstFailure
		} else if !previous.NextAttempt.IsZero() {
			firstFailure = previous.NextAttempt.Add(-issueBackoff(previous.Failures))
		}
	}
	next := h.now().Add(issueBackoff(failures))
	if err := h.cfg.BundleStore.PutIssueFailure(&acme.IssueFailure{
		TenantID:     tenantID,
		Domain:       domain,
		BundleID:     bundleID,
		FirstFailure: firstFailure,
		Failures:     failures,
		NextAttempt:  next,
		LastError:    issueErr.Error(),
	}); err != nil {
		return fmt.Errorf("store issuance backoff %s: %w", domain, err)
	}
	if h.cfg.EventEmitter != nil {
		h.cfg.EventEmitter.Emit(control.Event{
			// The panel ages the latest event for this bundle. Preserve when
			// this unresolved condition began, or each retry resets its timer.
			OccurredAt: firstFailure,
			Type:       "cert_renewal_failed",
			Severity:   "warn",
			Message:    fmt.Sprintf("cert issuance failed for [%s], retrying after %s: %v", domain, next.UTC().Format(time.RFC3339), issueErr),
			Metadata: map[string]string{
				"bundle_id":            bundleID,
				"domains":              fmt.Sprintf("%v", []string{domain}),
				"consecutive_failures": strconv.Itoa(failures),
				"phase":                "issue",
			},
		})
	}
	return nil
}

// finishIssue resolves the original alert even if the challenge class changed.
// Keep retry state until the cert and bundle are durable and recovery is emitted.
func (h *ACMEHelper) finishIssue(tenantID, bundleID, domain string, previous *acme.IssueFailure, certPEM []byte) error {
	expiresAt := acme.ParseCertExpiry(certPEM)
	h.emitCertIssued(bundleID, []string{domain}, expiresAt, certPEM)
	if previous == nil {
		return nil
	}
	if previous.BundleID != "" && previous.BundleID != bundleID {
		h.emitCertIssued(previous.BundleID, []string{domain}, expiresAt, certPEM)
	}
	if err := h.cfg.BundleStore.DeleteIssueFailure(tenantID, domain); err != nil {
		return fmt.Errorf("clear issuance backoff %s: %w", domain, err)
	}
	return nil
}

// forgetIssueFailures drops retry state for domains no longer using ACME.
// It also runs without a ready ACME account and during suspension.
func forgetIssueFailures(store *acme.BundleStore, tenant *provisioner.TenantInfo) error {
	if store == nil {
		return nil
	}
	failures, err := store.ListIssueFailuresByTenant(tenant.ID)
	if err != nil {
		return fmt.Errorf("list issuance backoff: %w", err)
	}
	managed := make(map[string]struct{})
	for _, d := range tenant.Domains {
		if d.SSLEnabled && len(d.CustomCert) == 0 {
			managed[d.Name] = struct{}{}
		}
	}
	var errs []error
	for _, f := range failures {
		if _, ok := managed[f.Domain]; ok {
			continue
		}
		if err := store.DeleteIssueFailure(tenant.ID, f.Domain); err != nil {
			errs = append(errs, fmt.Errorf("clear issuance backoff %s: %w", f.Domain, err))
		}
	}
	return errors.Join(errs...)
}

// emitCertIssued publishes the same `cert_renewed` event the
// background acme.Renewer emits for renewal so the panel's
// applyCertRenewed handler rolls forward domains.ssl_expires_at /
// ssl_issuer / ssl_fingerprint after an initial issuance too. The
// payload schema matches Renewer.runOnce exactly to keep the parser
// on the panel side single-source.
func (h *ACMEHelper) emitCertIssued(bundleID string, domainNames []string, expiresAt time.Time, certPEM []byte) {
	if h.cfg.EventEmitter == nil {
		return
	}
	issuer, fingerprint := acme.ParseCertMetadata(certPEM)
	h.cfg.EventEmitter.Emit(control.Event{
		OccurredAt: h.now(),
		Type:       "cert_renewed",
		Severity:   "info",
		Message:    fmt.Sprintf("cert issued for %v", domainNames),
		Metadata: map[string]string{
			"bundle_id":   bundleID,
			"domains":     fmt.Sprintf("%v", domainNames),
			"expires_at":  expiresAt.UTC().Format(time.RFC3339),
			"issuer":      issuer,
			"fingerprint": fingerprint,
		},
	})
}

func (h *ACMEHelper) bundleCertsValid(domains []provisioner.DomainInfo, existing *acme.BundleRecord) bool {
	if existing == nil {
		return false
	}
	if time.Until(existing.ExpiresAt) < h.cfg.RenewalWindow {
		return false
	}
	// A move between an alias and a separate domain keeps the SANs but
	// changes the directories in which the certificate must be installed.
	if len(domains) != len(existing.Domains) {
		return false
	}
	for _, d := range domains {
		if !slices.Contains(existing.Domains, d.Name) || !h.certExistsOnDisk(d.Name) {
			return false
		}
	}
	return true
}

func (h *ACMEHelper) certExistsOnDisk(domain string) bool {
	domainDir, err := certDomainDir(h.cfg.CertDir, domain)
	if err != nil {
		return false
	}
	certPath := filepath.Join(domainDir, "cert.pem")
	keyPath := filepath.Join(domainDir, "key.pem")
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	return certErr == nil && keyErr == nil
}

// rewriteVhost renders the domain's TLS vhost through the web provisioner's
// renderer and writes it only when it differs from the file on disk, so a
// converged vhost is neither rewritten nor reloaded. A destination symlink is
// replaced, not followed.
func (h *ACMEHelper) rewriteVhost(change *nginx.ConfigChange, tenant *provisioner.TenantInfo, d provisioner.DomainInfo) (bool, error) {
	if err := nginx.ValidateWAFVHostReady(h.cfg.ModsecDir, d); err != nil {
		return false, err
	}
	if err := domlogs.RequireTenantDir(h.cfg.DomlogsDir, tenant.Username); err != nil {
		return false, err
	}
	vhost, err := nginx.RenderVHostWithDirs(tenant, d, h.vhostDirs())
	if err != nil {
		return false, fmt.Errorf("render tls vhost %s: %w", d.Name, err)
	}
	swap, err := provisioner.PrepareCertPairConfig(filepath.Join(h.cfg.CertDir, d.Name))
	if swap != nil {
		change.Record(swap.Undo, swap.Redo)
	}
	if err != nil {
		return swap != nil, fmt.Errorf("prepare tls certificate for %s: %w", d.Name, err)
	}
	confPath := filepath.Join(h.cfg.ConfigDir, d.Name+".conf")
	changed, err := change.Write(confPath, []byte(vhost), 0644)
	if err != nil {
		return changed || swap != nil, fmt.Errorf("write tls vhost %s: %w", d.Name, err)
	}
	if h.static != nil {
		h.static.TLSVHostWritten(change, tenant, d, changed)
	}
	return changed || swap != nil, nil
}

// vhostDirs returns the trees TLS vhost rewrites render with; SetACMEHelper
// aligns the WAF and log trees with the owning SSL provisioner.
func (h *ACMEHelper) vhostDirs() nginx.VHostDirs {
	dirs := nginx.VHostDirs{
		ConfigDir:  h.cfg.ConfigDir,
		SocketDir:  h.cfg.SocketDir,
		CertDir:    h.cfg.CertDir,
		ModsecDir:  h.cfg.ModsecDir,
		DomlogsDir: h.cfg.DomlogsDir,
	}
	if h.static != nil {
		dirs.StaticDir = h.static.StaticDir()
		dirs.SharedRequestZone = h.static.SharedRequestZone()
	}
	return dirs
}

// Pair publication and cleanup must not bisect nginx's separate file reads.
func (h *ACMEHelper) withCertMutation(fn func() error) error {
	unlock := nginx.LockConfigMutation()
	defer unlock()
	if h.cfg.CertMu != nil {
		h.cfg.CertMu.Lock()
		defer h.cfg.CertMu.Unlock()
	}
	return fn()
}

// staticWebroot is replaced by tests, which cannot write the agent's tree.
var staticWebroot = solver.StaticWebroot

// webroots maps each domain to the webroot its HTTP-01 challenge is served
// from: the document root resolved inside the tenant home, anchored at that
// home, or for a static site the agent-owned directory its vhost serves
// challenges from.
func webroots(homeDir string, domains []provisioner.DomainInfo) (map[string]solver.Webroot, error) {
	roots := make(map[string]solver.Webroot, len(domains))
	for _, d := range domains {
		var root solver.Webroot
		var err error
		if d.StaticSite != nil {
			root, err = staticWebroot(d.Name)
		} else {
			root, err = solver.TenantWebroot(homeDir, d.DocumentRoot)
		}
		if err != nil {
			return nil, fmt.Errorf("ACME webroot for %s: %w", d.Name, err)
		}
		for _, name := range certificateNames(d) {
			roots[name] = root
		}
	}
	return roots, nil
}
