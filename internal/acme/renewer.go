package acme

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/control"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// Alert represents a certificate lifecycle event for observability.
type Alert struct {
	Severity string
	Source   string
	Message  string
}

// EventEmitter is the narrow interface the Renewer uses to publish
// certificate lifecycle events onto the agent→panel stream. A nil
// emitter is supported (see RenewerConfig.EventEmitter) and disables
// event emission without affecting the in-memory Alert path.
type EventEmitter interface {
	Emit(event control.Event)
}

// RenewerConfig holds dependencies for the Renewer.
type RenewerConfig struct {
	Issuer      CertIssuer
	BundleStore *BundleStore
	StateStore  *state.Store
	CertDir     string
	HomeBase    string
	Interval    time.Duration
	Window      time.Duration
	SolverFor   func(challengeType, dnsProvider string, domainRoots map[string]solver.Webroot) challenge.Provider

	// Issue 3: nginx reload after renewal
	Platform platform.Platform // for nginx reload (nil in tests)

	// Issue 4: shared cert write mutex
	CertMu *sync.Mutex // shared with ACMEHelper; nil in tests

	// Issue 5: ManagesOwnTLS gate
	ManagesOwnTLS bool

	// EventEmitter, if non-nil, receives a control.Event for every
	// certificate lifecycle transition (renewal success, renewal
	// failure). Nil disables event emission; in-memory Alerts are
	// still collected so the legacy AlertService surface keeps working.
	EventEmitter EventEmitter
}

// Renewer periodically checks for expiring ACME certificates and renews them.
type Renewer struct {
	cfg      RenewerConfig
	mu       sync.Mutex
	alerts   []Alert
	alertsMu sync.Mutex
}

// NewRenewer creates a Renewer.
func NewRenewer(cfg RenewerConfig) *Renewer {
	if cfg.Interval == 0 {
		cfg.Interval = 12 * time.Hour
	}
	if cfg.Window == 0 {
		cfg.Window = 30 * 24 * time.Hour
	}
	return &Renewer{cfg: cfg}
}

// Run starts the renewal loop. Blocks until ctx is cancelled.
func (r *Renewer) Run(ctx context.Context) {
	// Issue 5: skip if web server manages own TLS
	if r.cfg.ManagesOwnTLS {
		slog.Info("renewer disabled: web server manages own TLS")
		<-ctx.Done()
		return
	}

	// Run once immediately at startup
	if renewed, err := r.CheckAndRenew(ctx); err != nil {
		slog.Warn("renewal check failed", "error", err)
	} else if renewed > 0 {
		slog.Info("renewed certificates at startup", "count", renewed)
	}

	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if renewed, err := r.CheckAndRenew(ctx); err != nil {
				slog.Warn("renewal check failed", "error", err)
			} else if renewed > 0 {
				slog.Info("renewed certificates", "count", renewed)
			}
		}
	}
}

// CheckAndRenew inspects all ACME bundles and renews those within the renewal window.
// Returns the number of bundles renewed.
func (r *Renewer) CheckAndRenew(ctx context.Context) (renewed int, retErr error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Issue 5: skip if web server manages own TLS
	if r.cfg.ManagesOwnTLS {
		return 0, nil
	}
	defer func() {
		retErr = errors.Join(retErr, r.activateRenewals(ctx))
	}()

	bundles, err := r.cfg.BundleStore.All()
	if err != nil {
		return 0, fmt.Errorf("list bundles: %w", err)
	}
	if len(bundles) == 0 {
		return 0, nil
	}

	// Load desired state
	desired, err := r.loadDesiredState()
	if err != nil {
		return 0, err
	}
	tenantByID := make(map[string]*agentv1.Tenant)
	if desired != nil {
		for _, t := range desired.Tenants {
			tenantByID[t.Id] = t
		}
	}

	var renewErrs []error
	for _, candidate := range bundles {
		// A fresh record only needs attention if its tenant may be gone.
		if tenantByID[candidate.TenantID] != nil && time.Until(candidate.ExpiresAt) > r.cfg.Window {
			continue
		}
		didRenew, err := r.checkAndRenewBundle(ctx, candidate)
		if IsRateLimited(err) {
			// The first refusal already raised an alert. Further orders
			// share the same cooldown. Activate earlier successes on return.
			break
		}
		if didRenew {
			renewed++
		}
		if err != nil {
			renewErrs = append(renewErrs, err)
		}
	}

	return renewed, errors.Join(renewErrs...)
}

const renewalActivationBucket = "acme_activation"

// Publication and activation are separate. Persist pending work before writes
// so partial installs, fresh expiry metadata and restarts cannot hide a reload.
func (r *Renewer) activateRenewals(ctx context.Context) error {
	if r.cfg.Platform == nil {
		return nil
	}
	unlock := nginx.LockConfigMutation()
	defer unlock()
	store := r.cfg.BundleStore.store
	pending, err := store.Get(renewalActivationBucket, "nginx")
	if err != nil {
		return fmt.Errorf("read renewal activation: %w", err)
	}
	if pending == nil {
		return nil
	}
	if err := nginx.ValidateNode(ctx, r.cfg.Platform); err != nil {
		return fmt.Errorf("validate nginx after renewal: %w", err)
	}
	if err := nginx.ReloadNode(ctx, r.cfg.Platform); err != nil {
		return fmt.Errorf("reload nginx after renewal: %w", err)
	}
	if err := store.Delete(renewalActivationBucket, "nginx"); err != nil {
		return fmt.Errorf("clear renewal activation: %w", err)
	}
	return nil
}

// lockCerts takes the certificate lock shared with the SSL provisioner. Never
// hold it during CA work: an installer waits for it with the node's nginx
// config lock held.
func (r *Renewer) lockCerts() func() {
	if r.cfg.CertMu == nil {
		return func() {}
	}
	r.cfg.CertMu.Lock()
	return r.cfg.CertMu.Unlock
}

// bundleMatchesTenant reports whether the account still has exactly the names
// of the bundle, all managed by ACME. A dropped name or alias may already
// belong to another account. The next sync issues a new bundle when the set
// changes.
func bundleMatchesTenant(bundle *BundleRecord, tenant *agentv1.Tenant) bool {
	// A teardown marker retains all names until every stage succeeds.
	// Leave the records for teardown, but never renew them.
	if tenant.GetStatus() == orchestrator.Removing {
		return false
	}
	managed := make(map[string]bool, len(tenant.GetDomains()))
	var aliases []string
	for _, d := range tenant.GetDomains() {
		if d.GetSslEnabled() && len(d.GetSsl().GetCustomCert()) == 0 {
			managed[d.GetName()] = true
		}
		if slices.Contains(bundle.Domains, d.GetName()) {
			aliases = append(aliases, d.GetAliases()...)
		}
	}
	for _, d := range bundle.Domains {
		if !managed[d] {
			return false
		}
	}
	slices.Sort(aliases)
	wantAliases := slices.Clone(bundle.StaticAliases)
	slices.Sort(wantAliases)
	return slices.Equal(aliases, wantAliases)
}

// A replacement can switch a live pair before its metadata is saved, or
// keep an overlapping SAN record until the last site has a replacement.
type renewalAttempt struct {
	bundle *BundleRecord
	tenant *agentv1.Tenant
	certs  []os.FileInfo
}

func (r *Renewer) installedCert(domain string) (os.FileInfo, error) {
	info, err := os.Stat(filepath.Join(r.cfg.CertDir, domain, provisioner.CertFileName))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		// Missing pairs can be renewed. Installation reports any directory
		// conflict and retains pending activation for a partial publication.
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect renewal certificate for %s: %w", domain, err)
	}
	return info, nil
}

func (r *Renewer) renewalTenant(id string) (*agentv1.Tenant, error) {
	desired, err := r.loadDesiredState()
	if err != nil {
		return nil, err
	}
	for _, t := range desired.GetTenants() {
		if t.GetId() == id {
			return t, nil
		}
	}
	return nil, nil
}

// The tenant lock spans the check and the mutation, including the gap
// between an apply installing certificates and saving desired state.
func (r *Renewer) stillCurrent(attempt *renewalAttempt) (bool, error) {
	bundle := attempt.bundle
	current, err := r.cfg.BundleStore.Get(bundle.BundleID)
	if err != nil {
		return false, fmt.Errorf("recheck renewal bundle %s: %w", bundle.BundleID, err)
	}
	if !reflect.DeepEqual(current, bundle) {
		return false, nil
	}
	tenant, err := r.renewalTenant(bundle.TenantID)
	if err != nil || tenant == nil || tenant.Username != attempt.tenant.Username || !bundleMatchesTenant(bundle, tenant) {
		return false, err
	}
	for i, domain := range bundle.Domains {
		before := attempt.certs[i]
		after, err := r.installedCert(domain)
		if err != nil {
			return false, err
		}
		if (before == nil) != (after == nil) || before != nil && !os.SameFile(before, after) {
			return false, nil
		}
	}
	return true, nil
}

// dueBundle refreshes both sides of the snapshot. Another tenant's order
// may have kept this candidate waiting since the start of the sweep.
func (r *Renewer) dueBundle(ctx context.Context, candidate *BundleRecord) (*renewalAttempt, error) {
	unlock, err := r.cfg.StateStore.TenantLocks().Lock(ctx, candidate.TenantID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	defer r.lockCerts()()
	bundle, err := r.cfg.BundleStore.Get(candidate.BundleID)
	if err != nil {
		return nil, fmt.Errorf("reload bundle %s: %w", candidate.BundleID, err)
	}
	if bundle == nil || bundle.TenantID != candidate.TenantID {
		return nil, nil
	}
	tenant, err := r.renewalTenant(bundle.TenantID)
	if err != nil {
		return nil, err
	}
	if tenant == nil {
		if err := r.cfg.BundleStore.Delete(bundle.BundleID); err != nil {
			return nil, fmt.Errorf("delete stale bundle %s: %w", bundle.BundleID, err)
		}
		return nil, nil
	}
	if time.Until(bundle.ExpiresAt) > r.cfg.Window || !bundleMatchesTenant(bundle, tenant) {
		return nil, nil
	}
	attempt := &renewalAttempt{bundle: bundle, tenant: tenant}
	for _, domain := range bundle.Domains {
		info, err := r.installedCert(domain)
		if err != nil {
			return nil, err
		}
		attempt.certs = append(attempt.certs, info)
	}
	return attempt, nil
}

func (r *Renewer) checkAndRenewBundle(ctx context.Context, candidate *BundleRecord) (bool, error) {
	attempt, err := r.dueBundle(ctx, candidate)
	if err != nil || attempt == nil {
		return false, err
	}
	bundle, tenant := attempt.bundle, attempt.tenant

	// The HTTP-01 solver writes challenge files as root, so an unsafe
	// webroot fails the renewal before the CA is contacted, and each webroot
	// is anchored at the tenant home, which the tenant cannot replace (see
	// solver.Webroot). DNS-01 does not use a webroot and must still renew
	// certificates for legacy sites whose document roots no longer pass the
	// vhost provisioning policy.
	var domainRoots map[string]solver.Webroot
	var issueErr error
	if bundle.ChallengeType != "dns-01" {
		domainRoots, issueErr = renewalWebroots(filepath.Join(r.cfg.HomeBase, tenant.Username), tenant.Domains, bundle.Domains)
	}
	var certPEM, keyPEM []byte
	if issueErr == nil {
		provider := r.cfg.SolverFor(bundle.ChallengeType, bundle.DNSProvider, domainRoots)
		certPEM, keyPEM, issueErr = r.cfg.Issuer.Issue(ctx, slices.Concat(bundle.Domains, bundle.StaticAliases), bundle.ChallengeType, provider)
	}
	if issueErr != nil && ctx.Err() != nil {
		// Shutdown cut the attempt short: that is not the CA's answer, so
		// no failure is counted and no alert raised. The next start retries.
		slog.Info("renewal stopped by shutdown", "bundle_id", bundle.BundleID, "error", issueErr)
		return false, nil //nolint:nilerr // logged above; a shutdown is not a renewal failure
	}
	if issueErr != nil {
		healthy, err := r.renewalRefused(ctx, attempt, issueErr)
		if healthy != nil {
			// Each retry strictly reduces the set of names. Do not retry
			// rejected identifiers in this pass.
			renewed, renewErr := r.checkAndRenewBundle(ctx, healthy)
			return renewed, errors.Join(err, renewErr)
		}
		if err == nil && IsRateLimited(issueErr) {
			return false, issueErr
		}
		return false, err
	}
	return r.publishRenewal(ctx, attempt, certPEM, keyPEM)
}

// renewalRefused records the CA's refusal. When it names some of the sites,
// they get their own bundles and the bundle of the others is returned.
func (r *Renewer) renewalRefused(ctx context.Context, attempt *renewalAttempt, issueErr error) (*BundleRecord, error) {
	bundle, tenant := attempt.bundle, attempt.tenant
	unlock, err := r.cfg.StateStore.TenantLocks().Lock(ctx, bundle.TenantID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	defer r.lockCerts()()

	if current, err := r.stillCurrent(attempt); err != nil || !current {
		return nil, err
	}
	healthy, failed := splitValidationFailure(bundle, tenant, issueErr)
	if healthy == nil {
		return nil, r.recordRenewalFailure(bundle, issueErr)
	}
	if err := r.cfg.BundleStore.splitBundle(bundle, append(failed, healthy)); err != nil {
		return nil, err
	}
	var errs []error
	for _, child := range failed {
		if err := r.recordRenewalFailure(child, issueErr); err != nil {
			errs = append(errs, err)
		}
	}
	return healthy, errors.Join(errs...)
}

func (r *Renewer) recordRenewalFailure(bundle *BundleRecord, issueErr error) error {
	slog.Warn("renewal failed", "bundle_id", bundle.BundleID, "domains", bundle.Domains, "error", issueErr)
	bundle.ConsecutiveFailures++
	bundle.LastRenewalAttempt = time.Now()

	severity := "warning"
	if time.Until(bundle.ExpiresAt) < 7*24*time.Hour {
		severity = "critical"
	}
	msg := fmt.Sprintf("cert renewal failed for %v: %v", bundle.Domains, issueErr)
	r.addAlert(Alert{Severity: severity, Source: "acme-renewer", Message: msg})
	r.emitEvent(control.Event{
		Type:     "cert_renewal_failed",
		Severity: mapSeverityToEventSeverity(severity),
		Message:  msg,
		Metadata: map[string]string{
			"bundle_id":            bundle.BundleID,
			"domains":              fmt.Sprintf("%v", bundle.Domains),
			"consecutive_failures": fmt.Sprintf("%d", bundle.ConsecutiveFailures),
		},
	})
	if err := r.cfg.BundleStore.Put(bundle); err != nil {
		return fmt.Errorf("store renewal failure for bundle %s: %w", bundle.BundleID, err)
	}
	return nil
}

// publishRenewal installs the renewed pair. Nginx opens the certificate and
// key separately, so publication waits for its readers on the config lock,
// which always comes before the certificate lock.
func (r *Renewer) publishRenewal(ctx context.Context, attempt *renewalAttempt, certPEM, keyPEM []byte) (bool, error) {
	bundle := attempt.bundle
	release, err := r.cfg.StateStore.TenantLocks().Lock(ctx, bundle.TenantID)
	if err != nil {
		return false, err
	}
	defer release()
	unlock := nginx.LockConfigMutation()
	defer unlock()
	defer r.lockCerts()()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if current, err := r.stillCurrent(attempt); err != nil || !current {
		return false, err
	}
	if err := r.cfg.BundleStore.store.Set(renewalActivationBucket, "nginx", []byte{1}); err != nil {
		return false, fmt.Errorf("persist renewal activation: %w", err)
	}

	writeCerts := func() error {
		for _, domain := range bundle.Domains {
			if _, err := provisioner.InstallCertPair(filepath.Join(r.cfg.CertDir, domain), certPEM, keyPEM); err != nil {
				return fmt.Errorf("install cert for %s: %w", domain, err)
			}
		}
		return nil
	}
	if writeErr := writeCerts(); writeErr != nil {
		slog.Warn("renewal cert write failed", "bundle_id", bundle.BundleID, "domains", bundle.Domains, "error", writeErr)
		bundle.ConsecutiveFailures++
		bundle.LastRenewalAttempt = time.Now()

		msg := fmt.Sprintf("cert renewal write failed for %v: %v", bundle.Domains, writeErr)
		r.addAlert(Alert{Severity: "critical", Source: "acme-renewer", Message: msg})
		r.emitEvent(control.Event{
			Type:     "cert_renewal_failed",
			Severity: "error",
			Message:  msg,
			Metadata: map[string]string{
				"bundle_id":            bundle.BundleID,
				"domains":              fmt.Sprintf("%v", bundle.Domains),
				"consecutive_failures": fmt.Sprintf("%d", bundle.ConsecutiveFailures),
			},
		})
		if err := r.cfg.BundleStore.Put(bundle); err != nil {
			return false, errors.Join(writeErr, fmt.Errorf("store renewal write failure for bundle %s: %w", bundle.BundleID, err))
		}
		return false, writeErr
	}

	bundle.IssuedAt = time.Now()
	bundle.ExpiresAt = ParseCertExpiry(certPEM)
	bundle.LastRenewalAttempt = time.Now()
	bundle.ConsecutiveFailures = 0
	if err := r.cfg.BundleStore.Put(bundle); err != nil {
		return true, fmt.Errorf("store renewed bundle %s: %w", bundle.BundleID, err)
	}

	issuer, fingerprint := ParseCertMetadata(certPEM)
	msg := fmt.Sprintf("cert renewed for %v", bundle.Domains)
	r.addAlert(Alert{Severity: "info", Source: "acme-renewer", Message: msg})
	r.emitEvent(control.Event{
		Type:     "cert_renewed",
		Severity: "info",
		Message:  msg,
		Metadata: map[string]string{
			"bundle_id":   bundle.BundleID,
			"domains":     fmt.Sprintf("%v", bundle.Domains),
			"expires_at":  bundle.ExpiresAt.UTC().Format(time.RFC3339),
			"issuer":      issuer,
			"fingerprint": fingerprint,
		},
	})
	return true, nil
}

// staticWebroot is replaced by tests, which cannot write the agent's tree.
var staticWebroot = solver.StaticWebroot

// renewalWebroots maps each domain of the bundle to the webroot its HTTP-01
// challenge is served from: the document root resolved inside the tenant
// home, anchored at that home, or for a static site the agent-owned
// directory its vhost serves challenges from.
func renewalWebroots(homeDir string, domains []*agentv1.Domain, bundleDomains []string) (map[string]solver.Webroot, error) {
	inBundle := make(map[string]bool, len(bundleDomains))
	for _, name := range bundleDomains {
		inBundle[name] = true
	}
	roots := make(map[string]solver.Webroot, len(bundleDomains))
	for _, d := range domains {
		if !inBundle[d.GetName()] {
			continue
		}
		var root solver.Webroot
		var err error
		if d.GetStaticSite() != nil {
			root, err = staticWebroot(d.GetName())
		} else {
			root, err = solver.TenantWebroot(homeDir, d.GetDocumentRoot())
		}
		if err != nil {
			return nil, fmt.Errorf("webroot for %s: %w", d.GetName(), err)
		}
		roots[d.GetName()] = root
		for _, alias := range d.GetAliases() {
			roots[alias] = root
		}
	}
	return roots, nil
}

// DrainAlerts returns and clears all pending alerts.
func (r *Renewer) DrainAlerts() []Alert {
	r.alertsMu.Lock()
	defer r.alertsMu.Unlock()
	alerts := r.alerts
	r.alerts = nil
	return alerts
}

func (r *Renewer) addAlert(a Alert) {
	r.alertsMu.Lock()
	defer r.alertsMu.Unlock()
	// Bound the in-memory list
	if len(r.alerts) < 100 {
		r.alerts = append(r.alerts, a)
	}
}

// emitEvent forwards the event to the configured EventEmitter if one is
// wired. Absence of an emitter is a supported configuration (used by
// tests and by deployments that have not opted into the control
// channel yet), so a missing emitter is silently a no-op.
func (r *Renewer) emitEvent(event control.Event) {
	if r.cfg.EventEmitter == nil {
		return
	}
	r.cfg.EventEmitter.Emit(event)
}

// mapSeverityToEventSeverity translates the alert severity vocabulary
// (info/warning/critical) used by the in-memory alert list into the
// event severity vocabulary (info/warn/error) used on the wire. Any
// unknown input maps to "warn" rather than erroring so an enum
// mismatch never loses the signal.
func mapSeverityToEventSeverity(alertSeverity string) string {
	switch alertSeverity {
	case "info":
		return "info"
	case "warning":
		return "warn"
	case "critical":
		return "error"
	default:
		return "warn"
	}
}

func (r *Renewer) loadDesiredState() (*agentv1.DesiredState, error) {
	data, err := r.cfg.StateStore.Get("desired_state", "current")
	if err != nil {
		return nil, fmt.Errorf("load desired state: %w", err)
	}
	if data == nil {
		return nil, nil
	}
	var ds agentv1.DesiredState
	if err := proto.Unmarshal(data, &ds); err != nil {
		return nil, fmt.Errorf("unmarshal desired state: %w", err)
	}
	return &ds, nil
}

// ParseCertExpiry returns the NotAfter time from a PEM-encoded certificate.
// If parsing fails, it returns 90 days from now as a safe fallback.
// atomicWriteFile writes data to path via a temp file in the same
// directory and a rename, so a reader at any moment sees either the
// previous or the new content — never a partial write. Mode is set
// before the rename. The temp file is removed on any failure.
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("mktemp: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write tmp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close tmp: %w", err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod tmp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

// ParseCertMetadata extracts the issuer Common Name and the SHA-256
// fingerprint of the leaf cert so the panel can display them in the
// admin Domains detail panel. Both are best-effort; a malformed
// PEM returns ("", ""), the renewer treats the empty values as
// "we don't know" and the SPA renders a placeholder.
//
// Fingerprint format: `sha256:<hex>` — matches what `openssl x509
// -fingerprint -sha256` produces with the colon separator stripped,
// prefixed so the panel side can disambiguate from a SHA-1 if we
// ever back-fill that.
func ParseCertMetadata(certPEM []byte) (issuer, fingerprint string) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", ""
	}
	issuer = cert.Issuer.CommonName
	sum := sha256.Sum256(cert.Raw)
	fingerprint = "sha256:" + hex.EncodeToString(sum[:])
	return issuer, fingerprint
}

func ParseCertExpiry(certPEM []byte) time.Time {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return time.Now().Add(90 * 24 * time.Hour)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Now().Add(90 * 24 * time.Hour)
	}
	return cert.NotAfter
}
