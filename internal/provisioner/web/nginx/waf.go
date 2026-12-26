package nginx

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// DefaultModsecDir is the agent-owned ModSecurity tree prepared by
// host bootstrap (base engine config, OWASP CRS chain, vendored CSM
// rule pack). Per-domain rule files live under its domains/
// subdirectory. Host bootstrap writes the same path; keeping the
// constant here lets the render path stay free of host imports.
const DefaultModsecDir = "/etc/nginx/modsec/phpanel"

// wafMaxBodyMiB is the largest request body a site with a blocking WAF takes.
// ModSecurity needs about six times the body in memory: 400 MB were measured
// for one upload of 60 MB.
const wafMaxBodyMiB = 64

// wafReadyMarker is atomically published by host bootstrap after package
// artifacts and all managed WAF files have converged.
const (
	wafReadyMarker        = ".ready"
	wafReadyMarkerContent = "phpanel-waf-v1\n"
)

var wafManagedBaseFiles = []string{
	"modsecurity.conf",
	"crs.conf",
	"csm-pack.conf",
}

// validateWAFDomainName keeps untrusted desired-state names safe for both the
// per-domain filesystem namespace and SecWebAppId. The panel normally sends
// canonical ASCII DNS names, but the agent is the final trust boundary before
// root-owned files and nginx configuration are touched.
func validateWAFDomainName(fqdn string) error {
	// The flat rules namespace appends ".conf" to the name. Keep the final
	// component within the ubiquitous 255-byte NAME_MAX before any mutation.
	const maxWAFDomainNameLen = 255 - len(".conf")
	if len(fqdn) > maxWAFDomainNameLen {
		return fmt.Errorf("invalid WAF domain name")
	}
	if err := validateHostname(fqdn); err != nil {
		return fmt.Errorf("invalid WAF domain name: %w", err)
	}
	return nil
}

// validateHostname checks DNS syntax without imposing a filename length limit.
// Aliases appear only in server_name, so they may use the full DNS name length.
func validateHostname(fqdn string) error {
	name := strings.TrimSuffix(fqdn, ".")
	if name == "" || strings.HasSuffix(name, ".") || len(name) > 253 {
		return fmt.Errorf("invalid hostname")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || !isASCIILetterOrDigit(label[0]) ||
			!isASCIILetterOrDigit(label[len(label)-1]) {
			return fmt.Errorf("invalid hostname")
		}
		for i := 1; i < len(label)-1; i++ {
			if !isASCIILetterOrDigit(label[i]) && label[i] != '-' {
				return fmt.Errorf("invalid hostname")
			}
		}
	}
	return nil
}

func isASCIILetterOrDigit(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9'
}

// wafRulesFilePath returns the per-vhost ModSecurity rules file for a
// FQDN. The flat FQDN keying matches the vhost conf namespace, so the
// same removed-domain lists drive both cleanups.
func wafRulesFilePath(modsecDir, fqdn string) string {
	return filepath.Join(modsecDir, "domains", fqdn+".conf")
}

// renderWAFRulesFile produces the per-vhost rules file: the engine
// mode plus the shared include chain. Off never produces a file — the
// caller removes any stale one instead.
func renderWAFRulesFile(mode, modsecDir, fqdn string) (string, error) {
	if err := validateWAFDomainName(fqdn); err != nil {
		return "", err
	}
	var engine, bodyLimit string
	switch mode {
	case provisioner.WAFModeOn:
		engine = "On"
		bodyLimit = fmt.Sprintf("SecRequestBodyLimit %d\n", wafMaxBodyMiB<<20)
	case provisioner.WAFModeDetect:
		engine = "DetectionOnly"
	default:
		return "", fmt.Errorf("no rules file for WAF mode %q", mode)
	}
	return fmt.Sprintf(`# Managed by phpanel-agent — do not edit manually
Include %s
SecRuleEngine %s
%sSecWebAppId %q
Include %s
Include %s
`, filepath.Join(modsecDir, "modsecurity.conf"),
		engine,
		bodyLimit,
		fqdn,
		filepath.Join(modsecDir, "crs.conf"),
		filepath.Join(modsecDir, "csm-pack.conf"),
	), nil
}

// ensureWAFBase verifies host bootstrap prepared the ModSecurity tree
// and creates the domains/ subdirectory. Called only when a tenant
// vhost actually requests the WAF.
func (p *Provisioner) ensureWAFBase() error {
	if err := checkWAFBaseReady(p.modsecDir); err != nil {
		return err
	}
	domainsDir := filepath.Join(p.modsecDir, "domains")
	domainsInfo, err := os.Lstat(domainsDir)
	switch {
	case os.IsNotExist(err):
		if err := os.Mkdir(domainsDir, 0755); err != nil { // #nosec G301 -- nginx workers must traverse to include rule files
			return fmt.Errorf("create WAF domains dir: %w", err)
		}
	case err != nil:
		return fmt.Errorf("inspect WAF domains dir: %w", err)
	case !domainsInfo.IsDir():
		return fmt.Errorf("WAF domains dir %s is not a directory", domainsDir)
	}
	if err := os.Chmod(domainsDir, 0755); err != nil { // #nosec G302 -- nginx must traverse the generated rules directory
		return fmt.Errorf("set WAF domains dir permissions: %w", err)
	}
	return nil
}

// WAFAvailable reports whether this host can serve per-domain ModSecurity.
// It is the read-only half of the same check the vhost renderer fails closed
// on, so the capability the agent reports to the panel and the condition the
// renderer enforces can never drift apart: if this returns false, asking the
// node for a WAF mode other than "off" would fail provisioning.
//
// Unlike ensureWAFBase it creates nothing — it answers a heartbeat, not a
// provisioning request.
func WAFAvailable(modsecDir string) bool {
	return checkWAFBaseReady(modsecDir) == nil
}

// checkWAFBaseReady verifies host bootstrap published a current readiness
// marker and every managed base file the generated rule files include.
func checkWAFBaseReady(modsecDir string) error {
	markerPath := filepath.Join(modsecDir, wafReadyMarker)
	markerInfo, err := os.Lstat(markerPath)
	if err != nil {
		return fmt.Errorf("WAF requested but readiness marker %s is unavailable "+
			"(unsupported platform or host bootstrap has not prepared ModSecurity): %w",
			markerPath, err)
	}
	if !markerInfo.Mode().IsRegular() {
		return fmt.Errorf("WAF requested but readiness marker %s is not a regular file", markerPath)
	}
	marker, err := os.ReadFile(markerPath) // #nosec G304 -- modsecDir is an agent-controlled path
	if err != nil {
		return fmt.Errorf("WAF requested but readiness marker %s is unavailable "+
			"(unsupported platform or host bootstrap has not prepared ModSecurity): %w",
			markerPath, err)
	}
	if string(marker) != wafReadyMarkerContent {
		return fmt.Errorf("WAF requested but readiness marker %s is invalid", markerPath)
	}
	for _, name := range wafManagedBaseFiles {
		path := filepath.Join(modsecDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("WAF requested but managed base file %s is unavailable: %w", path, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("WAF requested but managed base file %s is not a regular file", path)
		}
		if info.Size() == 0 {
			return fmt.Errorf("WAF requested but managed base file %s is empty", path)
		}
	}
	return nil
}

// writeWAFRulesFile renders and persists the per-vhost rules file and reports
// whether it repaired drift.
func (p *Provisioner) writeWAFRulesFile(change *ConfigChange, fqdn, mode string) (bool, error) {
	content, err := renderWAFRulesFile(mode, p.modsecDir, fqdn)
	if err != nil {
		return false, err
	}
	domainsDir := filepath.Join(p.modsecDir, "domains")
	info, err := os.Lstat(domainsDir)
	if err != nil {
		return false, fmt.Errorf("inspect WAF domains dir: %w", err)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("WAF domains dir %s is not a directory", domainsDir)
	}
	path := wafRulesFilePath(p.modsecDir, fqdn)
	changed, err := change.Write(path, []byte(content), 0o644)
	if err != nil {
		return false, fmt.Errorf("write WAF rules for %s: %w", fqdn, err)
	}
	return changed, nil
}

// removeWAFRulesFile prunes a vhost's rules file and reports whether it
// removed one; absence is a no-op.
func (p *Provisioner) removeWAFRulesFile(change *ConfigChange, fqdn string) (bool, error) {
	if err := validateWAFDomainName(fqdn); err != nil {
		return false, err
	}
	domainsDir := filepath.Join(p.modsecDir, "domains")
	info, err := os.Lstat(domainsDir)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect WAF domains dir: %w", err)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("WAF domains dir %s is not a directory", domainsDir)
	}
	removed, err := change.Remove(wafRulesFilePath(p.modsecDir, fqdn))
	if err != nil {
		return false, fmt.Errorf("remove WAF rules for %s: %w", fqdn, err)
	}
	return removed, nil
}

// validateTenantWAFDomainNames checks every name that the WAF lifecycle may
// turn into a root-owned path. It runs before any provision/deprovision
// mutation so one malformed later entry cannot leave earlier entries partly
// applied.
func validateTenantWAFDomainNames(tenant *provisioner.TenantInfo) error {
	if tenant == nil {
		return fmt.Errorf("validate WAF domains: tenant is nil")
	}
	tests := []struct {
		kind  string
		names []string
	}{
		{kind: "domain", names: domainNames(tenant.Domains)},
		{kind: "subdomain", names: subdomainNames(tenant.Subdomains)},
		{kind: "removed domain", names: domainNames(tenant.RemovedDomains)},
		{kind: "removed subdomain", names: subdomainNames(tenant.RemovedSubdomains)},
	}
	for _, test := range tests {
		for i, name := range test.names {
			if err := validateWAFDomainName(name); err != nil {
				return fmt.Errorf("%s at index %d: %w", test.kind, i, err)
			}
		}
	}
	return nil
}

func domainNames(domains []provisioner.DomainInfo) []string {
	names := make([]string, len(domains))
	for i := range domains {
		names[i] = domains[i].Name
	}
	return names
}

func subdomainNames(subdomains []provisioner.SubdomainInfo) []string {
	names := make([]string, len(subdomains))
	for i := range subdomains {
		names[i] = subdomains[i].Name
	}
	return names
}

func (p *Provisioner) preflightWAF(tenant *provisioner.TenantInfo) error {
	if err := validateTenantWAFDomainNames(tenant); err != nil {
		return err
	}
	wantsWAF, err := provisioner.TenantWantsWAF(tenant)
	if err != nil {
		return err
	}
	if wantsWAF {
		return p.ensureWAFBase()
	}
	return nil
}

// ValidateWAFVHostReady verifies that an independently rendered vhost can
// safely reference its current per-domain rules file. The SSL provisioner
// calls this before it rewrites a vhost after certificate installation; the
// web provisioner remains the sole owner that creates or removes rule files.
func ValidateWAFVHostReady(modsecDir string, domain provisioner.DomainInfo) error {
	if err := validateWAFDomainName(domain.Name); err != nil {
		return fmt.Errorf("validate WAF vhost %q: %w", domain.Name, err)
	}
	mode, err := provisioner.NormalizeWAFMode(domain.WAFMode)
	if err != nil {
		return fmt.Errorf("validate WAF vhost %s: %w", domain.Name, err)
	}
	if mode == provisioner.WAFModeOff {
		return nil
	}
	p := &Provisioner{modsecDir: modsecDir}
	if err := p.ensureWAFBase(); err != nil {
		return fmt.Errorf("validate WAF vhost %s: %w", domain.Name, err)
	}
	expected, err := renderWAFRulesFile(mode, modsecDir, domain.Name)
	if err != nil {
		return fmt.Errorf("validate WAF vhost %s: %w", domain.Name, err)
	}
	path := wafRulesFilePath(modsecDir, domain.Name)
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("WAF rules for %s are unavailable: %w", domain.Name, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("WAF rules for %s are not a regular file", domain.Name)
	}
	content, err := os.ReadFile(path) // #nosec G304 -- domain name and managed root were validated above
	if err != nil {
		return fmt.Errorf("read WAF rules for %s: %w", domain.Name, err)
	}
	if !bytes.Equal(content, []byte(expected)) || info.Mode().Perm() != 0644 {
		return fmt.Errorf("WAF rules for %s do not match the requested mode", domain.Name)
	}
	return nil
}

// writeManagedFileAtomically installs content at path and reports
// whether it differed from what was already there.
//
// The reconciler re-applies desired state every tick, so an
// unconditional write made every pass look like corrected drift: nginx
// reloaded and a drift_fixed event fired every reconcile interval on
// every node. Delegating to provisioner.WriteFileIfChanged keeps the
// atomic-rename behaviour nginx needs (it must never read a partial
// vhost) while making "changed" mean what the caller assumes.
func writeManagedFileAtomically(path string, content []byte, mode os.FileMode) (bool, error) {
	return provisioner.WriteFileIfChanged(path, content, mode)
}
