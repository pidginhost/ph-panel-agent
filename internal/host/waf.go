package host

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// WAFModsecDir is the agent-owned ModSecurity config tree the web
// provisioner's per-domain rule files include from. A versioned readiness
// marker inside this tree signals that the host can serve WAF-enabled vhosts;
// the web provisioner fails closed when a domain requests the WAF and the
// marker or any managed file is missing.
const WAFModsecDir = "/etc/nginx/modsec/phpanel"

// wafReadyMarker is published only after package artifacts and every managed
// config file have converged. The web provisioner requires it before rendering
// a WAF-enabled vhost, so an interrupted bootstrap cannot expose a partial tree
// as ready.
const (
	wafReadyMarker        = ".ready"
	wafReadyMarkerContent = "phpanel-waf-v1\n"
)

// wafAuditLogPath is where ModSecurity writes its audit log. It is
// the path CSM's nginx platform profile already watches, so enabling
// the WAF lights up CSM's event correlation, nftables escalation and
// panel finding delivery without any new wiring.
const wafAuditLogPath = "/var/log/nginx/modsec_audit.log"

// wafDebianPackages provide libmodsecurity, the nginx connector
// module (self-enabling via modules-enabled) and the OWASP Core Rule
// Set. RHEL-family has no packaged nginx connector; WAF support there
// is deferred until self-built packages are published on the mirrors
// (the nsjail packaging precedent).
var wafDebianPackages = []string{"libnginx-mod-http-modsecurity", "modsecurity-crs"}

// csmRulePack is the vendored CSM SecLang rule pack (see the file
// header for provenance and refresh policy).
//
//go:embed waf/csm-pack.conf
var csmRulePack []byte

// wafBaseConfig imports the distro's complete ModSecurity baseline (request
// body processors, parser-error handling, limits, and the packaged Unicode
// map) and overrides only the PH Panel/CSM audit-log contract. It deliberately
// does NOT set SecRuleEngine: the engine mode is applied after this include by
// each domain's rules file.
const wafBaseConfig = `# Managed by phpanel-agent. Do not edit; changes are overwritten.
Include /etc/nginx/modsecurity.conf
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts AHZ
SecAuditLogType Serial
SecAuditLog ` + wafAuditLogPath + `
SecStatusEngine Off
`

// wafCRSConfig chains the distro OWASP CRS into per-domain rule
// files. The paths are the debian-family modsecurity-crs package
// layout; nginx -t validates them at enable time, so a layout drift
// fails the provision visibly instead of serving unprotected.
const wafCRSConfig = `# Managed by phpanel-agent. Do not edit; changes are overwritten.
Include /etc/modsecurity/crs/crs-setup.conf
Include /usr/share/modsecurity-crs/rules/*.conf
`

// packageInstaller is the narrow platform slice ensureWAF needs.
type packageInstaller interface {
	InstallPackages(ctx context.Context, packages ...string) error
}

// wafHostLayout names artifacts owned by the Debian/Ubuntu connector and CRS
// packages. DebianProvider intentionally ignores unavailable package names, so
// InstallPackages returning nil alone is not proof that the WAF is usable.
type wafHostLayout struct {
	moduleConfig string
	moduleBinary string
	vendorConfig string
	unicodeMap   string
	crsSetup     string
	crsInitRule  string
}

var debianWAFHostLayout = wafHostLayout{
	moduleConfig: "/etc/nginx/modules-enabled/50-mod-http-modsecurity.conf",
	moduleBinary: "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so",
	vendorConfig: "/etc/nginx/modsecurity.conf",
	unicodeMap:   "/etc/nginx/unicode.mapping",
	crsSetup:     "/etc/modsecurity/crs/crs-setup.conf",
	crsInitRule:  "/usr/share/modsecurity-crs/rules/REQUEST-901-INITIALIZATION.conf",
}

func (layout wafHostLayout) requiredFiles() []string {
	return []string{
		layout.moduleConfig,
		layout.moduleBinary,
		layout.vendorConfig,
		layout.unicodeMap,
		layout.crsSetup,
		layout.crsInitRule,
	}
}

func (layout wafHostLayout) validate() error {
	for _, path := range layout.requiredFiles() {
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("WAF package artifact %s: %w", path, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("WAF package artifact %s is not a regular file", path)
		}
		if info.Size() == 0 {
			return fmt.Errorf("WAF package artifact %s is empty", path)
		}
	}
	return nil
}

func wafBootstrapEnabled(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "modsecurity":
		return true
	default:
		return false
	}
}

func invalidateWAFReady(modsecDir string) error {
	readyPath := filepath.Join(modsecDir, wafReadyMarker)
	if err := os.Remove(readyPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove WAF readiness marker: %w", err)
	}
	return nil
}

// ensureWAF prepares the host for per-domain nginx ModSecurity:
// engine + CRS packages and the agent-owned config tree. Debian
// family only; on other platforms it invalidates readiness so
// per-domain WAF requests fail closed at vhost render time instead.
func ensureWAF(ctx context.Context, installer packageInstaller, platformID, modsecDir string) error {
	return ensureWAFWithLayout(ctx, installer, platformID, modsecDir, debianWAFHostLayout)
}

func ensureWAFWithLayout(ctx context.Context, installer packageInstaller, platformID, modsecDir string, layout wafHostLayout) error {
	if platformID != "debian" {
		return invalidateWAFReady(modsecDir)
	}
	if err := invalidateWAFReady(modsecDir); err != nil {
		return fmt.Errorf("clear WAF readiness marker: %w", err)
	}
	if err := installer.InstallPackages(ctx, wafDebianPackages...); err != nil {
		return fmt.Errorf("install WAF packages: %w", err)
	}
	readyPath := filepath.Join(modsecDir, wafReadyMarker)
	if err := layout.validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(modsecDir, 0755); err != nil { // #nosec G301 -- nginx workers must traverse to include the rule files
		return fmt.Errorf("create modsec dir: %w", err)
	}
	if err := os.Chmod(modsecDir, 0755); err != nil { // #nosec G302 -- nginx must traverse the managed rules tree
		return fmt.Errorf("set modsec dir permissions: %w", err)
	}
	files := []struct {
		name    string
		content []byte
	}{
		{name: "crs.conf", content: []byte(wafCRSConfig)},
		{name: "csm-pack.conf", content: csmRulePack},
		{name: "modsecurity.conf", content: []byte(wafBaseConfig)},
	}
	for _, file := range files {
		path := filepath.Join(modsecDir, file.name)
		if _, err := writeIfChanged(path, file.content, 0644); err != nil {
			return fmt.Errorf("write %s: %w", file.name, err)
		}
	}
	if _, err := writeIfChanged(readyPath, []byte(wafReadyMarkerContent), 0644); err != nil {
		return fmt.Errorf("publish WAF readiness marker: %w", err)
	}
	return nil
}
