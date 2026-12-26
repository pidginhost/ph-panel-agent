package provisioner

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
)

// TenantInfo is the provisioner-facing view of a tenant.
type TenantInfo struct {
	ID       string
	Username string
	Status   string // "active", "suspended"
	HomeDir  string
	UID      int
	GID      int
	Limits   ResourceLimits
	Runtime  RuntimeInfo
	// Revisions is how many earlier versions of each static site the account
	// keeps in its home, nil from a panel that does not know the setting.
	Revisions  *int
	Domains    []DomainInfo
	SpamPolicy MailSpamPolicy

	// Branding is the panel-resolved whitelabel identity used to render
	// the branded "account suspended" placeholder page. nil means the
	// agent renders a generic, unbranded page.
	Branding      *TenantBranding
	TrafficPaused bool

	// Addresses are the account's dedicated IPs; nil means the node's
	// shared address only.
	Addresses *TenantAddresses

	Databases     []DatabaseInfo
	DatabaseUsers []DatabaseUserInfo
	Emails        []EmailInfo
	Subdomains    []SubdomainInfo
	Forwarders    []EmailForwarderInfo
	CronJobs      []CronJobInfo

	// PreviousDatabases is populated during updates, resumes, and periodic
	// reconciliation so the DB provisioner can distinguish a desired-state
	// change from an idempotent re-apply.
	PreviousDatabases     []DatabaseInfo
	PreviousDatabaseUsers []DatabaseUserInfo

	// RemovedDomains lists domains that were in the previous state but not in desired.
	// Populated by the orchestrator during updates so provisioners can clean up.
	RemovedDomains       []DomainInfo
	RemovedDatabases     []DatabaseInfo
	RemovedDatabaseUsers []DatabaseUserInfo
	RemovedEmails        []EmailInfo
	RemovedSubdomains    []SubdomainInfo
	RemovedForwarders    []EmailForwarderInfo
	RemovedCronJobs      []CronJobInfo
}

type ResourceLimits struct {
	CPUQuotaUS          uint64
	CPUPeriodUS         uint64
	MemoryMaxBytes      uint64
	RedisMaxMemoryBytes uint64
	// PageCacheMaxBytes bounds the tenant's nginx page cache on disk.
	// Zero turns the page cache off.
	PageCacheMaxBytes uint64
	IOReadBPS         uint64
	IOWriteBPS        uint64
	PidsMax           uint32
	DiskQuotaBytes    uint64
	// BandwidthKBps caps egress per-connection via nginx's
	// limit_rate. Zero = no cap. Sourced from plan.bandwidth_mb;
	// the panel hook translates MB/month into a steady-state
	// KB/s value (mb / (30*24*3600) * 1024).
	BandwidthKBps       uint32
	OutboundMailPerHour uint32
	// InodesSoft/InodesHard are per-tenant inode caps enforced via
	// setquota's inode columns on VFS home bases. Zero = unlimited.
	// ZFS has no inode quota and ignores these.
	InodesSoft uint64
	InodesHard uint64
	// IOReadIOPS/IOWriteIOPS cap the tenant cgroup's io.max
	// riops=/wiops=. Zero = unlimited (the key is written as max,
	// never as 0, which cgroup v2 would treat as "block all IO").
	IOReadIOPS  uint64
	IOWriteIOPS uint64
	// MaxEntryProcs is the aggregate php-fpm pm.max_children budget
	// across all of the tenant's pools. Zero keeps the built-in
	// aggregate default (10).
	MaxEntryProcs uint32
}

type MailSpamPolicy struct {
	Mode          string
	SubjectPrefix string
	// Allowlist and Blocklist are sender addresses or domains the tenant
	// trusts or rejects outright, independent of the score-based mode.
	// An allowlisted sender bypasses score-based spam actions for this
	// tenant; a blocklisted sender is rejected. Addresses are matched
	// case-insensitively; a bare domain ("example.com") matches any
	// sender at that domain. Blocklist wins if the lists overlap.
	Allowlist []string
	Blocklist []string
	// ScoreThreshold, when > 0, overrides the mode's "add header"
	// (flag-as-spam) action score for this tenant. Zero leaves the
	// mode's default thresholds untouched. The renderer shifts the other
	// action thresholds by the same delta to preserve action ordering.
	ScoreThreshold float64
}

// TenantBranding is the provisioner-facing view of a tenant's effective
// whitelabel branding, mapped from the agentv1.TenantBranding proto. All
// fields are optional; the suspended-page renderer fills sane defaults
// for any that are empty or invalid.
type TenantBranding struct {
	BrandName    string
	LogoURL      string
	PrimaryColor string
	ContactEmail string
	ContactURL   string
}

const (
	MailSpamModeStandard = "standard"
	MailSpamModeStrict   = "strict"
	MailSpamModeRelaxed  = "relaxed"
)

type RuntimeInfo struct {
	Runtime    string
	Version    string
	Entrypoint string
	Env        map[string]string
	Settings   map[string]string
}

type DomainInfo struct {
	Name         string
	DocumentRoot string
	SSLEnabled   bool
	MailRouting  string
	// MailUnverified marks a domain whose ownership the panel has not
	// verified: no local delivery, forwarders, sending as it or DKIM.
	// Its mailboxes stay, so no storage is purged.
	MailUnverified bool
	Aliases        []string
	Redirects      []HTTPRedirectInfo
	ProtectedDirs  []ProtectedDirectoryInfo
	ErrorPages     []ErrorPageInfo
	CustomCert     []byte // Custom cert PEM from core (not persisted)
	CustomKey      []byte // Custom key PEM from core (not persisted)
	DNSRecords     []DNSRecord
	// MTASTSMode is the MTA-STS policy mode for this domain's mail:
	// "none"/"testing"/"enforce". Empty is treated as none.
	MTASTSMode string
	// HotlinkProtection gates embedding of the domain's static assets by
	// Referer. Nil leaves assets openly embeddable.
	HotlinkProtection *HotlinkProtectionInfo
	// IPAccessRules are tenant-managed nginx allow/deny rules applied at
	// the server level. Application-layer, tenant-scoped — distinct from
	// CSM's host-wide nftables blocking.
	IPAccessRules []IPAccessRuleInfo
	// DirectoryIndexMode is the whole-site autoindex (directory listing)
	// control: "default" (nginx default = off), "enabled", or "disabled".
	// Empty is treated as "default".
	DirectoryIndexMode string
	// DirectoryIndexRules are per-path overrides of DirectoryIndexMode,
	// rendered as nginx location blocks. The longest matching path wins.
	DirectoryIndexRules []DirectoryIndexRuleInfo
	// PHPVersion is the per-domain PHP version override (MultiPHP).
	// Empty inherits the tenant's Runtime.Version. Only meaningful when
	// the tenant runtime family is php; resolve through
	// EffectivePHPVersion, never read directly.
	PHPVersion string
	// WAFMode is the per-domain ModSecurity mode: "" or "off" (no
	// WAF), "on" (blocking), "detect" (DetectionOnly). Resolve through
	// NormalizeWAFMode, never read directly. Subdomains follow their
	// parent domain via SubdomainWAFMode.
	WAFMode string
	// SOAMName is the SOA MNAME the DNS provisioner writes for this
	// domain's zone. Untrusted panel input; empty keeps the current MNAME.
	SOAMName string
	// StaticSite, when set, serves the domain as a static site whatever the
	// tenant's runtime. DocumentRoot must then be StaticDocumentRoot(Site).
	StaticSite *StaticSiteInfo
	// CanonicalName is the domain or one of its aliases; the other names
	// redirect to it. Empty serves all.
	CanonicalName string
	// SiteRules are the domain's own headers, denied paths, front
	// controllers and asset caching. Untrusted panel input; a static site
	// ignores them.
	SiteRules SiteRulesInfo
	// PageCache turns on nginx's page cache for the domain's PHP pages.
	// Resolve through DomainPageCache, never read directly.
	PageCache bool
}

// SiteRulesInfo holds a domain's own rules. Paths are exact or end in "/*".
type SiteRulesInfo struct {
	Headers          []SiteHeaderRuleInfo
	DenyPaths        []string
	FrontControllers []FrontControllerInfo
	AssetCache       bool
}

// SiteHeaderRuleInfo sets response headers for the requests under Path.
type SiteHeaderRuleInfo struct {
	Path   string
	Values []SiteHeaderInfo
}

// SiteHeaderInfo is one header name with its value.
type SiteHeaderInfo struct {
	Name, Value string
}

// FrontControllerInfo sends requests under Path for missing files to Script.
type FrontControllerInfo struct {
	Path, Script string
}

// StaticSiteInfo marks a domain served as a static site.
type StaticSiteInfo struct {
	// SPAMode is the panel's client-side routing choice: on, off or auto.
	SPAMode string
	// ReleaseID is the version the panel considers live.
	ReleaseID string
	// Site is the folder under sites/: the domain itself, or the target of
	// a parked domain. Untrusted panel input.
	Site string
	// Placeholder keeps the site off the tenant's tree before the first deploy.
	Placeholder bool
}

// StaticDocumentRoot is the home-relative document root of a static site:
// the link to its live version.
func StaticDocumentRoot(site string) string {
	return "sites/" + site + "/current"
}

// HotlinkProtectionInfo describes a domain's referer gate. When Enabled
// is false (or there are no ProtectedExtensions) the agent renders no
// gate and assets stay openly embeddable.
type HotlinkProtectionInfo struct {
	Enabled bool
	// AllowedHosts are extra referer hostnames permitted to embed the
	// protected assets, on top of the domain and its aliases (always
	// allowed via nginx server_names).
	AllowedHosts []string
	// ProtectedExtensions are lowercase file extensions without the dot
	// (jpg, png, mp4). Executable extensions are rejected.
	ProtectedExtensions []string
	// AllowEmptyReferer permits requests with no Referer header (direct
	// hits / bookmarks).
	AllowEmptyReferer bool
	// RedirectURL, when set, sends blocked requests to an absolute
	// http(s) URL instead of returning 403.
	RedirectURL string
}

// IPAccessRuleInfo is one nginx allow/deny rule applied at the server
// level for a domain. Action is "allow" or "deny"; CIDR is an IP or CIDR.
type IPAccessRuleInfo struct {
	CIDR   string
	Action string
}

// DirectoryIndexRuleInfo overrides the whole-site directory listing for a
// path prefix. Path is document-root-relative ("/downloads"); Mode is
// "enabled" (autoindex on, front-controller fallback suppressed) or
// "disabled" (autoindex off).
type DirectoryIndexRuleInfo struct {
	Path string
	Mode string
}

// ErrUnsafeDocumentRoot marks a document root that would leave the tenant
// home or that nginx or php-fpm would parse as configuration syntax.
var ErrUnsafeDocumentRoot = errors.New("unsafe document root")

// documentRootUnsafeChars are the characters nginx reads as syntax inside an
// unquoted directive argument: statement end, block delimiters, quoting,
// comments, variables and escapes.
const documentRootUnsafeChars = ";{}'\"#$\\"

// ResolveDocumentRoot returns the absolute directory a tenant domain serves
// from. A relative root resolves under homeDir and an empty one defaults to
// public_html; an absolute root is accepted only when it already sits below
// homeDir. The result is written verbatim into nginx and php-fpm configs and
// used by root-run code (chcon, ACME webroots), so a root that contains ".."
// or whitespace, control or nginx syntax characters, or that resolves to the
// home itself or anywhere outside it, is rejected with ErrUnsafeDocumentRoot.
func ResolveDocumentRoot(homeDir, documentRoot string) (string, error) {
	if err := validateDocumentRootPath(homeDir); err != nil {
		return "", fmt.Errorf("tenant home: %w", err)
	}
	home := filepath.Clean(homeDir)
	if homeDir == "" || !filepath.IsAbs(home) || home == string(filepath.Separator) {
		return "", fmt.Errorf("%w: tenant home %q is not an absolute directory", ErrUnsafeDocumentRoot, homeDir)
	}
	root := strings.TrimSpace(documentRoot)
	if root == "" {
		return filepath.Join(home, "public_html"), nil
	}
	if err := validateDocumentRootPath(root); err != nil {
		return "", err
	}
	resolved := filepath.Join(home, root)
	if filepath.IsAbs(root) {
		resolved = filepath.Clean(root)
	}
	rel, err := filepath.Rel(home, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q is not inside tenant home %s", ErrUnsafeDocumentRoot, documentRoot, home)
	}
	return resolved, nil
}

func validateDocumentRootPath(path string) error {
	for _, r := range path {
		if unicode.IsControl(r) || unicode.IsSpace(r) || strings.ContainsRune(documentRootUnsafeChars, r) {
			return fmt.Errorf("%w: %q contains a whitespace, control or nginx syntax character", ErrUnsafeDocumentRoot, path)
		}
	}
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == ".." {
			return fmt.Errorf("%w: %q contains a .. segment", ErrUnsafeDocumentRoot, path)
		}
	}
	return nil
}

// PHPFPMLogPath is a tenant's php-fpm error log. php-fpm runs as the tenant
// (inside nsjail, or dropped by the direct launcher) and opens this file
// itself, so it stays in the tenant-owned <home>/logs. Logs that root-run nginx writes live in the
// root-owned domlogs tree instead (internal/domlogs).
func PHPFPMLogPath(homeDir string) string {
	return filepath.Join(homeDir, "logs", "php-fpm.log")
}

// RuntimeLogPath is the log that takes what a tenant's node or python app
// prints. The app writes to it itself, like php-fpm to its log.
func RuntimeLogPath(homeDir string) string {
	return filepath.Join(homeDir, "logs", "runtime.log")
}

const (
	MailRoutingLocal  = "local"
	MailRoutingRemote = "remote"
)

// DNSRecord represents a single DNS record within a zone.
type DNSRecord struct {
	Name string // "@", "www", "mail", "_dmarc"
	Type string // "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"
	Data string // "192.168.1.1", "10 mail.example.com."
	TTL  uint32 // 0 = zone default
}

// HTTPRedirectInfo is a tenant-managed nginx redirect under a domain.
type HTTPRedirectInfo struct {
	SourcePath   string
	TargetURL    string
	StatusCode   uint32
	PreservePath bool
}

type ProtectedDirectoryInfo struct {
	Path  string
	Realm string
	Users []ProtectedDirectoryUserInfo
}

type ProtectedDirectoryUserInfo struct {
	Username     string
	PasswordHash string
}

// ErrorPageInfo is a tenant-managed custom error page. The agent
// serves Content for the matching HTTP StatusCode via nginx
// error_page. Empty Content clears the override.
type ErrorPageInfo struct {
	StatusCode uint32
	Content    string
}

type DatabaseInfo struct {
	Name     string
	Engine   string // "mariadb", "postgresql", "mysql"
	Username string
	Password string // Transient — used for CREATE, then discarded
}

type DatabaseGrantInfo struct {
	DatabaseName string
	Privileges   []string
}

type DatabaseUserInfo struct {
	Username string
	Engine   string // "mariadb", "postgresql", "mysql"
	Password string // Transient — used for CREATE/password rotation
	Grants   []DatabaseGrantInfo
}

type EmailInfo struct {
	Address              string
	PasswordHash         string
	QuotaBytes           uint64
	AutoresponderEnabled bool
	AutoresponderSubject string
	AutoresponderBody    string
	Filters              []MailFilterInfo
	// Suspension flags; see agent.v1.EmailAccount. Each withdraws one part
	// of the mailbox's service, independently of the others.
	LoginSuspended    bool
	IncomingSuspended bool
	OutgoingSuspended bool
}

type MailFilterInfo struct {
	ID          string
	Name        string
	Enabled     bool
	Field       string
	Operator    string
	Value       string
	Action      string
	Destination string
}

// SubdomainInfo is a web-facing vhost whose zone is owned by a parent
// domain. The agent treats a subdomain as its own vhost: separate
// document root, independent SSL, independent lifecycle events. The
// parent ID is not carried here; MultiPHP routing infers the parent by
// longest FQDN suffix so the subdomain follows its effective PHP version.
type SubdomainInfo struct {
	// Name is the fully-qualified subdomain, e.g. "blog.example.com".
	Name         string
	DocumentRoot string
	SSLEnabled   bool
	CustomCert   []byte
	CustomKey    []byte
}

// EmailForwarderInfo is one entry in the Postfix virtual_alias_maps
// file — Source (mail lands here) forwards to Destination. Both
// addresses are fully qualified.
type EmailForwarderInfo struct {
	Source      string
	Destination string
}

// CronJobInfo is one tenant-owned scheduled task rendered by the cron
// provisioner into a root-owned /etc/cron.d/phpanel-<username> file.
type CronJobInfo struct {
	ID       string
	Schedule string
	Command  string
	Comment  string
	Enabled  bool
}

// Result is what a provisioner returns after an operation.
type Result struct {
	Changed  int
	Messages []string
}

// Provisioner is the interface all provisioners implement.
type Provisioner interface {
	Name() string
	Provision(ctx context.Context, tenant *TenantInfo) (*Result, error)
	Deprovision(ctx context.Context, tenant *TenantInfo) (*Result, error)
	Suspend(ctx context.Context, tenant *TenantInfo) (*Result, error)
	Resume(ctx context.Context, tenant *TenantInfo) (*Result, error)
	Validate(ctx context.Context) error
}
