package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (c *Config) Validate() error {
	if err := c.validateProfile(); err != nil {
		return err
	}
	if !c.Registered {
		if c.Bootstrap.Token == "" {
			return fmt.Errorf("bootstrap.token is required (agent not yet registered)")
		}
		if c.Bootstrap.CoreCAFingerprint == "" {
			return fmt.Errorf("bootstrap.core_ca_fingerprint is required (agent not yet registered)")
		}
	}
	if c.CertsDir == "" {
		return fmt.Errorf("certs_dir is required")
	}
	if c.State.Path == "" {
		return fmt.Errorf("state.path is required")
	}
	if err := c.ValidateStateKeyPath(); err != nil {
		return err
	}
	if strings.TrimSpace(c.Reconciliation.Interval) == "" {
		return fmt.Errorf("reconciliation.interval is required")
	}
	if recInterval, err := time.ParseDuration(c.Reconciliation.Interval); err != nil {
		return fmt.Errorf("invalid reconciliation.interval %q: %w", c.Reconciliation.Interval, err)
	} else if recInterval <= 0 {
		return fmt.Errorf("reconciliation.interval must be positive, got %s", recInterval)
	}
	if strings.TrimSpace(c.State.IdempotencyTTL) == "" {
		return fmt.Errorf("state.idempotency_ttl is required")
	}
	if ttl, err := time.ParseDuration(c.State.IdempotencyTTL); err != nil {
		return fmt.Errorf("invalid state.idempotency_ttl %q: %w", c.State.IdempotencyTTL, err)
	} else if ttl <= 0 {
		return fmt.Errorf("state.idempotency_ttl must be positive, got %s", ttl)
	}
	if iv := strings.TrimSpace(c.State.SnapshotInterval); iv != "" {
		if d, err := time.ParseDuration(iv); err != nil {
			return fmt.Errorf("invalid state.snapshot_interval %q: %w", c.State.SnapshotInterval, err)
		} else if d < 0 {
			return fmt.Errorf("state.snapshot_interval must not be negative, got %s", d)
		}
	}
	if strings.TrimSpace(c.Observability.HealthCheckInterval) != "" {
		interval, err := time.ParseDuration(c.Observability.HealthCheckInterval)
		if err != nil {
			return fmt.Errorf("invalid observability.health_check_interval %q: %w", c.Observability.HealthCheckInterval, err)
		}
		if interval <= 0 {
			return fmt.Errorf("observability.health_check_interval must be positive, got %s", interval)
		}
	}
	if c.Server.Listen == "" {
		return fmt.Errorf("server.listen is required")
	}
	// applyStaticProfile turns these services off whatever the file says. DNS
	// is not one of them: validateProfile checks it for static nodes.
	static := c.IsStatic()
	if !static {
		if err := c.validateDAV(); err != nil {
			return err
		}
	}
	if c.Metrics.Listen == "" {
		return fmt.Errorf("metrics.listen is required")
	}
	switch strings.ToLower(strings.TrimSpace(c.Provisioners.Web)) {
	case "", "nginx":
	default:
		return fmt.Errorf("unsupported provisioners.web %q", c.Provisioners.Web)
	}
	if !static {
		if err := c.validateDNSAndDB(); err != nil {
			return err
		}
	}
	dbClusterRole := strings.ToLower(strings.TrimSpace(c.DBCluster.Role))
	switch dbClusterRole {
	case "", "standalone", "member":
	default:
		return fmt.Errorf("unsupported db_cluster.role %q", c.DBCluster.Role)
	}
	if dbClusterRole == "member" {
		if len(c.Provisioners.DB) != 1 || strings.ToLower(strings.TrimSpace(c.Provisioners.DB[0])) != "postgresql" {
			return fmt.Errorf("db_cluster.role %q requires provisioners.db to contain only postgresql", c.DBCluster.Role)
		}
	}
	if !static {
		if err := c.validateMail(); err != nil {
			return err
		}
	}
	csm := strings.ToLower(strings.TrimSpace(c.Provisioners.Security.CSM))
	switch csm {
	case "", "none", "csm":
	default:
		return fmt.Errorf("unsupported provisioners.security.csm %q", c.Provisioners.Security.CSM)
	}
	waf := strings.ToLower(strings.TrimSpace(c.Provisioners.Security.WAF))
	switch waf {
	case "", "modsecurity", "off":
	default:
		return fmt.Errorf("unsupported provisioners.security.waf %q", c.Provisioners.Security.WAF)
	}
	if c.Control.Enabled {
		if strings.TrimSpace(c.Control.PanelEndpoint) == "" {
			return fmt.Errorf("control.panel_endpoint is required when control.enabled is true")
		}
		interval, err := time.ParseDuration(c.Control.HeartbeatInterval)
		if err != nil {
			return fmt.Errorf("invalid control.heartbeat_interval %q: %w", c.Control.HeartbeatInterval, err)
		}
		if interval <= 0 {
			return fmt.Errorf("control.heartbeat_interval must be positive, got %s", interval)
		}
		timeout, err := time.ParseDuration(c.Control.HeartbeatTimeout)
		if err != nil {
			return fmt.Errorf("invalid control.heartbeat_timeout %q: %w", c.Control.HeartbeatTimeout, err)
		}
		if timeout <= 0 {
			return fmt.Errorf("control.heartbeat_timeout must be positive, got %s", timeout)
		}
		if timeout > interval {
			return fmt.Errorf("control.heartbeat_timeout %s must not exceed control.heartbeat_interval %s", timeout, interval)
		}
		if c.Control.EventOutboxSize <= 0 {
			return fmt.Errorf("control.event_outbox_size must be positive, got %d", c.Control.EventOutboxSize)
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.SSL.ACME.Challenge)) {
	case "", "http-01", "dns-01":
	default:
		return fmt.Errorf("unsupported ssl.acme.challenge %q (http-01 or dns-01)", c.SSL.ACME.Challenge)
	}
	// The panel can push the account email later, so the custom directory
	// is checked even while no local email is set.
	if err := c.SSL.ACME.validateDirectory(); err != nil {
		return err
	}
	if c.SSL.ACME.Email != "" {
		switch strings.ToLower(strings.TrimSpace(c.SSL.ACME.Provider)) {
		case "", "letsencrypt", "letsencrypt-staging", "zerossl", ACMEProviderCustom:
		default:
			return fmt.Errorf("unsupported ssl.acme.provider %q", c.SSL.ACME.Provider)
		}
		if c.SSL.ACME.RenewalInterval != "" {
			if _, err := time.ParseDuration(c.SSL.ACME.RenewalInterval); err != nil {
				return fmt.Errorf("invalid ssl.acme.renewal_interval: %w", err)
			}
		}
		if c.SSL.ACME.RenewalWindow != "" {
			if _, err := time.ParseDuration(c.SSL.ACME.RenewalWindow); err != nil {
				return fmt.Errorf("invalid ssl.acme.renewal_window: %w", err)
			}
		}
		for name, dp := range c.SSL.ACME.DNSProviders {
			if dp.APIToken == "" {
				return fmt.Errorf("ssl.acme.dns_providers.%s.api_token must be non-empty", name)
			}
		}
	}
	return nil
}

func (c *Config) validateDAV() error {
	if c.DAV.Enabled {
		if strings.TrimSpace(c.DAV.Listen) == "" {
			return fmt.Errorf("dav.listen is required when dav.enabled is true")
		}
		if strings.TrimSpace(c.DAV.CertFile) == "" {
			return fmt.Errorf("dav.cert_file is required when dav.enabled is true")
		}
		if strings.TrimSpace(c.DAV.KeyFile) == "" {
			return fmt.Errorf("dav.key_file is required when dav.enabled is true")
		}
	}
	if c.DAV.Draft.Enabled {
		if !c.DAV.Enabled {
			return fmt.Errorf("dav.enabled is required when dav.draft.enabled is true")
		}
		if err := c.DAV.Draft.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) validateDNSAndDB() error {
	switch strings.ToLower(strings.TrimSpace(c.Provisioners.DNS)) {
	case "", "knot":
	default:
		return fmt.Errorf("unsupported provisioners.dns %q", c.Provisioners.DNS)
	}
	for _, engine := range c.Provisioners.DB {
		switch strings.ToLower(strings.TrimSpace(engine)) {
		case "mariadb", "mysql", "postgresql":
		default:
			return fmt.Errorf("unsupported provisioners.db engine %q", engine)
		}
	}
	return nil
}

func (c *Config) validateMail() error {
	smtp := strings.ToLower(strings.TrimSpace(c.Provisioners.Mail.SMTP))
	imap := strings.ToLower(strings.TrimSpace(c.Provisioners.Mail.IMAP))
	spam := strings.ToLower(strings.TrimSpace(c.Provisioners.Mail.Spam))
	switch smtp {
	case "", "postfix":
	default:
		return fmt.Errorf("unsupported provisioners.mail.smtp %q", c.Provisioners.Mail.SMTP)
	}
	switch imap {
	case "", "dovecot":
	default:
		return fmt.Errorf("unsupported provisioners.mail.imap %q", c.Provisioners.Mail.IMAP)
	}
	switch spam {
	case "", "rspamd":
	default:
		return fmt.Errorf("unsupported provisioners.mail.spam %q", c.Provisioners.Mail.Spam)
	}
	if (smtp == "") != (imap == "") {
		return fmt.Errorf("mail provisioning requires both provisioners.mail.smtp and provisioners.mail.imap to be set together")
	}
	return nil
}

// validateProfile rejects a profile the agent does not know and settings that
// contradict the static one. Load calls it too: some commands never call
// Validate, and a misspelt profile must not pass for a hosting node.
func (c *Config) validateProfile() error {
	if c.Tenants.StaticReleaseQuotas && c.Tenants.StaticReleaseRoot == "" {
		return errors.New("static_release_quotas requires tenants.static_release_root")
	}
	if root := c.Tenants.StaticReleaseRoot; root != "" {
		if !c.IsStatic() || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
			return errors.New("tenants.static_release_root needs a dedicated static node and a clean, absolute mount path")
		}
		for _, dir := range []string{c.Tenants.HomeBase, c.Tenants.StaticStagingRoot, c.Tenants.MigrationStagingRoot} {
			d := filepath.Clean(dir)
			if strings.HasPrefix(d+"/", root+"/") || strings.HasPrefix(root+"/", d+"/") {
				return errors.New("tenants.static_release_root must be separate from homes and staging")
			}
		}
	}
	if strings.TrimSpace(c.Profile) == "" {
		return nil
	}
	if !c.IsStatic() {
		return fmt.Errorf("unsupported profile %q: the only profile is %q; leave it out on a hosting or DNS-only node", c.Profile, ProfileStatic)
	}
	switch strings.ToLower(strings.TrimSpace(c.Provisioners.System)) {
	case "", "linux":
	default:
		return fmt.Errorf("profile %q needs system users: provisioners.system must be \"linux\" or left out, got %q", ProfileStatic, c.Provisioners.System)
	}
	switch web := strings.TrimSpace(c.Provisioners.Web); {
	case web == "":
		// Also what a provisioners section with nothing in it leaves.
		return fmt.Errorf("profile %q needs nginx: provisioners.web is empty; set it to \"nginx\", leave it out, or remove an empty provisioners section", ProfileStatic)
	case !strings.EqualFold(web, "nginx"):
		return fmt.Errorf("profile %q needs nginx: provisioners.web must be \"nginx\" or left out, got %q", ProfileStatic, c.Provisioners.Web)
	}
	if c.miscasedDNS != "" {
		return fmt.Errorf("profile %q: write the key %q in lower case, as \"provisioners.dns\"", ProfileStatic, c.miscasedDNS)
	}
	// Only a named value counts: the default of Load leaves DNS off.
	if dns := strings.TrimSpace(c.Provisioners.DNS); c.Named("provisioners.dns") && dns != "" && !strings.EqualFold(dns, "knot") {
		return fmt.Errorf("profile %q: provisioners.dns must be \"knot\" or left out, got %q", ProfileStatic, c.Provisioners.DNS)
	}
	if c.DBCluster.IsMember() {
		return fmt.Errorf("profile %q cannot be used with db_cluster.role %q", ProfileStatic, c.DBCluster.Role)
	}
	return nil
}

// ValidateStateKeyPath rejects a state key location that another agent
// write would replace or delete: certs_dir holds identity files that
// renewal rewrites and that re-registration asks operators to remove, and
// the snapshot, restore and key reset paths are renamed over state.path
// siblings.
// Operator tools must also call this before opening state or its key.
func (c *Config) ValidateStateKeyPath() error {
	if strings.TrimSpace(c.State.KeyPath) == "" {
		return fmt.Errorf("state.key_path is required")
	}
	// Check both the named paths and their filesystem targets: a key under
	// certs_dir is unsafe even when a symlink points outside that directory.
	paths := []string{
		c.State.KeyPath, c.CertsDir,
		c.State.Path, c.State.Path + ".snapshot", c.State.Path + ".replaced",
		c.State.Path + ".pre-key-reset",
		filepath.Join(c.CertsDir, "agent-key.pem"),
		filepath.Join(c.CertsDir, "agent-cert.pem"),
		filepath.Join(c.CertsDir, "ca-cert.pem"),
	}
	if err := checkStateKeyPaths(paths[0], paths[1], paths[2:]); err != nil {
		return err
	}
	for i, path := range paths {
		resolved, err := resolveStatePath(path)
		if err != nil {
			return fmt.Errorf("resolve state key configuration path %q: %w", path, err)
		}
		paths[i] = resolved
	}
	return checkStateKeyPaths(paths[0], paths[1], paths[2:])
}

func checkStateKeyPaths(keyPath, certsDir string, reservedPaths []string) error {
	keyPath = filepath.Clean(keyPath)
	certsDir = filepath.Clean(certsDir)
	if rel, err := filepath.Rel(certsDir, keyPath); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("state.key_path %q must not be inside certs_dir %q: identity files there are replaced on renewal and removed on re-registration", keyPath, certsDir)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat state.key_path: %w", err)
	}
	for _, reserved := range reservedPaths {
		info, err := os.Stat(reserved)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat reserved state path: %w", err)
		}
		if keyPath == filepath.Clean(reserved) || (keyInfo != nil && info != nil && os.SameFile(keyInfo, info)) {
			return fmt.Errorf("state.key_path %q collides with a file written for state.path or certs_dir: %q", keyPath, reserved)
		}
	}
	return nil
}

// resolveStatePath resolves existing symlinks while allowing missing suffixes
// on a fresh install. Walk components before cleaning: link/.. refers to the
// parent of the link target, not the parent of the link itself.
func resolveStatePath(path string) (string, error) {
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = wd + string(filepath.Separator) + path
	}
	resolved := string(filepath.Separator)
	for _, part := range strings.Split(path, string(filepath.Separator)) {
		switch part {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		resolved = filepath.Join(resolved, part)
		info, err := os.Lstat(resolved)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			resolved, err = filepath.EvalSymlinks(resolved)
			if err != nil {
				return "", err
			}
		}
	}
	return resolved, nil
}

type Config struct {
	// Profile names a reduced form of the agent: "" for a hosting node (or
	// DNS-only, see IsDNSOnly), ProfileStatic for one that serves only static
	// websites. It is never derived from the other settings, because an
	// absent mail or DNS key means "on".
	Profile        string               `koanf:"profile"`
	Bootstrap      BootstrapConfig      `koanf:"bootstrap"`
	CertsDir       string               `koanf:"certs_dir"`
	Server         ServerConfig         `koanf:"server"`
	DAV            DAVConfig            `koanf:"dav"`
	Metrics        MetricsConfig        `koanf:"metrics"`
	Control        ControlConfig        `koanf:"control"`
	Provisioners   ProvisionersConfig   `koanf:"provisioners"`
	DBCluster      DBClusterConfig      `koanf:"db_cluster"`
	Tenants        TenantsConfig        `koanf:"tenants"`
	SSL            SSLConfig            `koanf:"ssl"`
	Runtimes       RuntimesConfig       `koanf:"runtimes"`
	Apps           AppsConfig           `koanf:"apps"`
	State          StateConfig          `koanf:"state"`
	Observability  ObservabilityConfig  `koanf:"observability"`
	Reconciliation ReconciliationConfig `koanf:"reconciliation"`
	Updates        UpdatesConfig        `koanf:"updates"`
	Registered     bool                 `koanf:"-"` // set at runtime by main, not from YAML

	// named holds the lower-cased keys set by the file or the environment;
	// see Named.
	named map[string]struct{}
	// miscasedDNS is the file's provisioners.dns key when it is not written
	// in lower case.
	miscasedDNS string
}

// ProfileStatic is the profile of a node that serves only static websites.
const ProfileStatic = "static"

// IsStatic reports whether this node runs the static profile.
func (c *Config) IsStatic() bool {
	return strings.EqualFold(strings.TrimSpace(c.Profile), ProfileStatic)
}

// Named reports whether the config file or the environment set key, such as
// "provisioners.dns". A value that is only a default of Load is not named.
func (c *Config) Named(key string) bool {
	_, ok := c.named[key]
	return ok
}

// AppsConfig configures the app manifest store and install engine.
type AppsConfig struct {
	// Dir is the on-disk directory where SetApps reconciles the panel-pushed
	// manifest catalog. Each manifest is stored as <slug>.json.
	Dir string `koanf:"dir"`
	// CacheDir is the download cache for verified app archives. Archives are
	// keyed by their expected SHA-256 digest so a second install never
	// re-downloads the same version.
	CacheDir string `koanf:"cache_dir"`
	// Redis configures the shared Redis instance that app installs on this
	// node may use for object/page caching (e.g. PrestaShop).
	Redis RedisAppCfg `koanf:"redis"`
}

// RedisAppCfg describes the Redis endpoint available to hosted applications.
// Enabled must be true for the install engine to wire Redis into new installs;
// when false the probe is never dialled and installs proceed without caching.
type RedisAppCfg struct {
	Enabled bool   `koanf:"enabled"`
	Host    string `koanf:"host"`
	Port    int    `koanf:"port"`
	// Socket, when non-empty, overrides Host+Port and connects over a
	// Unix domain socket (e.g. /run/redis/redis.sock).
	Socket string `koanf:"socket"`
	// Password is the password for the default Redis connection (used as the
	// ACL admin password fallback when ACLAdminPassword is not set).
	Password string `koanf:"password"`
	// ACLAdminUser is the Redis user that has permission to run ACL SETUSER
	// (e.g. "phpanel-acl-admin"). Empty means the default Redis user is used.
	ACLAdminUser string `koanf:"acl_admin_user"`
	// ACLAdminPassword is the password for ACLAdminUser. When empty, Password
	// is used as the fallback. The agent uses this credential itself and
	// never hands it to tenant applications.
	ACLAdminPassword string `koanf:"acl_admin_password"`
}

// ControlConfig governs the agent's persistent outbound connection to the
// panel's Control service (heartbeats today; runtime event reports in
// later phases). While Enabled is false the agent runs in isolation and
// does not dial the panel at all — this is the default so existing
// deployments remain unchanged until explicitly opted in.
type ControlConfig struct {
	// Enabled controls whether the agent maintains a persistent gRPC
	// connection to the panel. Defaults to false.
	Enabled bool `koanf:"enabled"`

	// PanelEndpoint is the panel's Control gRPC address, host:port. The
	// agent dials it over mTLS using the cert issued during bootstrap.
	// Required when Enabled is true.
	PanelEndpoint string `koanf:"panel_endpoint"`

	// HeartbeatInterval is how often a heartbeat is sent. Must parse as a
	// positive time.Duration. Default: 15s.
	HeartbeatInterval string `koanf:"heartbeat_interval"`

	// HeartbeatTimeout is the per-RPC deadline. Must parse as a positive
	// time.Duration and must not exceed HeartbeatInterval. Default: 5s.
	HeartbeatTimeout string `koanf:"heartbeat_timeout"`

	// EventOutboxSize bounds the number of pending runtime events the
	// agent buffers locally while the panel is unreachable. When the
	// outbox fills, the oldest queued event is evicted to make room.
	// Usage samples have a separate bound of the same size.
	// Must be a positive integer when Enabled is true. Default: 10000.
	EventOutboxSize int `koanf:"event_outbox_size"`
}

type BootstrapConfig struct {
	Token             string `koanf:"token"`
	CoreCAFingerprint string `koanf:"core_ca_fingerprint"`
}

type MetricsConfig struct {
	Listen string `koanf:"listen"`
}

type ServerConfig struct {
	Listen string `koanf:"listen"`
}

type DAVConfig struct {
	// Enabled starts the tenant-facing CalDAV/CardDAV HTTPS listener.
	// It remains opt-in because it exposes a public Basic-auth surface.
	Enabled bool `koanf:"enabled"`
	// Listen is the bind address for the DAV listener.
	Listen string `koanf:"listen"`
	// CertFile and KeyFile are the HTTPS certificate pair presented to
	// DAV clients. Defaults point at the host certificate also used by
	// Dovecot/Postfix. The listener hot-reloads them when the renewer
	// rewrites the files, so a cert renewal needs no agent restart.
	CertFile string `koanf:"cert_file"`
	KeyFile  string `koanf:"key_file"`
	// ACMEHostname, when set, is added as a SAN to the host certificate via
	// the existing HTTP-01 flow so the DAV listener presents a publicly
	// trusted cert for this name (the FQDN webmail connects to). Its A record
	// must point at this host; if it does not resolve locally the name is
	// excluded from the cert rather than failing the shared host cert. Once
	// the cert covers it, drop WEBMAIL_AGENT_DAV_INSECURE_TLS on the panel.
	ACMEHostname string `koanf:"acme_hostname"`
	// Draft configures the agent's `/api/drafts/{id}` route (Phase
	// 6.1). The route serves the panel webmail's draft IMAP transport
	// via a Dovecot master credential. Disabled by default; enable
	// when the panel webmail is configured to route draft state
	// through the agent.
	Draft DAVDraftConfig `koanf:"draft"`
}

// DAVDraftConfig wires the agent draft HTTP handler (Phase 6.1 B2),
// the production IMAP dialer (B1), and the per-tenant wrapper
// manager (B3). Values map to the spec config keys; see
// docs/archive/phase-6-1-preflight.md for operator notes.
type DAVDraftConfig struct {
	Enabled           bool   `koanf:"enabled"`
	IMAPHost          string `koanf:"imap_host"`
	IMAPPort          int    `koanf:"imap_port"`
	IMAPTLSServerName string `koanf:"imap_tls_server_name"`
	IMAPRootCAFile    string `koanf:"imap_root_ca_file"`
	// IMAPMasterUser is intentionally fixed to the provisioned
	// phpanel-webmail Dovecot entry. Empty means the same default.
	IMAPMasterUser string        `koanf:"imap_master_user"`
	IMAPTimeout    time.Duration `koanf:"imap_timeout"`
	MaxBodyBytes   int64         `koanf:"max_body_bytes"`
}

const defaultDAVDraftIMAPMasterUser = "phpanel-webmail"

func (d DAVDraftConfig) validate() error {
	if strings.TrimSpace(d.IMAPHost) != d.IMAPHost {
		return fmt.Errorf("dav.draft.imap_host must not contain surrounding whitespace")
	}
	if d.IMAPPort < 0 || d.IMAPPort > 65535 {
		return fmt.Errorf("dav.draft.imap_port must be between 1 and 65535 when set, got %d", d.IMAPPort)
	}
	if strings.ContainsAny(d.IMAPMasterUser, "\x00\r\n\t */\\:") {
		return fmt.Errorf("dav.draft.imap_master_user contains unsafe characters")
	}
	if d.IMAPMasterUser != "" && d.IMAPMasterUser != defaultDAVDraftIMAPMasterUser {
		return fmt.Errorf("dav.draft.imap_master_user must be empty or %q", defaultDAVDraftIMAPMasterUser)
	}
	if d.IMAPTimeout != 0 && (d.IMAPTimeout < time.Second || d.IMAPTimeout > time.Minute) {
		return fmt.Errorf("dav.draft.imap_timeout must be between 1s and 1m when set, got %s", d.IMAPTimeout)
	}
	if d.MaxBodyBytes < 0 {
		return fmt.Errorf("dav.draft.max_body_bytes must be non-negative, got %d", d.MaxBodyBytes)
	}

	host := d.IMAPHost
	if host == "" {
		host = "localhost"
	}
	if requiresDraftIMAPTLSServerName(host) && strings.TrimSpace(d.IMAPTLSServerName) == "" {
		return fmt.Errorf("dav.draft.imap_tls_server_name is required when dav.draft.imap_host is %q", host)
	}
	return nil
}

func requiresDraftIMAPTLSServerName(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	return net.ParseIP(host) != nil
}

type ProvisionersConfig struct {
	// System manages Linux users, nftables, and cgroups for tenants.
	// Default ("" or "linux") preserves the previous behaviour where
	// system was always registered. Set to "none" on a node that does
	// not host tenant Linux users (e.g. a DNS-only node) to skip user
	// creation, nftables rules, and the UID allocation that requires.
	System   string                    `koanf:"system"`
	Web      string                    `koanf:"web"`
	DNS      string                    `koanf:"dns"`
	DB       []string                  `koanf:"db"`
	Mail     MailProvisionerConfig     `koanf:"mail"`
	Security SecurityProvisionerConfig `koanf:"security"`
}

// IsDNSOnly reports whether this agent serves only DNS, the profile the panel
// installer renders for a dns_only node: system "none", dns set, and no web,
// db, SMTP or IMAP. A database cluster member or a static node is never
// DNS-only.
func (c *Config) IsDNSOnly() bool {
	p := c.Provisioners
	return !c.IsStatic() &&
		strings.EqualFold(strings.TrimSpace(p.System), "none") &&
		p.DNS != "" && p.Web == "" && len(p.DB) == 0 &&
		p.Mail.SMTP == "" && p.Mail.IMAP == "" &&
		!c.DBCluster.IsMember()
}

type MailProvisionerConfig struct {
	SMTP string `koanf:"smtp"`
	IMAP string `koanf:"imap"`
	Spam string `koanf:"spam"`

	// OutboundRateLimitPerHour is the default rspamd ratelimit cap
	// for authenticated outbound senders. Zero/negative values fall
	// back to the loader default so production nodes do not run
	// without a cap due to an omitted setting.
	OutboundRateLimitPerHour int `koanf:"outbound_rate_limit_per_hour"`
	// OutboundRateLimitBurst allows a short burst above the hourly
	// steady-state cap. Also defaults when omitted or non-positive.
	OutboundRateLimitBurst int `koanf:"outbound_rate_limit_burst"`
}

// SecurityProvisionerConfig wires the host-level security
// daemon. CSM (Continuous Security Monitor) is currently the
// only supported engine — it owns brute-force detection across
// SSH/IMAP/POP3/SMTP/HTTP, the nftables blocklist, mailbox
// takeover detection, fanotify file integrity, and ModSecurity
// WAF management. It replaces the older "we'll just bolt on
// fail2ban" plan; CSM covers the same ground plus a lot more,
// and ships from the same vendor as the rest of the panel.
type SecurityProvisionerConfig struct {
	// CSM toggles whether the agent installs + configures the
	// CSM daemon during host bootstrap. Empty / "none" leaves
	// the host alone (operator-managed or unmanaged); "csm"
	// turns on the agent-driven config rendering, repo setup,
	// service enable, and config-drift reconciliation.
	CSM string `koanf:"csm"`
	// WAF controls host preparation for per-domain nginx
	// ModSecurity (engine + OWASP CRS packages and the agent-owned
	// rule tree). Empty / "modsecurity" prepares web nodes on the
	// debian family; "off" clears the readiness marker, in which
	// case domains that request the WAF fail web provisioning closed.
	WAF string `koanf:"waf"`
	// CSMConfig holds the rendered settings for the CSM daemon.
	// Optional — sane defaults are derived from the rest of the
	// agent config when fields are blank (alert email from
	// fleet/control config, infra IPs from cfg.Control, etc.).
	CSMConfig CSMConfig `koanf:"csm_config"`
}

// CSMEnabled reports whether the agent manages CSM on this node.
func (c SecurityProvisionerConfig) CSMEnabled() bool {
	return strings.EqualFold(strings.TrimSpace(c.CSM), "csm")
}

// CSMConfig narrows the broad CSM settings surface down to the few runtime
// values the agent actively renders into /etc/csm/conf.d/10-phpanel-runtime.yaml.
// The operator-owned main CSM config is never edited by the agent.
type CSMConfig struct {
	// AlertEmail receives finding emails from the daemon. Empty falls back to
	// "root@<hostname>".
	AlertEmail string `koanf:"alert_email"`
	// AlertFrom is required by CSM when email alerts are enabled. Empty falls
	// back to "csm@<hostname>".
	AlertFrom string `koanf:"alert_from"`
	// InfraIPs are IP addresses or CIDRs that CSM never blocks (admin,
	// monitoring, jump hosts). The agent always adds the panel and control
	// hosts; operators add theirs here.
	InfraIPs []string `koanf:"infra_ips"`
	// AutoResponse turns on live CSM auto-blocking. Default false keeps CSM in
	// visibility mode with dry_run explicitly true. Set true only when the host
	// should let CSM modify nftables. It takes effect only once InfraIPs lists
	// a usable unicast operator address beyond the panel and control hosts,
	// because CSM blocks SSH logins from outside it. Unresolved panel/control
	// hostnames keep it in dry-run until the agent can verify that distinction.
	AutoResponse bool `koanf:"auto_response"`
	// PanelBaseURL is the externally reachable panel HTTP origin. Empty derives
	// https://<host> from control.panel_endpoint.
	PanelBaseURL string `koanf:"panel_base_url"`
	// WebhookURL and VerdictURL override the URLs derived from PanelBaseURL.
	// Leave empty for the standard /api/csm routes.
	WebhookURL string `koanf:"webhook_url"`
	VerdictURL string `koanf:"verdict_url"`
	// Panel-rendered integration secrets. Empty values make the agent generate
	// root-only local secrets, which is useful for standalone CSM but means the
	// panel will not be able to authenticate callbacks until secrets are synced.
	WebhookHMAC string `koanf:"webhook_hmac"`
	VerdictHMAC string `koanf:"verdict_hmac"`
	// WebUIPort is the loopback port of CSM's web UI and API. It defaults to
	// 9443 when zero. Override only if the operator already uses 9443 for
	// something else.
	WebUIPort int `koanf:"webui_port"`

	// WebUIToken, UpstreamURL and UpstreamToken are deprecated agent.yaml
	// keys. They still load so existing files keep working, but the agent
	// only warns about them: it authenticates to CSM with an agent-local
	// admin token, the panel reaches CSM through CSMService, and
	// reputation.upstream is no longer rendered. (Not marked with the Go
	// "Deprecated:" convention, which would flag the warning code itself.)
	WebUIToken    string `koanf:"webui_token"`
	UpstreamURL   string `koanf:"upstream_url"`
	UpstreamToken string `koanf:"upstream_token"`
}

// WebUIListenPort returns the port CSM's web UI listens on.
func (c CSMConfig) WebUIListenPort() int {
	if c.WebUIPort == 0 {
		return 9443
	}
	return c.WebUIPort
}

// DBClusterConfig marks this node's role in a database HA cluster
// (Patroni). Role "member" means the node is a dedicated database member:
// the orchestrator runs only the db provisioner and the PostgreSQL engine
// applies the leader-guard (DDL skipped on a replica, carried by
// streaming replication). "" / "standalone" preserves single-node
// behaviour.
type DBClusterConfig struct {
	Role string `koanf:"role"` // "standalone" (default) or "member"
}

// IsMember reports whether this node is a database cluster member.
func (c DBClusterConfig) IsMember() bool {
	return strings.ToLower(strings.TrimSpace(c.Role)) == "member"
}

type TenantsConfig struct {
	HomeBase  string        `koanf:"home_base"`
	SocketDir string        `koanf:"socket_dir"`
	Defaults  DefaultLimits `koanf:"default_limits"`
	// MigrationStagingRoot holds staged cPanel account archives received
	// from a source host or uploaded by the panel, until ApplyData
	// consumes them and DiscardStaging (or expiry) cleans them up.
	MigrationStagingRoot string `koanf:"migration_staging_root"`
	// StaticStagingRoot holds static site archives uploaded for a deploy
	// until the deploy has extracted them. It must differ from
	// MigrationStagingRoot: each area's sweep removes the slots it did not
	// open.
	StaticStagingRoot string `koanf:"static_staging_root"`
	// StaticReleaseRoot holds dedicated, independently limited tenant volumes.
	StaticReleaseRoot   string `koanf:"static_release_root"`
	StaticReleaseQuotas bool   `koanf:"static_release_quotas"`
}

type DefaultLimits struct {
	CPUCores    int `koanf:"cpu_cores"`
	MemoryMB    int `koanf:"memory_mb"`
	DiskGB      int `koanf:"disk_gb"`
	PidsMax     int `koanf:"pids_max"`
	IOReadMBps  int `koanf:"io_read_mbps"`
	IOWriteMBps int `koanf:"io_write_mbps"`
}

type SSLConfig struct {
	ACME    ACMEConfig `koanf:"acme"`
	CertDir string     `koanf:"cert_dir"`
}

type ACMEConfig struct {
	Email           string                       `koanf:"email"`
	Provider        string                       `koanf:"provider"`
	Challenge       string                       `koanf:"challenge"`
	RenewalInterval string                       `koanf:"renewal_interval"`
	RenewalWindow   string                       `koanf:"renewal_window"`
	DNSProviders    map[string]DNSProviderConfig `koanf:"dns_providers"`
	// DirectoryURL and CABundle apply only to provider "custom". CABundle
	// is a PEM file with the CA's roots; empty uses the system roots.
	DirectoryURL string `koanf:"directory_url"`
	CABundle     string `koanf:"ca_bundle"`
}

// ACMEProviderCustom selects the ACME directory named by directory_url,
// for example a test CA.
const ACMEProviderCustom = "custom"

// IsCustomProvider reports whether Provider selects DirectoryURL.
func (a ACMEConfig) IsCustomProvider() bool {
	return strings.EqualFold(strings.TrimSpace(a.Provider), ACMEProviderCustom)
}

// validateDirectory checks the custom provider settings. Errors never echo
// the URL, which could carry credentials.
func (a ACMEConfig) validateDirectory() error {
	if !a.IsCustomProvider() {
		if a.DirectoryURL != "" || a.CABundle != "" {
			return fmt.Errorf("ssl.acme.directory_url and ssl.acme.ca_bundle need ssl.acme.provider custom")
		}
		return nil
	}
	if strings.TrimSpace(a.DirectoryURL) == "" {
		return fmt.Errorf("ssl.acme.directory_url is required for ssl.acme.provider custom")
	}
	u, err := url.Parse(a.DirectoryURL)
	if err != nil {
		return fmt.Errorf("ssl.acme.directory_url is not a valid URL")
	}
	if u.Scheme != "https" {
		return fmt.Errorf("ssl.acme.directory_url must use https")
	}
	if u.Hostname() == "" {
		return fmt.Errorf("ssl.acme.directory_url must name a host")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("ssl.acme.directory_url must not carry credentials, a query or a fragment")
	}
	if a.CABundle != "" {
		fi, err := os.Stat(a.CABundle)
		if err != nil {
			return fmt.Errorf("ssl.acme.ca_bundle: %w", err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("ssl.acme.ca_bundle %s must be a regular file", a.CABundle)
		}
	}
	return nil
}

type DNSProviderConfig struct {
	APIToken string `koanf:"api_token"`
}

type RuntimesConfig struct {
	DefinitionsDir    string `koanf:"definitions_dir"`
	NsjailProfilesDir string `koanf:"nsjail_profiles_dir"`
	// RequireNsjail makes Linux runtime hosting fail closed when
	// nsjail is unavailable after bootstrap. Default false preserves
	// the developer/legacy DirectLauncher fallback; production nodes
	// should set this true.
	RequireNsjail bool `koanf:"require_nsjail"`

	// UseCoreScheduling asks nsjail to put every tenant jail in its own
	// Linux core-scheduling group (PR_SCHED_CORE), so no tenant shares an
	// SMT sibling with another tenant. Opt-in, and only honoured when the
	// host kernel (>= 5.14 with CONFIG_SCHED_CORE) and the installed
	// nsjail both support it — otherwise the agent logs and leaves it off,
	// because nsjail aborts a launch whose core-scheduling prctl fails and
	// an older nsjail refuses to parse the config field at all.
	UseCoreScheduling bool `koanf:"use_core_scheduling"`

	// IOThrottle is the filesystem-independent soft per-tenant I/O
	// throttle (eBPF meter + cgroup v2 freezer). It is the interim
	// control for ZFS hosts, where cgroup io.max cannot throttle disk
	// I/O. Disabled by default: it is a lossy, best-effort control and
	// must be opted into.
	IOThrottle IOThrottleConfig `koanf:"io_throttle"`
}

// IOThrottleConfig configures the soft I/O throttle. Zero-valued duration and
// fraction fields fall back to the throttle's built-in defaults (1s window,
// 200ms max freeze, 0.8 max fraction).
type IOThrottleConfig struct {
	// Enabled turns the throttle on. Linux-only; on other platforms or
	// kernels without eBPF/cgroup-freezer support the agent logs and
	// disables it.
	Enabled bool `koanf:"enabled"`
	// Window is the control interval.
	Window time.Duration `koanf:"window"`
	// MaxFreeze caps a single freeze slice.
	MaxFreeze time.Duration `koanf:"max_freeze"`
	// MaxFraction caps the fraction of a window a tenant may be frozen, (0,1].
	MaxFraction float64 `koanf:"max_fraction"`
}

type StateConfig struct {
	// Path is the bbolt database file.
	Path string `koanf:"path"`

	// KeyPath is the state key file: 32 random bytes the agent creates
	// once and derives the key that wraps the state encryption key from.
	// It never rotates, so it must live outside certs_dir, whose agent key
	// is replaced by certificate renewal and re-registration, and apart
	// from the state database files. Default: /etc/phpanel/state.key.
	KeyPath string `koanf:"key_path"`

	// IdempotencyTTL bounds how long the agent remembers responses
	// from ApplyChange calls that carried an operation_id. A panel
	// retry of the same operation within this window gets the cached
	// response instead of re-executing. Must parse as a positive
	// time.Duration. Default: 24h.
	IdempotencyTTL string `koanf:"idempotency_ttl"`

	// SnapshotInterval controls how often the agent writes a consistent
	// snapshot of the state DB to "<path>.snapshot" so node-level backup
	// tooling has a safe, internally-consistent artifact to ship offsite
	// (copying the live DB risks a torn file). Must parse as a
	// time.Duration; "0" disables periodic snapshots. Default: 6h.
	SnapshotInterval string `koanf:"snapshot_interval"`
}

type ObservabilityConfig struct {
	LogLevel            string `koanf:"log_level"`
	LogFormat           string `koanf:"log_format"`
	HealthCheckInterval string `koanf:"health_check_interval"`
	OTLPEndpoint        string `koanf:"otlp_endpoint"`
	OTLPInsecure        bool   `koanf:"otlp_insecure"`
	ServiceName         string `koanf:"service_name"`
}

// SlogLevel translates the configured log_level string into a slog.Level
// for handler initialisation. Empty falls back to Info silently (loader
// defaults populate it, so empty here means an explicit empty value
// from a hand-edited config). Unknown values fall back to Info but
// return ok=false so the caller can warn the operator on the first
// log line — silently demoting "verbose" to info would hide the typo.
func (o ObservabilityConfig) SlogLevel() (level slog.Level, ok bool) {
	switch strings.ToLower(strings.TrimSpace(o.LogLevel)) {
	case "debug":
		return slog.LevelDebug, true
	case "", "info":
		return slog.LevelInfo, true
	case "warn", "warning":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return slog.LevelInfo, false
	}
}

type ReconciliationConfig struct {
	Interval string `koanf:"interval"`
	AutoFix  bool   `koanf:"auto_fix"`
}

type UpdatesConfig struct {
	AutoUpdate    bool   `koanf:"auto_update"`
	AllowHotPatch bool   `koanf:"allow_hot_patch"`
	GPGKey        string `koanf:"gpg_key"`
}
