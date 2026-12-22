package nginx

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"text/template"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

const tenantZoneTemplate = `# Managed by phpanel-agent — included in nginx http {} context
limit_req_zone $binary_remote_addr zone=tenant_{{ .Username }}:10m rate=30r/s;
`

const sharedTemplate = `# Managed by phpanel-agent — included in nginx http {} context
limit_conn_zone $binary_remote_addr zone=addr:10m;
`

// Declare the variable even with no vhosts left on the node. Each server
// sets its own value before nginx evaluates the request limit.
const staticZone = `geo $ph_account {
    default "";
}
limit_req_zone "$ph_account$binary_remote_addr" zone=phpanel_static:64m rate=60r/s;
`

// WithSharedRequestZone selects one request zone for all static accounts.
// Set it at startup, before the first provision or TLS rewrite.
func (p *Provisioner) WithSharedRequestZone(enabled bool) *Provisioner {
	p.sharedRequestZone = enabled
	return p
}

// SharedRequestZone lets the TLS provisioner render the same rate limit.
func (p *Provisioner) SharedRequestZone() bool { return p.sharedRequestZone }

// hashBucketSize holds the longest name the agent accepts (253 bytes) in
// one nginx hash bucket: an entry takes the name padded to 8 bytes plus two
// pointers. nginx's default (32 to 128 bytes, the CPU cache line) fits about
// 46, and a name that does not fit fails nginx -t for the whole node.
const hashBucketSize = "512"

// ServerNamesHashConfig is the http-level snippet host bootstrap installs
// as ServerNamesHashFile. server_names_hash_bucket_size is valid only in
// http context, so it cannot live in a vhost.
const ServerNamesHashConfig = "# Managed by phpanel-agent. Included in nginx http {} context.\n" +
	"server_names_hash_bucket_size " + hashBucketSize + ";\n"

// ServerNamesHashFile is the conf.d file that holds ServerNamesHashConfig.
const ServerNamesHashFile = "phpanel-server-names-hash.conf"

// EnsureServerNamesHash installs ServerNamesHashConfig in confDir and checks
// it with nginx -t. nginx refuses a second server_names_hash_bucket_size, so
// when an operator already sets one the check fails, the file comes back out
// and the error says why; the operator's value then has to fit the longest
// server name.
func EnsureServerNamesHash(ctx context.Context, plat platform.Platform, confDir string) error {
	unlock := LockConfigMutation()
	defer unlock()
	if err := os.MkdirAll(confDir, 0o755); err != nil { // #nosec G301 -- nginx conf.d must be readable by the nginx worker user
		return fmt.Errorf("create conf.d: %w", err)
	}
	change := NewConfigChange()
	if _, err := change.Write(filepath.Join(confDir, ServerNamesHashFile), []byte(ServerNamesHashConfig), 0o644); err != nil {
		return fmt.Errorf("write server name hash config: %w", err)
	}
	// An earlier failed check can leave identical bytes on disk. Their
	// presence does not prove nginx has accepted the configuration.
	return change.Validate(ctx, plat)
}

var tenantZoneTmpl = template.Must(template.New("tenant-zone").Parse(tenantZoneTemplate))

func confDPath(configDir string) string {
	return filepath.Join(filepath.Dir(configDir), "conf.d")
}

func EnsureSharedHTTPConfig(change *ConfigChange, configDir string, sharedRequestZone bool) (bool, error) {
	dir := confDPath(configDir)
	if err := os.MkdirAll(dir, 0755); err != nil { // #nosec G301 -- nginx conf.d must be readable by the nginx worker user
		return false, fmt.Errorf("create conf.d: %w", err)
	}
	limits := sharedTemplate
	if sharedRequestZone {
		limits += staticZone
	}
	limitChanged, err := change.Write(filepath.Join(dir, "phpanel-limit-conn.conf"), []byte(limits), 0o644)
	if err != nil {
		return false, err
	}
	staticChanged, err := change.Write(filepath.Join(dir, staticSitesHTTPFile), []byte(staticSitesHTTPConfig), 0o644)
	if err != nil {
		return false, err
	}
	cacheChanged, err := change.Write(filepath.Join(dir, pageCacheHTTPFile), []byte(pageCacheHTTPConfig), 0o644)
	if err != nil {
		return false, err
	}
	return limitChanged || staticChanged || cacheChanged, nil
}

func WriteTenantZoneConfig(change *ConfigChange, configDir string, tenant *provisioner.TenantInfo) (bool, error) {
	var buf bytes.Buffer
	if err := tenantZoneTmpl.Execute(&buf, tenant); err != nil {
		return false, fmt.Errorf("render tenant zone: %w", err)
	}
	dir := confDPath(configDir)
	if err := os.MkdirAll(dir, 0755); err != nil { // #nosec G301 -- nginx conf.d must be readable by the nginx worker user
		return false, fmt.Errorf("create conf.d: %w", err)
	}
	path := filepath.Join(dir, fmt.Sprintf("phpanel-zone-%s.conf", tenant.Username))
	return change.Write(path, buf.Bytes(), 0o644)
}

func RemoveTenantZoneConfig(change *ConfigChange, configDir, username string) (bool, error) {
	path := filepath.Join(confDPath(configDir), fmt.Sprintf("phpanel-zone-%s.conf", username))
	removed, err := change.Remove(path)
	if err != nil {
		return false, fmt.Errorf("remove tenant zone %s: %w", username, err)
	}
	return removed, nil
}
