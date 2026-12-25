package runtime

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/template"
	"text/template/parse"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// LaunchSpec is the concrete launch configuration after rendering templates.
type LaunchSpec struct {
	Binary         string
	Args           []string
	Env            []string
	WorkDir        string
	SocketPath     string
	HealthCheck    HealthCheckDef
	GeneratedFiles []GeneratedFile
}

// GeneratedFile is a runtime-generated config artifact that must exist before
// launch and be removed during deprovision.
type GeneratedFile struct {
	Path    string
	Content []byte
}

// RenderContext holds template variables for rendering runtime definition templates.
type RenderContext struct {
	Username         string
	HomeDir          string
	Entrypoint       string
	SocketDir        string
	SocketPath       string
	Workers          int
	Settings         map[string]string
	RuntimeConfigDir string
	FpmConfigPath    string
	// ListenFD is the descriptor the runtime inherits its listening socket
	// on. Unix-socket runtimes serve it (gunicorn --bind fd://{{.ListenFD}})
	// and never bind SocketPath themselves.
	ListenFD int
}

// phpFPMPoolTemplate is the generated php-fpm pool config. Pools rendered from
// it take their inherited socket through FPM_SOCKETS.
const phpFPMPoolTemplate = "php-fpm-pool.conf.tmpl"

// Env the agent sets for every unix-socket runtime. Tenants cannot set them.
const (
	listenFDEnv   = "PHPANEL_LISTEN_FD"
	fpmSocketsEnv = "FPM_SOCKETS"
)

// poolParams scopes a rendered spec to one php-fpm pool when a tenant
// runs several (MultiPHP). The zero value renders the historical
// single-pool layout unchanged.
type poolParams struct {
	// Effective is the pool's PHP version. Empty means legacy
	// single-pool rendering.
	Effective string
	// Count is the number of pools sharing the tenant's
	// MaxEntryProcs budget. Values < 2 leave the budget whole.
	Count int
}

const defaultPHPMaxChildren uint32 = 10

// isOverride reports whether this pool needs override naming (its
// version differs from the tenant default; the default pool keeps the
// historical file and socket names).
func (pp poolParams) isOverride(tenantVersion string) bool {
	return pp.Effective != "" && pp.Effective != tenantVersion
}

// RenderLaunchSpec renders a VersionDef's templates into a concrete LaunchSpec.
func RenderLaunchSpec(
	tenant *provisioner.TenantInfo,
	def *Definition,
	version *VersionDef,
	socketDir string,
	runtimeConfigBase string,
) (*LaunchSpec, error) {
	return renderLaunchSpecForPool(tenant, def, version, socketDir, runtimeConfigBase, poolParams{})
}

// RenderPHPPoolSpec renders one pool of a MultiPHP tenant: the pool
// for effective version `effective`, one of `poolCount` pools sharing
// the tenant's entry-process budget.
func RenderPHPPoolSpec(
	tenant *provisioner.TenantInfo,
	def *Definition,
	version *VersionDef,
	socketDir string,
	runtimeConfigBase string,
	effective string,
	poolCount int,
) (*LaunchSpec, error) {
	return renderLaunchSpecForPool(tenant, def, version, socketDir, runtimeConfigBase,
		poolParams{Effective: effective, Count: poolCount})
}

func renderLaunchSpecForPool(
	tenant *provisioner.TenantInfo,
	def *Definition,
	version *VersionDef,
	socketDir string,
	runtimeConfigBase string,
	pool poolParams,
) (*LaunchSpec, error) {
	// Static runtimes have no process
	if version.SocketType == "none" || version.Binary == "" {
		return &LaunchSpec{}, nil
	}

	// Validate entrypoint for runtimes that need one
	if needsEntrypoint(def.Name) && tenant.Runtime.Entrypoint == "" {
		return nil, fmt.Errorf("runtime %s requires an entrypoint", def.Name)
	}

	// Resolve the socket path first (other templates may reference it).
	// The agent owns socket placement: every socket lives in the tenant's
	// private socket directory under the name the shared helpers give it,
	// which is exactly what the web provisioner proxies to. The default
	// pool keeps <username>.sock; override pools get the version-suffixed
	// name in the same directory.
	tenantSocketDir, err := provisioner.TenantSocketDir(socketDir, tenant.Username)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant socket dir: %w", err)
	}
	effective := ""
	if pool.isOverride(tenant.Runtime.Version) {
		effective = pool.Effective
	}
	socketPath, err := provisioner.TenantSocketPath(socketDir, tenant, effective)
	if err != nil {
		return nil, fmt.Errorf("resolve pool socket: %w", err)
	}
	if err := checkSocketPathSetting(version.SocketPath, tenant.Username, socketDir, socketPath); err != nil {
		return nil, err
	}

	// Build workers count
	workers := 2 // default
	if w, ok := tenant.Runtime.Settings["workers"]; ok {
		if parsed, err := strconv.Atoi(w); err == nil && parsed > 0 {
			workers = parsed
		}
	}

	// Config dir for generated files
	configDir := filepath.Join(runtimeConfigBase, tenant.Username)

	// FPM config path: the default pool keeps <username>.conf (and
	// with it the historical orphan-reap patterns); override pools
	// get a per-version file.
	fpmConfigPath := filepath.Join(configDir, tenant.Username+".conf")
	if pool.isOverride(tenant.Runtime.Version) {
		fpmConfigPath = filepath.Join(configDir, "php-"+pool.Effective+".conf")
	}

	ctx := &RenderContext{
		Username:         tenant.Username,
		HomeDir:          tenant.HomeDir,
		Entrypoint:       tenant.Runtime.Entrypoint,
		SocketDir:        tenantSocketDir,
		SocketPath:       socketPath,
		Workers:          workers,
		Settings:         tenant.Runtime.Settings,
		RuntimeConfigDir: configDir,
		FpmConfigPath:    fpmConfigPath,
		ListenFD:         ListenFD,
	}

	// The runtime serves the socket the agent opens; a definition that binds
	// the path itself would fail to bind, or bind a name nginx never uses.
	if err := checkListenContract(version, *ctx); err != nil {
		return nil, err
	}

	// Render args
	args, err := renderStrings(version.Args, ctx)
	if err != nil {
		return nil, fmt.Errorf("render args: %w", err)
	}

	// Tenant env is untrusted; see validateTenantEnv.
	if err := validateTenantEnv(tenant.Runtime.Env); err != nil {
		return nil, err
	}
	// Render env by key so tenant values replace definition defaults
	// instead of producing duplicate KEY entries whose winner depends
	// on libc/runtime behavior. Sort the final keys so a re-rendered
	// spec compares equal to the running supervisor's request.
	envValues := make(map[string]string, len(version.Env)+len(tenant.Runtime.Env))
	for k, v := range version.Env {
		rendered, err := renderString(v, ctx)
		if err != nil {
			return nil, fmt.Errorf("render env %s: %w", k, err)
		}
		envValues[k] = rendered
	}
	// Tenant-specific env intentionally overrides definition defaults.
	for k, v := range tenant.Runtime.Env {
		envValues[k] = v
	}
	envValues[listenFDEnv] = strconv.Itoa(ListenFD)
	if version.ConfigTemplate == phpFPMPoolTemplate {
		// php-fpm adopts an inherited socket whose name matches the pool's
		// listen address instead of binding one.
		envValues[fpmSocketsEnv] = socketPath + "=" + strconv.Itoa(ListenFD)
	}
	envKeys := make([]string, 0, len(envValues))
	for k := range envValues {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	env := make([]string, 0, len(envKeys))
	for _, k := range envKeys {
		env = append(env, k+"="+envValues[k])
	}

	spec := &LaunchSpec{
		Binary:      version.Binary,
		Args:        args,
		Env:         env,
		WorkDir:     tenant.HomeDir,
		SocketPath:  socketPath,
		HealthCheck: version.HealthCheck,
	}

	if version.ConfigTemplate != "" {
		generated, err := renderGeneratedFile(version.ConfigTemplate, tenant, ctx, pool)
		if err != nil {
			return nil, err
		}
		generated.Path = fpmConfigPath
		spec.GeneratedFiles = append(spec.GeneratedFiles, generated)
	}

	return spec, nil
}

// checkSocketPathSetting accepts a runtime definition's socket_path only
// when it names the socket the agent already places for the tenant: empty,
// the per-tenant path (for example "{{.SocketDir}}/{{.Username}}.sock"), or
// the pre-isolation shared-dir spelling that runtime YAMLs materialised on
// existing nodes still carry. The setting cannot move a socket: nginx always
// proxies to the helper-derived path, and the agent binds the socket there,
// so any other value would be a silent split-brain.
func checkSocketPathSetting(setting, username, socketDir, socketPath string) error {
	if strings.TrimSpace(setting) == "" {
		return nil
	}
	tenantSocketDir := filepath.Dir(socketPath)
	rendered, err := renderString(setting, &RenderContext{Username: username, SocketDir: tenantSocketDir, SocketPath: socketPath})
	if err != nil {
		return fmt.Errorf("render socket_path: %w", err)
	}
	name := username + ".sock"
	want := filepath.Join(tenantSocketDir, name)
	if clean := filepath.Clean(rendered); clean == socketPath || clean == want || clean == filepath.Join(socketDir, name) {
		return nil
	}
	return fmt.Errorf("socket_path %q is not supported: the agent places this tenant's socket at %s; remove socket_path from the runtime definition", rendered, socketPath)
}

// CheckListenContract refuses a unix-socket runtime version whose args or env
// depend on {{.SocketPath}} or {{.SocketDir}}. The agent binds the socket and
// hands the runtime the descriptor as {{.ListenFD}}; a runtime that binds the
// path itself cannot start, because only the agent can create names in the
// tenant socket directory. SetRuntimes calls it before writing a pushed
// definition, with sample tenant values.
func CheckListenContract(version *VersionDef) error {
	return checkListenContract(version, RenderContext{
		Username:         "tenant",
		HomeDir:          "/home/tenant",
		Entrypoint:       "app",
		Workers:          2,
		RuntimeConfigDir: "/etc/phpanel/runtime/tenant",
		FpmConfigPath:    "/etc/phpanel/runtime/tenant/tenant.conf",
		ListenFD:         ListenFD,
	})
}

// Inspect every template and branch, including ones no sample tenant takes.
// Comparing renders alone misses conditions and transformations such as len.
func usesSocketField(node parse.Node) bool {
	isSocket := func(fields []string) bool {
		return len(fields) > 0 && (fields[0] == "SocketPath" || fields[0] == "SocketDir")
	}
	switch n := node.(type) {
	case *parse.FieldNode:
		return isSocket(n.Ident)
	case *parse.VariableNode:
		return isSocket(n.Ident[1:])
	case *parse.ChainNode:
		return isSocket(n.Field) || usesSocketField(n.Node)
	case *parse.ListNode:
		if n != nil {
			for _, child := range n.Nodes {
				if usesSocketField(child) {
					return true
				}
			}
		}
	case *parse.ActionNode:
		return usesSocketField(n.Pipe)
	case *parse.TemplateNode:
		return usesSocketField(n.Pipe)
	case *parse.PipeNode:
		if n != nil {
			for _, cmd := range n.Cmds {
				if usesSocketField(cmd) {
					return true
				}
			}
		}
	case *parse.CommandNode:
		for _, arg := range n.Args {
			if usesSocketField(arg) {
				return true
			}
		}
	case *parse.IfNode:
		return usesSocketField(&n.BranchNode)
	case *parse.WithNode:
		return usesSocketField(&n.BranchNode)
	case *parse.RangeNode:
		return usesSocketField(&n.BranchNode)
	case *parse.BranchNode:
		return usesSocketField(n.Pipe) || usesSocketField(n.List) || usesSocketField(n.ElseList)
	}
	return false
}

func checkListenContract(version *VersionDef, base RenderContext) error {
	if version == nil || version.SocketType == "none" {
		return nil
	}
	a, b := base, base
	a.SocketDir, a.SocketPath = "/a", "/a/a.sock"
	b.SocketDir, b.SocketPath = "/b", "/b/b.sock"
	check := func(what, tmpl string) error {
		if !strings.Contains(tmpl, "{{") {
			return nil
		}
		t, err := template.New("").Parse(tmpl)
		if err != nil {
			return fmt.Errorf("runtime %s %s: invalid template", version.ID, what)
		}
		refused := fmt.Errorf("runtime %s %s uses the socket path: use fd {{.ListenFD}} instead", version.ID, what)
		for _, part := range t.Templates() {
			if usesSocketField(part.Root) {
				return refused
			}
		}
		// Formatting the whole context also prints its socket fields.
		var ra, rb bytes.Buffer
		if t.Execute(&ra, &a) != nil || t.Execute(&rb, &b) != nil {
			return fmt.Errorf("runtime %s %s: cannot render template", version.ID, what)
		}
		if !bytes.Equal(ra.Bytes(), rb.Bytes()) {
			return refused
		}
		return nil
	}
	for i, arg := range version.Args {
		if err := check(fmt.Sprintf("arg %d", i), arg); err != nil {
			return err
		}
	}
	keys := make([]string, 0, len(version.Env))
	for k := range version.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := check("env "+k, version.Env[k]); err != nil {
			return err
		}
	}
	return nil
}

// phpPoolTuning derives php-fpm dynamic-pm settings from the plan's
// MaxEntryProcs (0 = keep the default 10). It clamps the spare and
// start-server counts so php-fpm's dynamic-pm invariant always holds:
//
//	max_children >= max_spare_servers >= min_spare_servers >= 1
//	min_spare_servers <= start_servers <= max_spare_servers
//
// Without the clamp a small max_children (1 or 2) against the default
// max_spare=3 makes the FPM master refuse to start. For the default
// max_children=10 this reproduces the historical 10/2/1/3 tuning
// exactly.
func phpPoolTuning(maxEntryProcs uint32) (maxChildren, startServers, minSpare, maxSpare int) {
	maxChildren = int(defaultPHPMaxChildren)
	if maxEntryProcs > 0 {
		maxChildren = int(maxEntryProcs)
	}
	// maxChildren is guaranteed >= 1 here (default 10, or a positive
	// MaxEntryProcs), so every clamp below keeps each knob >= 1.
	maxSpare = 3
	if maxSpare > maxChildren {
		maxSpare = maxChildren
	}
	minSpare = 1
	if minSpare > maxSpare {
		minSpare = maxSpare
	}
	startServers = 2
	if startServers < minSpare {
		startServers = minSpare
	}
	if startServers > maxSpare {
		startServers = maxSpare
	}
	return maxChildren, startServers, minSpare, maxSpare
}

func needsEntrypoint(runtimeName string) bool {
	switch strings.ToLower(runtimeName) {
	case "python", "node":
		return true
	default:
		return false
	}
}

func renderString(tmplStr string, ctx *RenderContext) (string, error) {
	if !strings.Contains(tmplStr, "{{") {
		return tmplStr, nil // no template syntax, return as-is
	}
	t, err := template.New("").Parse(tmplStr)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, ctx); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func renderStrings(templates []string, ctx *RenderContext) ([]string, error) {
	result := make([]string, len(templates))
	for i, tmpl := range templates {
		rendered, err := renderString(tmpl, ctx)
		if err != nil {
			return nil, fmt.Errorf("template %d: %w", i, err)
		}
		result[i] = rendered
	}
	return result, nil
}

func renderGeneratedFile(templateName string, tenant *provisioner.TenantInfo, ctx *RenderContext, pool poolParams) (GeneratedFile, error) {
	switch templateName {
	case phpFPMPoolTemplate:
		content, err := renderPHPPoolConfig(tenant, ctx, pool)
		if err != nil {
			return GeneratedFile{}, err
		}
		return GeneratedFile{
			Content: []byte(content),
		}, nil
	default:
		return GeneratedFile{}, fmt.Errorf("unsupported runtime config template %q", templateName)
	}
}

// phpPoolDocRoot picks the pool's chdir: the first domain (in
// input order) served by this pool with a non-empty DocumentRoot, else
// the tenant's default docroot. In single-pool mode "served by this
// pool" is every domain — the historical behavior. A static site is served
// by no pool, and its root changes with every version, so it is skipped.
// The root lands in the pool's chdir line, so an unsafe one fails the render.
// Never set PHP's doc_root from it: PHP then opens every script below that
// root, and the pool's other sites run the first one's scripts.
func phpPoolDocRoot(tenant *provisioner.TenantInfo, pool poolParams) (string, error) {
	for _, domain := range tenant.Domains {
		if domain.DocumentRoot == "" || domain.StaticSite != nil {
			continue
		}
		if pool.Effective != "" {
			effective, err := provisioner.EffectivePHPVersion(tenant, domain.PHPVersion)
			if err != nil || effective != pool.Effective {
				continue
			}
		}
		docRoot, err := provisioner.ResolveDocumentRoot(tenant.HomeDir, domain.DocumentRoot)
		if err != nil {
			return "", fmt.Errorf("php pool document root from %s: %w", domain.Name, err)
		}
		return docRoot, nil
	}
	docRoot, err := provisioner.ResolveDocumentRoot(tenant.HomeDir, "")
	if err != nil {
		return "", fmt.Errorf("php pool document root: %w", err)
	}
	return docRoot, nil
}

// phpPoolName is the pool's section name. It doubles as the process title
// suffix ("php-fpm: pool <name>") that orphan reaping matches on, so override
// pools need a name no sibling pool has. The dot separator sits outside the
// username alphabet, mirroring provisioner.PHPSocketName.
func phpPoolName(tenant *provisioner.TenantInfo, effective string) string {
	if (poolParams{Effective: effective}).isOverride(tenant.Runtime.Version) {
		return tenant.Username + ".php-" + effective
	}
	return tenant.Username
}

func renderPHPPoolConfig(tenant *provisioner.TenantInfo, ctx *RenderContext, pool poolParams) (string, error) {
	docRoot, err := phpPoolDocRoot(tenant, pool)
	if err != nil {
		return "", err
	}

	poolName := phpPoolName(tenant, pool.Effective)

	// MaxEntryProcs is a per-tenant worker budget. Zero means the
	// historical default budget of 10, which must also be shared by
	// every pool rather than silently becoming 10 workers per pool.
	maxEntryProcs := tenant.Limits.MaxEntryProcs
	if maxEntryProcs == 0 {
		maxEntryProcs = defaultPHPMaxChildren
	}
	if pool.Count > 1 {
		if uint64(pool.Count) > uint64(maxEntryProcs) {
			return "", fmt.Errorf("max entry processes %d cannot serve %d PHP pools", maxEntryProcs, pool.Count)
		}
		maxEntryProcs /= uint32(pool.Count) // #nosec G115 -- bounded above by maxEntryProcs after the comparison above
	}

	// error_log was /proc/self/fd/2 to inherit the agent's stderr.
	// That breaks under systemd: the agent's fd 2 is a unix socket
	// (systemd-journal-stream), and php-fpm's fopen on a socket fd
	// fails the FPM master initialisation with exit 78 — confirmed
	// during the first live smoke test (php-fpm exited
	// silently because it couldn't open its own error log to write
	// the error). Logging to a per-tenant file under logs/ also
	// matches what operators expect from a hosting panel.
	errorLog := provisioner.PHPFPMLogPath(tenant.HomeDir)

	// pm tuning: pm.max_children follows the plan's MaxEntryProcs when
	// set, else the built-in default of 10. The spare/start knobs are
	// clamped against max_children so php-fpm's dynamic-pm invariant
	// (max_children >= max_spare_servers >= min_spare_servers >= 1, and
	// start_servers within [min_spare, max_spare]) always holds — a raw
	// max_children of 1 or 2 against the default max_spare=3 makes the
	// FPM master refuse to start, taking the tenant's PHP down.
	maxChildren, startServers, minSpare, maxSpare := phpPoolTuning(maxEntryProcs)

	// DB socket overrides: PHP's mysqli.default_socket on Debian
	// historically points at /var/run/mysqld/mysqld.sock. Inside
	// nsjail we bind-mount the canonical /run/mysqld and
	// /run/postgresql paths (see nsjail.go template). Override the
	// PHP-side defaults so apps that connect to "localhost" — which
	// PHP forces onto the unix socket — find the socket inside the
	// jail. Without this WordPress, Joomla, and any other app using
	// `localhost` for MariaDB report "Error establishing a database
	// connection" because the default socket path is unreachable
	// from the namespace. Caught 2026-04-30.
	base := fmt.Sprintf(`[global]
daemonize = no
error_log = %s

[%s]
user = %s
group = %s
; The agent passes the bound socket in through FPM_SOCKETS; php-fpm only
; matches it against this address and never binds or chmods the path.
listen = %s
; pm tuning. ondemand's 10s idle timeout meant every cold request
; paid the full nsjail+php-fpm spawn cost (~300-500ms) — visible
; as a noticeable hesitation on the first hit after a brief idle
; period. dynamic with always-warm workers absorbs the fork
; latency for normal traffic while still capping the worker count
; (default 10, or the plan's max_entry_procs) for low-traffic tenants.
pm = dynamic
pm.max_children = %d
pm.start_servers = %d
pm.min_spare_servers = %d
pm.max_spare_servers = %d
pm.process_idle_timeout = 60s
pm.max_requests = 500
catch_workers_output = yes
clear_env = no
chdir = %s
php_admin_value[mysqli.default_socket] = /run/mysqld/mysqld.sock
php_admin_value[pdo_mysql.default_socket] = /run/mysqld/mysqld.sock
php_admin_value[mysql.default_socket] = /run/mysqld/mysqld.sock
php_admin_value[pgsql.default_socket_dir] = /run/postgresql
; PHP runs the upload progress handler on any multipart POST naming its
; field, before any script runs (PHP2Shell). The WAF is off by default, so
; the pool removes the handler.
php_admin_flag[session.upload_progress.enabled] = off
`, errorLog, poolName, tenant.Username, tenant.Username, ctx.SocketPath,
		maxChildren, startServers, minSpare, maxSpare, docRoot)

	// php.ini overrides as php_admin_value (not php_value, so
	// ini_set() can't undo). "workers" is the agent's own knob. Keys and
	// values are tenant input written verbatim into the pool file, so an
	// unsupported directive or a value php-fpm would parse as syntax
	// fails the render instead of being dropped: the pool keeps its last
	// valid config and the error tells the tenant why.
	if len(ctx.Settings) > 0 {
		keys := make([]string, 0, len(ctx.Settings))
		for k := range ctx.Settings {
			if k != "workers" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		var invalid []error
		for _, k := range keys {
			if err := validatePHPIniOverride(k, ctx.Settings[k]); err != nil {
				invalid = append(invalid, err)
			}
		}
		if len(invalid) > 0 {
			return "", errors.Join(invalid...)
		}
		var sb strings.Builder
		sb.WriteString(base)
		for _, k := range keys {
			fmt.Fprintf(&sb, "php_admin_value[%s] = %s\n", k, ctx.Settings[k])
		}
		return sb.String(), nil
	}
	return base, nil
}
