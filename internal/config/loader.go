package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

// ErrDNSClusterConfigRemoved is returned for a configuration that still sets
// dns_cluster. DNS clustering is configured in the panel; ignoring the old
// block would leave an operator believing the node is clustered.
var ErrDNSClusterConfigRemoved = errors.New("dns_cluster is no longer read by the agent; configure DNS clustering in the panel (Settings > Nameservers)")

func Load(path string) (*Config, error) {
	k, named, miscasedDNS, err := load(path)
	if err != nil {
		return nil, err
	}
	if k.Exists("dns_cluster") {
		return nil, ErrDNSClusterConfigRemoved
	}

	cfg := Config{named: named, miscasedDNS: miscasedDNS}
	if err := k.Unmarshal("", &cfg); err != nil {
		return nil, err
	}
	if err := cfg.validateProfile(); err != nil {
		return nil, err
	}
	// Each staging area's sweep removes every slot directory it did not open,
	// so two areas in one directory would delete each other's archives.
	if filepath.Clean(cfg.Tenants.StaticStagingRoot) == filepath.Clean(cfg.Tenants.MigrationStagingRoot) {
		return nil, fmt.Errorf("tenants.static_staging_root %q must differ from tenants.migration_staging_root",
			cfg.Tenants.StaticStagingRoot)
	}
	return &cfg, nil
}

// StatePath returns state.path from the defaults, the file at path and the
// environment, as Load does, without validating anything else. Recovery
// tooling uses it so a key an older agent accepted cannot hide the state.
func StatePath(path string) (string, error) {
	k, _, _, err := load(path)
	if err != nil {
		return "", err
	}
	return k.String("state.path"), nil
}

// load merges the defaults, the file at path and the PHPANEL_ environment. It
// also returns the keys the file or the environment set, lower-cased because
// Unmarshal matches a key without a default in any case. miscasedDNS is the
// file's provisioners.dns key as written when it is not in lower case: the
// default then wins over its value.
func load(path string) (k *koanf.Koanf, named map[string]struct{}, miscasedDNS string, err error) {
	k = koanf.New(".")

	// Defaults
	defaults := map[string]any{
		"certs_dir":              "/etc/phpanel/certs",
		"server.listen":          ":9090",
		"dav.enabled":            false,
		"dav.listen":             ":8843",
		"dav.cert_file":          "/etc/phpanel/certs/host.crt",
		"dav.key_file":           "/etc/phpanel/certs/host.key",
		"provisioners.web":       "nginx",
		"provisioners.dns":       "knot",
		"provisioners.mail.smtp": "postfix",
		"provisioners.mail.imap": "dovecot",
		"provisioners.mail.spam": "rspamd",
		"provisioners.mail.outbound_rate_limit_per_hour": 100,
		"provisioners.mail.outbound_rate_limit_burst":    200,
		"tenants.home_base":                              "/home",
		"tenants.socket_dir":                             "/run/phpanel",
		"tenants.migration_staging_root":                 "/var/lib/phpanel-agent/migrations",
		"tenants.static_staging_root":                    "/var/lib/phpanel-agent/static-uploads",
		"tenants.default_limits.cpu_cores":               1,
		"tenants.default_limits.memory_mb":               512,
		"tenants.default_limits.disk_gb":                 10,
		"tenants.default_limits.pids_max":                50,
		"tenants.default_limits.io_read_mbps":            50,
		"tenants.default_limits.io_write_mbps":           25,
		"ssl.acme.provider":                              "letsencrypt",
		"ssl.acme.challenge":                             "http-01",
		"ssl.acme.renewal_interval":                      "12h",
		"ssl.acme.renewal_window":                        "720h",
		"ssl.cert_dir":                                   "/etc/phpanel/certs/domains",
		"runtimes.definitions_dir":                       "/etc/phpanel/runtimes",
		"runtimes.nsjail_profiles_dir":                   "/etc/phpanel/nsjail",
		"runtimes.require_nsjail":                        false,
		"state.path":                                     "/var/lib/phpanel/agent.state",
		"state.key_path":                                 "/etc/phpanel/state.key",
		"state.idempotency_ttl":                          "24h",
		"state.snapshot_interval":                        "6h",
		"metrics.listen":                                 ":9100",
		"observability.log_level":                        "info",
		"observability.log_format":                       "json",
		"observability.health_check_interval":            "60s",
		"observability.otlp_endpoint":                    "",
		"observability.otlp_insecure":                    false,
		"observability.service_name":                     "phpanel-agent",
		"reconciliation.interval":                        "5m",
		"reconciliation.auto_fix":                        true,
		"updates.allow_hot_patch":                        true,
		"updates.gpg_key":                                "/etc/phpanel/release.gpg",
		"control.enabled":                                false,
		"control.heartbeat_interval":                     "15s",
		"control.heartbeat_timeout":                      "5s",
		"control.event_outbox_size":                      10000,
		"apps.dir":                                       "/etc/phpanel/apps",
		"apps.cache_dir":                                 "/var/cache/phpanel/apps",
		"apps.redis.enabled":                             false,
		"apps.redis.host":                                "127.0.0.1",
		"apps.redis.port":                                6379,
		"apps.redis.socket":                              "",
		"apps.redis.password":                            "",
		"apps.redis.acl_admin_user":                      "",
		"apps.redis.acl_admin_password":                  "",
	}
	if err := k.Load(confmap.Provider(defaults, "."), nil); err != nil {
		return nil, nil, "", err
	}

	// File
	fromFile := koanf.New(".")
	if err := fromFile.Load(file.Provider(path), yaml.Parser()); err != nil {
		return nil, nil, "", err
	}
	if err := k.Merge(fromFile); err != nil {
		return nil, nil, "", err
	}
	named = make(map[string]struct{})
	for _, key := range fromFile.Keys() {
		lower := strings.ToLower(key)
		named[lower] = struct{}{}
		if lower == "provisioners.dns" && key != lower {
			miscasedDNS = key
		}
	}

	// Environment variables use "__" (double underscore) as nesting separator.
	// Single "_" is preserved as-is for snake_case keys.
	// Examples:
	//   PHPANEL_BOOTSTRAP__TOKEN     -> bootstrap.token
	//   PHPANEL_CERTS_DIR            -> certs_dir
	//   PHPANEL_UPDATES__ALLOW_HOT_PATCH -> updates.allow_hot_patch
	//   PHPANEL_OBSERVABILITY__LOG_LEVEL -> observability.log_level
	if err := k.Load(env.Provider(".", env.Opt{
		Prefix: "PHPANEL_",
		TransformFunc: func(k, v string) (string, any) {
			key := strings.TrimPrefix(k, "PHPANEL_")
			key = strings.ToLower(key)
			key = strings.ReplaceAll(key, "__", ".")
			// An empty variable must not blank the profile in the file: the
			// node would come up as a full hosting node.
			if key == "profile" && strings.TrimSpace(v) == "" {
				return "", nil
			}
			named[key] = struct{}{}
			return key, v
		},
	}), nil); err != nil {
		return nil, nil, "", err
	}
	return k, named, miscasedDNS, nil
}

// ProfileRequested is for update and recovery checks. Even an unknown
// profile must keep older agents from starting a full hosting node.
func ProfileRequested(path string) (bool, error) {
	k, _, _, err := load(path)
	if err != nil {
		return false, err
	}
	for key, value := range k.Raw() {
		if strings.EqualFold(key, "profile") && value != nil && strings.TrimSpace(fmt.Sprint(value)) != "" {
			return true, nil
		}
	}
	return false, nil
}
