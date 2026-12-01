package patroni

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func (p *Provisioner) tlsDir() string { return filepath.Join(p.paths.ConfigDir, "tls") }

// writeTLS materialises the etcd client CA + cert + key as 0600 files.
func (p *Provisioner) writeTLS(spec Spec) error {
	dir := p.tlsDir()
	if err := ensureDirMode(dir, 0o700); err != nil {
		return fmt.Errorf("prepare patroni tls dir: %w", err)
	}
	files := []struct {
		name string
		data []byte
	}{
		{"ca.crt", spec.EtcdTLS.CACert},
		{"client.crt", spec.EtcdTLS.ClientCert},
		{"client.key", spec.EtcdTLS.ClientKey},
	}
	for _, f := range files {
		if err := writeFileMode(filepath.Join(dir, f.name), f.data, 0o600); err != nil {
			return fmt.Errorf("write patroni %s: %w", f.name, err)
		}
	}
	return nil
}

type patroniConfig struct {
	Scope      string            `yaml:"scope"`
	Name       string            `yaml:"name"`
	RestAPI    restAPISection    `yaml:"restapi"`
	Etcd3      etcd3Section      `yaml:"etcd3"`
	Bootstrap  *bootstrapSection `yaml:"bootstrap,omitempty"`
	PostgreSQL postgresqlSection `yaml:"postgresql"`
	Watchdog   map[string]string `yaml:"watchdog"`
}

type restAPISection struct {
	Listen         string     `yaml:"listen"`
	ConnectAddress string     `yaml:"connect_address"`
	Authentication credential `yaml:"authentication"`
}

type etcd3Section struct {
	Hosts    []string `yaml:"hosts"`
	Protocol string   `yaml:"protocol"`
	CACert   string   `yaml:"cacert"`
	Cert     string   `yaml:"cert"`
	Key      string   `yaml:"key"`
}

type bootstrapSection struct {
	DCS    map[string]any `yaml:"dcs"`
	InitDB []any          `yaml:"initdb"`
	PgHBA  []string       `yaml:"pg_hba"`
}

type postgresqlSection struct {
	Listen         string            `yaml:"listen"`
	ConnectAddress string            `yaml:"connect_address"`
	DataDir        string            `yaml:"data_dir"`
	BinDir         string            `yaml:"bin_dir"`
	Authentication pgAuthSection     `yaml:"authentication"`
	Parameters     map[string]string `yaml:"parameters"`
}

type pgAuthSection struct {
	Superuser   credential `yaml:"superuser"`
	Replication credential `yaml:"replication"`
}

type credential struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

// writeConfig renders patroni.yml. The primary carries a bootstrap section
// (initdb + DCS tuning + pg_hba); a replica omits it and joins via Patroni's
// create_replica machinery.
func (p *Provisioner) writeConfig(spec Spec) error {
	if err := ensureDirMode(p.paths.ConfigDir, 0o700); err != nil {
		return fmt.Errorf("prepare patroni config dir: %w", err)
	}
	tlsDir := p.tlsDir()
	restAddr := hostPort(spec.AdvertiseHost, spec.RestPort)
	pgAddr := hostPort(spec.AdvertiseHost, spec.PostgresPort)

	cfg := patroniConfig{
		Scope: spec.Scope,
		Name:  spec.MemberName,
		RestAPI: restAPISection{
			Listen:         restAddr,
			ConnectAddress: restAddr,
			Authentication: credential{Username: spec.Secrets.RestUsername, Password: spec.Secrets.RestPassword},
		},
		Etcd3: etcd3Section{
			Hosts:    etcdHostList(spec.EtcdEndpoints),
			Protocol: "https",
			CACert:   filepath.Join(tlsDir, "ca.crt"),
			Cert:     filepath.Join(tlsDir, "client.crt"),
			Key:      filepath.Join(tlsDir, "client.key"),
		},
		PostgreSQL: postgresqlSection{
			Listen:         pgAddr,
			ConnectAddress: pgAddr,
			DataDir:        p.dataDir(spec),
			BinDir:         postgresBinDir(p.plat.ID(), spec.PostgresVersion),
			Authentication: pgAuthSection{
				Superuser:   credential{Username: "postgres", Password: spec.Secrets.SuperuserPassword},
				Replication: credential{Username: spec.Secrets.ReplicationUsername, Password: spec.Secrets.ReplicationPassword},
			},
			Parameters: map[string]string{
				"unix_socket_directories": "/var/run/postgresql",
			},
		},
		Watchdog: map[string]string{
			"mode":   spec.WatchdogMode,
			"device": p.paths.WatchdogDevice,
		},
	}
	if spec.BootstrapPrimary {
		cfg.Bootstrap = primaryBootstrap(spec)
	}

	body, err := yaml.Marshal(&cfg)
	if err != nil {
		return fmt.Errorf("render patroni config: %w", err)
	}
	if err := writeFileMode(filepath.Join(p.paths.ConfigDir, "patroni.yml"), body, 0o600); err != nil {
		return fmt.Errorf("write patroni config: %w", err)
	}
	return nil
}

func (p *Provisioner) dataDir(spec Spec) string {
	if strings.TrimSpace(spec.DataDir) != "" {
		return spec.DataDir
	}
	return p.paths.DataDir
}

// primaryBootstrap builds the bootstrap section the first leader applies once:
// the DCS tuning (section 7 RTO targets), initdb options, and pg_hba.
func primaryBootstrap(spec Spec) *bootstrapSection {
	dcs := map[string]any{
		"ttl":                     10,
		"loop_wait":               3,
		"retry_timeout":           3,
		"maximum_lag_on_failover": 1048576,
		"synchronous_mode":        spec.SyncMode != "off",
		"failsafe_mode":           true,
		"postgresql": map[string]any{
			"use_pg_rewind": true,
		},
	}
	if strings.EqualFold(spec.SyncMode, "strict") {
		dcs["synchronous_mode_strict"] = true
	}
	return &bootstrapSection{
		DCS: dcs,
		InitDB: []any{
			map[string]string{"encoding": "UTF8"},
			"data-checksums",
		},
		PgHBA: []string{
			"local all all peer",
			"host replication " + spec.Secrets.ReplicationUsername + " 0.0.0.0/0 scram-sha-256",
			"host replication " + spec.Secrets.ReplicationUsername + " ::/0 scram-sha-256",
			"host all all 0.0.0.0/0 scram-sha-256",
			"host all all ::/0 scram-sha-256",
		},
	}
}

// ensureWatchdog prepares the software watchdog when watchdog.mode=required.
// It persists the softdog module across reboots, loads it now, and hands the
// watchdog device to postgres so the postgres-run Patroni can arm it. A no-op
// for automatic/off, where Patroni degrades gracefully without a device.
func (p *Provisioner) ensureWatchdog(ctx context.Context, spec Spec) error {
	if !strings.EqualFold(strings.TrimSpace(spec.WatchdogMode), "required") {
		return nil
	}
	if dir := filepath.Dir(p.paths.ModulesLoadPath); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create modules-load dir: %w", err)
		}
	}
	if err := writeFileMode(p.paths.ModulesLoadPath, []byte("softdog\n"), 0o644); err != nil {
		return fmt.Errorf("persist softdog module: %w", err)
	}
	if err := p.runCommand(ctx, "modprobe", "softdog"); err != nil {
		return fmt.Errorf("load softdog: %w", err)
	}
	if err := p.runCommand(ctx, "chown", "postgres:postgres", p.paths.WatchdogDevice); err != nil {
		return fmt.Errorf("own watchdog device: %w", err)
	}
	return nil
}

// writeUnit installs a dedicated systemd unit so Patroni runs against our
// config deterministically across distros.
func (p *Provisioner) writeUnit(spec Spec) error {
	if dir := filepath.Dir(p.paths.UnitPath); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create systemd unit dir: %w", err)
		}
	}
	configPath := filepath.Join(p.paths.ConfigDir, "patroni.yml")
	watchdogPreStart := ""
	if strings.EqualFold(strings.TrimSpace(spec.WatchdogMode), "required") {
		watchdogPreStart = "ExecStartPre=+/bin/chown postgres:postgres " + p.paths.WatchdogDevice + "\n"
	}
	unit := "[Unit]\n" +
		"Description=PHPanel Patroni (PostgreSQL HA cluster member)\n" +
		"Documentation=https://patroni.readthedocs.io/\n" +
		"After=network-online.target phpanel-etcd.service\n" +
		"Wants=network-online.target\n\n" +
		"[Service]\n" +
		"Type=simple\n" +
		"User=postgres\n" +
		"Group=postgres\n" +
		watchdogPreStart +
		"ExecStart=" + p.paths.PatroniBin + " " + configPath + "\n" +
		"ExecReload=/bin/kill -HUP $MAINPID\n" +
		"Restart=on-failure\n" +
		"RestartSec=5\n" +
		"LimitNOFILE=65536\n\n" +
		"[Install]\n" +
		"WantedBy=multi-user.target\n"
	// 0600 root-owned: systemd reads units as root, so the unit need not be
	// world-readable.
	if err := writeFileMode(p.paths.UnitPath, []byte(unit), 0o600); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}
	return nil
}

// etcdHostList normalizes the panel-supplied https:// client URLs to host:port;
// Patroni's etcd3.hosts carries the scheme via protocol.
func etcdHostList(endpoints []string) []string {
	out := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		out = append(out, endpointHostPort(ep))
	}
	return out
}

func endpointHostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Port() == "" {
		return strings.TrimPrefix(strings.TrimPrefix(raw, "https://"), "http://")
	}
	return net.JoinHostPort(u.Hostname(), u.Port())
}

func ensureDirMode(path string, perm os.FileMode) error {
	if err := os.MkdirAll(path, perm); err != nil {
		return err
	}
	return os.Chmod(path, perm)
}

func writeFileMode(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false
	if err := os.Chmod(path, perm); err != nil {
		return fmt.Errorf("chmod final file: %w", err)
	}
	return nil
}

// postgresPackage is the server package name for the major version.
func postgresPackage(platformID, version string) string {
	major := majorVersion(version)
	switch strings.ToLower(strings.TrimSpace(platformID)) {
	case "rhel", "centos", "rocky", "almalinux", "fedora":
		return "postgresql" + major + "-server"
	default:
		return "postgresql-" + major
	}
}

// postgresBinDir is where the server binaries (postgres, initdb, pg_ctl) live.
func postgresBinDir(platformID, version string) string {
	major := majorVersion(version)
	switch strings.ToLower(strings.TrimSpace(platformID)) {
	case "rhel", "centos", "rocky", "almalinux", "fedora":
		return "/usr/pgsql-" + major + "/bin"
	default:
		return "/usr/lib/postgresql/" + major + "/bin"
	}
}

func majorVersion(version string) string {
	v := strings.TrimSpace(version)
	if i := strings.IndexByte(v, '.'); i >= 0 {
		return v[:i]
	}
	return v
}
