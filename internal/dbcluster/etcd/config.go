package etcd

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// tlsDir is where this member's PEM material lives.
func (p *Provisioner) tlsDir(spec Spec) string {
	return filepath.Join(p.paths.ConfigDir, "tls", spec.MemberName)
}

func peerURL(host string, port int) string {
	return "https://" + net.JoinHostPort(host, strconv.Itoa(port))
}

func clientURL(host string, port int) string {
	return "https://" + net.JoinHostPort(host, strconv.Itoa(port))
}

// writeTLS materialises the panel-minted PEM files root-owned 0600.
func (p *Provisioner) writeTLS(spec Spec) error {
	dir := p.tlsDir(spec)
	if err := ensureDirMode(dir, 0o700); err != nil {
		return fmt.Errorf("prepare etcd tls dir: %w", err)
	}
	files := []struct {
		name string
		data []byte
	}{
		{"ca.crt", spec.TLS.CACert},
		{"server.crt", spec.TLS.ServerCert},
		{"server.key", spec.TLS.ServerKey},
		{"client.crt", spec.TLS.ClientCert},
		{"client.key", spec.TLS.ClientKey},
	}
	for _, f := range files {
		if err := writeFileMode(filepath.Join(dir, f.name), f.data, 0o600); err != nil {
			return fmt.Errorf("write etcd %s: %w", f.name, err)
		}
	}
	return nil
}

// writeConfig renders etcd.conf.yml. The fields are emitted in a fixed
// order so the file is stable across reconciles. clusterState is "new" only
// on first formation of an empty member; "existing" thereafter.
func (p *Provisioner) writeConfig(spec Spec, clusterState string) error {
	if err := ensureDirMode(p.paths.ConfigDir, 0o700); err != nil {
		return fmt.Errorf("prepare etcd config dir: %w", err)
	}
	tlsDir := p.tlsDir(spec)
	caFile := filepath.Join(tlsDir, "ca.crt")
	certFile := filepath.Join(tlsDir, "server.crt")
	keyFile := filepath.Join(tlsDir, "server.key")

	peers := make([]string, 0, len(spec.InitialCluster))
	for _, peer := range spec.InitialCluster {
		peers = append(peers, peer.Name+"="+peer.PeerURL)
	}

	cfg := etcdConfig{
		Name:                     spec.MemberName,
		DataDir:                  p.memberDataDir(spec),
		InitialClusterToken:      spec.ClusterToken,
		InitialClusterState:      clusterState,
		InitialCluster:           strings.Join(peers, ","),
		InitialAdvertisePeerURLs: peerURL(spec.AdvertiseHost, spec.PeerPort),
		ListenPeerURLs:           peerURL(spec.AdvertiseHost, spec.PeerPort),
		AdvertiseClientURLs:      clientURL(spec.AdvertiseHost, spec.ClientPort),
		ListenClientURLs:         clientURL(spec.AdvertiseHost, spec.ClientPort) + "," + clientURL("127.0.0.1", spec.ClientPort),
		EnableV2:                 false,
		AutoCompactionMode:       "periodic",
		AutoCompactionRetention:  "1",
		PeerTransportSecurity: transportSecurity{
			CertFile:       certFile,
			KeyFile:        keyFile,
			TrustedCAFile:  caFile,
			ClientCertAuth: true,
		},
		ClientTransportSecurity: transportSecurity{
			CertFile:       certFile,
			KeyFile:        keyFile,
			TrustedCAFile:  caFile,
			ClientCertAuth: true,
		},
	}
	body, err := yaml.Marshal(&cfg)
	if err != nil {
		return fmt.Errorf("render etcd config: %w", err)
	}

	path := filepath.Join(p.paths.ConfigDir, "etcd.conf.yml")
	if err := writeFileMode(path, body, 0o600); err != nil {
		return fmt.Errorf("write etcd config: %w", err)
	}
	return nil
}

// ConfiguredPeerHosts returns the hosts of the other members in the etcd
// config the provisioner last wrote under configDir: the initial-cluster
// entries minus this member, matched by name and canonical advertised peer
// host. The self entry must match the advertised endpoint, and every entry
// must be valid before any peers are returned.
// It returns nil without an error when no config exists yet.
func ConfiguredPeerHosts(configDir string) ([]string, error) {
	body, err := os.ReadFile(filepath.Join(configDir, "etcd.conf.yml")) // #nosec G304 -- agent-written etcd config under a fixed directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read etcd config: %w", err)
	}
	var cfg etcdConfig
	if err := yaml.Unmarshal(body, &cfg); err != nil {
		// YAML diagnostics can quote config values, including credentials.
		return nil, errors.New("parse etcd config: invalid YAML")
	}
	if !validMemberName(cfg.Name) {
		return nil, errors.New("etcd config has no valid member name")
	}
	self, err := configuredPeerURL(cfg.InitialAdvertisePeerURLs)
	if err != nil {
		return nil, fmt.Errorf("etcd advertised peer URL: %w", err)
	}
	selfHost := canonicalPeerHost(self.Hostname())
	foundSelf := false
	seenNames := make(map[string]bool)
	var hosts []string
	for i, entry := range strings.Split(cfg.InitialCluster, ",") {
		name, peer, ok := strings.Cut(entry, "=")
		if !ok || !validMemberName(name) || seenNames[name] {
			return nil, fmt.Errorf("etcd initial-cluster entry %d has an invalid or duplicate member name", i+1)
		}
		seenNames[name] = true
		u, err := configuredPeerURL(peer)
		if err != nil {
			return nil, fmt.Errorf("etcd initial-cluster entry %d: %w", i+1, err)
		}
		host := canonicalPeerHost(u.Hostname())
		if name == cfg.Name {
			if host != selfHost || u.Port() != self.Port() {
				return nil, errors.New("etcd self entry does not match the advertised peer URL")
			}
			foundSelf = true
		}
		if host == selfHost || slices.Contains(hosts, host) {
			continue
		}
		hosts = append(hosts, host)
	}
	if !foundSelf {
		return nil, errors.New("etcd member is absent from initial-cluster")
	}
	return hosts, nil
}

func configuredPeerURL(raw string) (*url.URL, error) {
	// Match the writer's URL contract without returning raw URLs in errors:
	// malformed input may carry credentials that callers must not log.
	if !validPeerURL(raw) {
		return nil, errors.New("invalid etcd peer URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("invalid etcd peer URL")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return nil, errors.New("invalid etcd peer endpoint")
	}
	return u, nil
}

func canonicalPeerHost(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return addr.Unmap().String()
	}
	return host
}

type etcdConfig struct {
	Name                     string            `yaml:"name"`
	DataDir                  string            `yaml:"data-dir"`
	InitialClusterToken      string            `yaml:"initial-cluster-token"`
	InitialClusterState      string            `yaml:"initial-cluster-state"`
	InitialCluster           string            `yaml:"initial-cluster"`
	InitialAdvertisePeerURLs string            `yaml:"initial-advertise-peer-urls"`
	ListenPeerURLs           string            `yaml:"listen-peer-urls"`
	AdvertiseClientURLs      string            `yaml:"advertise-client-urls"`
	ListenClientURLs         string            `yaml:"listen-client-urls"`
	EnableV2                 bool              `yaml:"enable-v2"`
	AutoCompactionMode       string            `yaml:"auto-compaction-mode"`
	AutoCompactionRetention  string            `yaml:"auto-compaction-retention"`
	PeerTransportSecurity    transportSecurity `yaml:"peer-transport-security"`
	ClientTransportSecurity  transportSecurity `yaml:"client-transport-security"`
}

type transportSecurity struct {
	CertFile       string `yaml:"cert-file"`
	KeyFile        string `yaml:"key-file"`
	TrustedCAFile  string `yaml:"trusted-ca-file"`
	ClientCertAuth bool   `yaml:"client-cert-auth"`
}

// writeUnit installs a dedicated systemd unit so etcd runs against our
// config file deterministically across distros, independent of whatever
// packaged unit + defaults the distro ships.
func (p *Provisioner) writeUnit() error {
	if dir := filepath.Dir(p.paths.UnitPath); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create systemd unit dir: %w", err)
		}
	}
	configPath := filepath.Join(p.paths.ConfigDir, "etcd.conf.yml")
	unit := "[Unit]\n" +
		"Description=PHPanel etcd (database HA cluster member)\n" +
		"Documentation=https://etcd.io/docs/\n" +
		"After=network-online.target\n" +
		"Wants=network-online.target\n\n" +
		"[Service]\n" +
		"Type=notify\n" +
		"ExecStart=" + p.paths.EtcdBin + " --config-file=" + configPath + "\n" +
		"Restart=always\n" +
		"RestartSec=5\n" +
		"LimitNOFILE=65536\n\n" +
		"[Install]\n" +
		"WantedBy=multi-user.target\n"
	// 0600 root-owned: systemd reads units as root, so they need not be
	// world-readable; the tighter mode also satisfies the security gate.
	if err := writeFileMode(p.paths.UnitPath, []byte(unit), 0o600); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}
	return nil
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
