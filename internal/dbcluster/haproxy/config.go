package haproxy

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// writeConfig renders haproxy.cfg: a TCP router with a write frontend that
// health-checks Patroni REST GET /leader (only the leader answers 200) and a
// read frontend that checks GET /replica, each balancing across the cluster's
// members. The section-7 default-server tuning gives the sub-10s RTO budget.
func (p *Provisioner) writeConfig(spec Spec) error {
	if err := ensureDirMode(p.paths.ConfigDir, 0o750); err != nil {
		return fmt.Errorf("prepare haproxy config dir: %w", err)
	}

	var b strings.Builder
	b.WriteString("# Managed by PHPanel agent — do not edit by hand.\n")
	b.WriteString("global\n")
	b.WriteString("    log /dev/log local0\n")
	b.WriteString("    maxconn 2048\n\n")
	b.WriteString("defaults\n")
	b.WriteString("    mode tcp\n")
	b.WriteString("    log global\n")
	b.WriteString("    option tcplog\n")
	b.WriteString("    retries 2\n")
	b.WriteString("    timeout connect 5s\n")
	b.WriteString("    timeout client 30m\n")
	b.WriteString("    timeout server 30m\n")
	b.WriteString("    timeout check 3s\n")
	b.WriteString("    default-server inter 1000 fall 2 rise 2 on-marked-down shutdown-sessions\n\n")

	// Write frontend → leader-only backend.
	fmt.Fprintf(&b, "frontend pg_write\n    bind *:%d\n    default_backend pg_write_be\n\n", spec.WritePort)
	b.WriteString("backend pg_write_be\n")
	b.WriteString("    option httpchk GET /leader\n")
	b.WriteString("    http-check expect status 200\n")
	for _, srv := range spec.Backends {
		b.WriteString("    " + serverLine(srv) + "\n")
	}
	b.WriteString("\n")

	// Read frontend → replica-balanced backend.
	fmt.Fprintf(&b, "frontend pg_read\n    bind *:%d\n    default_backend pg_read_be\n\n", spec.ReadPort)
	b.WriteString("backend pg_read_be\n")
	b.WriteString("    balance roundrobin\n")
	b.WriteString("    option httpchk GET /replica\n")
	b.WriteString("    http-check expect status 200\n")
	for _, srv := range spec.Backends {
		b.WriteString("    " + serverLine(srv) + "\n")
	}

	if err := writeFileMode(filepath.Join(p.paths.ConfigDir, "haproxy.cfg"), []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("write haproxy config: %w", err)
	}
	return nil
}

// serverLine renders one backend as an HAProxy server line, health-checked on
// the member's Patroni REST port. net.JoinHostPort brackets IPv6 hosts.
func serverLine(b Backend) string {
	addr := net.JoinHostPort(b.Host, strconv.Itoa(b.PostgresPort))
	return fmt.Sprintf("server %s %s check port %d", b.Name, addr, b.RestPort)
}

// writeUnit installs a dedicated systemd unit so HAProxy runs against our
// config deterministically across distros.
func (p *Provisioner) writeUnit() error {
	if dir := filepath.Dir(p.paths.UnitPath); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create systemd unit dir: %w", err)
		}
	}
	configPath := filepath.Join(p.paths.ConfigDir, "haproxy.cfg")
	unit := "[Unit]\n" +
		"Description=PHPanel HAProxy (PostgreSQL HA cluster router)\n" +
		"Documentation=https://www.haproxy.org/\n" +
		"After=network-online.target\n" +
		"Wants=network-online.target\n\n" +
		"[Service]\n" +
		"Type=notify\n" +
		"ExecStartPre=" + p.paths.HAProxyBin + " -c -q -f " + configPath + "\n" +
		"ExecStart=" + p.paths.HAProxyBin + " -Ws -f " + configPath + "\n" +
		"ExecReload=" + p.paths.HAProxyBin + " -c -q -f " + configPath + "\n" +
		"ExecReload=/bin/kill -USR2 $MAINPID\n" +
		"Restart=on-failure\n" +
		"RestartSec=5\n" +
		"LimitNOFILE=65536\n\n" +
		"[Install]\n" +
		"WantedBy=multi-user.target\n"
	// 0600 root-owned: systemd reads units as root.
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
