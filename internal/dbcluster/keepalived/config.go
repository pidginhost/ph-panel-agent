package keepalived

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// writeCheckScript writes the VRRP track script: keepalived runs it
// periodically; non-zero exit makes keepalived put the VRRP instance down so
// the VIP fails over to a node whose router is live.
func (p *Provisioner) writeCheckScript(spec Spec) error {
	if dir := filepath.Dir(p.paths.CheckScriptPath); dir != "" {
		if err := ensureDirMode(dir, 0o750); err != nil {
			return fmt.Errorf("prepare keepalived script dir: %w", err)
		}
	}
	script := "#!/bin/sh\n" +
		"# Managed by PHPanel agent — HAProxy write frontend liveness check.\n" +
		"if ss -H -ltnp 'sport = :" + strconv.Itoa(spec.CheckPort) + "' 2>/dev/null | grep -q 'users:((\"haproxy\"'; then\n" +
		"    exit 0\n" +
		"fi\n" +
		"exit 1\n"
	if err := writeFileMode(p.paths.CheckScriptPath, []byte(script), 0o755); err != nil {
		return fmt.Errorf("write keepalived check script: %w", err)
	}
	return nil
}

// writeConfig renders keepalived.conf. Every member runs in BACKUP +
// nopreempt so the first live node holds the VIP and recovery does not flap it;
// the track script ties VIP ownership to a live local HAProxy.
func (p *Provisioner) writeConfig(spec Spec) error {
	if err := ensureDirMode(p.paths.ConfigDir, 0o750); err != nil {
		return fmt.Errorf("prepare keepalived config dir: %w", err)
	}

	instance := "phpanel_vip_" + strconv.Itoa(spec.VirtualRouterID)
	var b strings.Builder
	b.WriteString("# Managed by PHPanel agent — do not edit by hand.\n")
	b.WriteString("vrrp_script chk_haproxy {\n")
	b.WriteString("    script \"" + p.paths.CheckScriptPath + "\"\n")
	b.WriteString("    interval 2\n")
	b.WriteString("    fall 2\n")
	b.WriteString("    rise 2\n")
	b.WriteString("}\n\n")
	fmt.Fprintf(&b, "vrrp_instance %s {\n", instance)
	b.WriteString("    state BACKUP\n")
	b.WriteString("    interface " + spec.Interface + "\n")
	fmt.Fprintf(&b, "    virtual_router_id %d\n", spec.VirtualRouterID)
	fmt.Fprintf(&b, "    priority %d\n", spec.Priority)
	b.WriteString("    advert_int 1\n")
	b.WriteString("    nopreempt\n")
	b.WriteString("    authentication {\n")
	b.WriteString("        auth_type PASS\n")
	b.WriteString("        auth_pass " + spec.AuthPass + "\n")
	b.WriteString("    }\n")
	b.WriteString("    virtual_ipaddress {\n")
	b.WriteString("        " + spec.VIP + "\n")
	b.WriteString("    }\n")
	b.WriteString("    track_script {\n")
	b.WriteString("        chk_haproxy\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")

	if err := writeFileMode(filepath.Join(p.paths.ConfigDir, "keepalived.conf"), []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("write keepalived config: %w", err)
	}
	return nil
}

// writeUnit installs a dedicated systemd unit so keepalived runs against our
// config deterministically across distros.
func (p *Provisioner) writeUnit() error {
	if dir := filepath.Dir(p.paths.UnitPath); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create systemd unit dir: %w", err)
		}
	}
	configPath := filepath.Join(p.paths.ConfigDir, "keepalived.conf")
	unit := "[Unit]\n" +
		"Description=PHPanel keepalived (PostgreSQL HA cluster VIP)\n" +
		"Documentation=https://keepalived.org/\n" +
		"After=network-online.target phpanel-haproxy.service\n" +
		"Wants=network-online.target\n\n" +
		"[Service]\n" +
		"Type=simple\n" +
		"ExecStart=" + p.paths.KeepalivedBin + " -n -f " + configPath + " --dont-fork\n" +
		"ExecReload=/bin/kill -HUP $MAINPID\n" +
		"Restart=on-failure\n" +
		"RestartSec=5\n\n" +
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
