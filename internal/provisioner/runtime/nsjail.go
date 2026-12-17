package runtime

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"text/template"
)

// NsjailConfig holds the parameters for rendering an nsjail config file.
type NsjailConfig struct {
	TenantName    string
	UID           int
	GID           int
	HomeDir       string
	RuntimeBinary string

	// SeccompProfile is an inline Kafel policy snippet. Mutually
	// exclusive with SeccompPolicyFile; if both are set the file
	// wins. Kept for tests and ad-hoc overrides.
	SeccompProfile string

	// SeccompPolicyFile is an absolute path to a Kafel policy
	// shipped by the agent (see internal/host/nsjail/*.cfg). The
	// runtime provisioner resolves it from the runtime def's
	// NsjailProfile field against cfg.Runtimes.NsjailProfilesDir
	// (see Provisioner.resolveSeccomp). Empty means "no seccomp" —
	// the rendered nsjail config skips the seccomp block, falling
	// back to namespace + cgroup confinement only. Under
	// require_nsjail a missing declared profile is rejected before
	// this struct is built, so an empty value here then means the
	// runtime legitimately declares no profile.
	SeccompPolicyFile string

	// UseCoreScheduling asks nsjail to place the jail in its own Linux
	// core-scheduling group (PR_SCHED_CORE), so a tenant never shares an
	// SMT sibling with another tenant's threads. Opt-in: it needs a
	// kernel >= 5.14 built with CONFIG_SCHED_CORE and an nsjail that
	// knows the config field, and nsjail aborts the launch when the
	// prctl fails. The caller gates on both before setting this; the
	// field is omitted from the rendered config when false so older
	// nsjail builds keep parsing it.
	UseCoreScheduling bool

	// Env is the runtime's KEY=VALUE environment (definition env merged
	// with the tenant's). It is rendered as envar entries: nsjail clears
	// the child's environment and sets exactly these, so the values reach
	// the jailed runtime without ever being placed in the environment of
	// the root nsjail process, where loader variables act before any
	// privilege drop. The rendered file can carry tenant secrets, so the
	// caller writes it readable by root only.
	Env []string

	// RuntimeConfigDir is the tenant's generated runtime config directory
	// (the php-fpm pool file lives there). It is the only part of the
	// agent's /etc tree the jail sees, read-only. Empty binds nothing.
	RuntimeConfigDir string

	// HostFiles are the host name-resolution files copied into the jail's
	// generated /etc.
	HostFiles JailHostFiles
}

// JailHostFiles are snapshots of host files the jail's /etc repeats. The
// caller reads them at render time, so a host change rewrites the config
// and restarts the pool once.
type JailHostFiles struct {
	Hosts  []byte
	Resolv []byte
}

// jailShell is the login shell tenant accounts get (useradd -s).
const jailShell = "/usr/sbin/nologin"

// jailEtcNsswitch keeps every lookup on the generated files and DNS.
const jailEtcNsswitch = `passwd: files
group: files
shadow: files
hosts: files dns
networks: files
protocols: files
services: files
`

// jailEtcBind is a host /etc path bound read-only into the jail.
type jailEtcBind struct {
	Path string
	// Optional paths are skipped when the host lacks them (nsjail
	// mandatory: false); the rest are present on every supported node.
	Optional bool
}

// jailEtcBinds is the whole of the host /etc a jail sees. It is an allowlist:
// a package that adds files to /etc stays invisible until it is listed here.
var jailEtcBinds = []jailEtcBind{
	{Path: "/etc/ld.so.cache"},
	{Path: "/etc/alternatives"},
	{Path: "/etc/ssl"},
	{Path: "/etc/php", Optional: true},
	{Path: "/etc/localtime", Optional: true},
	{Path: "/etc/timezone", Optional: true},
	{Path: "/etc/services", Optional: true},
	{Path: "/etc/protocols", Optional: true},
	{Path: "/etc/host.conf", Optional: true},
	{Path: "/etc/gai.conf", Optional: true},
	{Path: "/etc/mime.types", Optional: true},
	{Path: "/etc/ImageMagick-6", Optional: true},
	{Path: "/etc/ImageMagick-7", Optional: true},
	{Path: "/etc/fonts", Optional: true},
	{Path: "/etc/postgresql-common", Optional: true},
	{Path: "/etc/gitconfig", Optional: true},
	{Path: "/etc/ssh/ssh_config", Optional: true},
	{Path: "/etc/ssh/ssh_config.d", Optional: true},
	{Path: "/etc/python3", Optional: true},
	{Path: "/etc/python3.12", Optional: true},
	{Path: "/etc/python3.13", Optional: true},
	{Path: "/etc/python3.14", Optional: true},
	{Path: "/etc/pki", Optional: true},
}

// jailEtcFile is a generated file in the jail's /etc, its content already
// escaped for protobuf text format.
type jailEtcFile struct {
	Path    string
	Content string
}

// nsjailTemplateData is what the template renders: the config plus the env
// entries already validated and escaped for protobuf text format.
type nsjailTemplateData struct {
	NsjailConfig
	EnvLines []string
	ListenFD int
	EtcFiles []jailEtcFile
	EtcBinds []jailEtcBind
}

const nsjailConfigTemplate = `# nsjail config for tenant {{ .TenantName }} — generated by phpanel-agent
name: "phpanel-{{ .TenantName }}"

mode: ONCE
# nsjail SIGKILLs a jail after time_limit seconds (default 600). Runtimes
# are long-lived services, so the limit is off.
time_limit: 0
# RLIMIT_CPU also defaults to 600 seconds, accumulated over a process's
# lifetime. CPU bandwidth is enforced by the tenant cgroup instead.
rlimit_cpu_type: INF
# nsjail otherwise caps each file at 1 MiB, the address space at 4 GiB and
# open files at 32. The tenant cgroup and the disk quota are the limits.
rlimit_fsize_type: INF
rlimit_as_type: INF
rlimit_nofile_type: HARD

uidmap {
  inside_id: "{{ .UID }}"
  outside_id: "{{ .UID }}"
}
gidmap {
  inside_id: "{{ .GID }}"
  outside_id: "{{ .GID }}"
}

clone_newpid: true
clone_newns: true
clone_newuts: true
clone_newipc: true
clone_newnet: false

hostname: "{{ .TenantName }}"
# The pool's listening socket, opened by the agent. No socket directory is
# mounted: the runtime serves this descriptor and cannot bind a name.
pass_fd: {{ .ListenFD }}
{{ range .EnvLines }}envar: "{{ . }}"
{{ end }}
mount {
  src: "{{ .HomeDir }}"
  dst: "{{ .HomeDir }}"
  is_bind: true
  rw: true
}

mount {
  src: "/usr"
  dst: "/usr"
  is_bind: true
  rw: false
}

mount {
  src: "/lib"
  dst: "/lib"
  is_bind: true
  rw: false
}

mount {
  src: "/lib64"
  dst: "/lib64"
  is_bind: true
  rw: false
  mandatory: false
}

# A generated /etc, not the host's: the tenant's own account, the host's
# name resolution, and an allowlist of read-only files runtimes need.
mount {
  dst: "/etc"
  fstype: "tmpfs"
  options: "mode=755"
  rw: false
}
{{ range .EtcFiles }}
mount {
  dst: "{{ .Path }}"
  src_content: "{{ .Content }}"
  rw: false
}
{{ end }}{{ range .EtcBinds }}
mount {
  src: "{{ .Path }}"
  dst: "{{ .Path }}"
  is_bind: true
  rw: false
{{ if .Optional }}  mandatory: false
{{ end }}}
{{ end }}
mount {
  src: "../usr/lib/os-release"
  dst: "/etc/os-release"
  is_symlink: true
}

mount {
  src: "/run/mysqld"
  dst: "/run/mysqld"
  is_bind: true
  rw: true
  mandatory: false
}

mount {
  src: "/run/postgresql"
  dst: "/run/postgresql"
  is_bind: true
  rw: true
  mandatory: false
}

mount {
  dst: "/tmp"
  fstype: "tmpfs"
  rw: true
}

mount {
  dst: "/proc"
  fstype: "proc"
  rw: false
}

# 755, not the tmpfs default 1777: in a sticky world-writable /dev the
# kernel refuses an O_CREAT open of a device node the tenant does not own,
# which broke every fopen("/dev/null", "w") and shell "> /dev/null".
mount {
  dst: "/dev"
  fstype: "tmpfs"
  options: "mode=755"
  rw: false
}

mount {
  src: "/dev/null"
  dst: "/dev/null"
  is_bind: true
  rw: true
}

mount {
  src: "/dev/zero"
  dst: "/dev/zero"
  is_bind: true
  rw: false
}

mount {
  src: "/dev/urandom"
  dst: "/dev/urandom"
  is_bind: true
  rw: false
}
{{ if .UseCoreScheduling }}
use_core_scheduling: true
{{ end }}{{ if .SeccompPolicyFile }}
seccomp_policy_file: "{{ .SeccompPolicyFile }}"
{{ else if .SeccompProfile }}
seccomp_string: "ALLOW { {{ .SeccompProfile }} }"
{{ end }}
`

var nsjailTmpl = template.Must(template.New("nsjail").Parse(nsjailConfigTemplate))

// RenderNsjailConfig generates an nsjail config file content from the given parameters.
// It never renders a root uid or gid map; callers check the tenant floor
// before this point, and this is the last line before nsjail reads the ids.
func RenderNsjailConfig(cfg NsjailConfig) (string, error) {
	if cfg.UID <= 0 || cfg.GID <= 0 {
		return "", fmt.Errorf("render nsjail config for %s: refusing uid %d gid %d; the jail must map a tenant account", cfg.TenantName, cfg.UID, cfg.GID)
	}
	envLines, err := jailEnvLines(cfg.Env)
	if err != nil {
		return "", fmt.Errorf("render nsjail config for %s: %w", cfg.TenantName, err)
	}
	etcFiles, err := jailEtcFiles(cfg)
	if err != nil {
		return "", fmt.Errorf("render nsjail config for %s: %w", cfg.TenantName, err)
	}
	binds := jailEtcBinds
	if cfg.RuntimeConfigDir != "" {
		binds = append([]jailEtcBind{{Path: cfg.RuntimeConfigDir}}, binds...)
	}
	data := nsjailTemplateData{NsjailConfig: cfg, EnvLines: envLines, ListenFD: ListenFD, EtcFiles: etcFiles, EtcBinds: binds}
	var buf bytes.Buffer
	if err := nsjailTmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("render nsjail config: %w", err)
	}
	return buf.String(), nil
}

// jailEtcFiles generates the jail's account and name-resolution files. The
// account files list only the tenant and the overflow ids the user namespace
// shows for unmapped owners.
func jailEtcFiles(cfg NsjailConfig) ([]jailEtcFile, error) {
	for field, value := range map[string]string{"name": cfg.TenantName, "home": cfg.HomeDir} {
		if value == "" || strings.ContainsAny(value, ":\x00\r\n") {
			return nil, fmt.Errorf("tenant %s %q cannot be written to a passwd line", field, value)
		}
	}
	passwd := fmt.Sprintf("%s:x:%d:%d::%s:%s\nnobody:x:65534:65534:nobody:/nonexistent:%s\n",
		cfg.TenantName, cfg.UID, cfg.GID, cfg.HomeDir, jailShell, jailShell)
	group := fmt.Sprintf("%s:x:%d:\nnogroup:x:65534:\n", cfg.TenantName, cfg.GID)
	files := []jailEtcFile{
		{Path: "/etc/passwd", Content: passwd},
		{Path: "/etc/group", Content: group},
		{Path: "/etc/nsswitch.conf", Content: jailEtcNsswitch},
		{Path: "/etc/hosts", Content: string(cfg.HostFiles.Hosts)},
		{Path: "/etc/resolv.conf", Content: string(cfg.HostFiles.Resolv)},
	}
	out := files[:0]
	for _, f := range files {
		// nsjail reads an empty src_content as unset and fails the mount;
		// a host file that is missing or empty stays absent in the jail.
		if f.Content == "" {
			continue
		}
		f.Content = escapeProtoText(f.Content)
		out = append(out, f)
	}
	return out, nil
}

// maxJailHostFile bounds a host file copied into a jail config.
const maxJailHostFile = 256 << 10

// readJailHostFiles snapshots the host's hosts and resolv.conf under etcDir.
// resolv.conf is usually a link to the resolver's stub file, so links are
// followed; a missing file gives the jail an empty one.
func readJailHostFiles(etcDir string) (JailHostFiles, error) {
	read := func(name string) ([]byte, error) {
		path := filepath.Join(etcDir, name)
		f, err := os.Open(path) // #nosec G304 -- fixed host configuration file names
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxJailHostFile+1))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		if len(data) > maxJailHostFile {
			return nil, fmt.Errorf("%s is larger than %d bytes", path, maxJailHostFile)
		}
		return data, nil
	}
	hosts, err := read("hosts")
	if err != nil {
		return JailHostFiles{}, err
	}
	resolv, err := read("resolv.conf")
	if err != nil {
		return JailHostFiles{}, err
	}
	return JailHostFiles{Hosts: hosts, Resolv: resolv}, nil
}
