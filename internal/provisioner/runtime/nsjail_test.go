package runtime_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

func TestRenderNsjailConfig(t *testing.T) {
	cfg := runtime.NsjailConfig{
		TenantName:    "alice",
		UID:           5001,
		GID:           5001,
		HomeDir:       "/home/alice",
		RuntimeBinary: "/usr/sbin/php-fpm8.3",
	}

	output, err := runtime.RenderNsjailConfig(cfg)
	require.NoError(t, err)
	assert.Contains(t, output, `name: "phpanel-alice"`)
	assert.Contains(t, output, `inside_id: "5001"`)
	// The launcher atomically creates nsjail in tenant-alice. Nsjail's
	// separate cgroup manager must stay disabled so jailed children inherit
	// that leaf instead of moving to an unaccounted NSJAIL.<pid> group.
	assert.NotContains(t, output, "use_cgroupv2")
	assert.NotContains(t, output, "cgroupv2_mount")
	assert.NotContains(t, output, "cgroup_mem_max")
	assert.NotContains(t, output, "cgroup_mem_swap_max")
	assert.NotContains(t, output, "cgroup_pids_max")
	assert.Contains(t, output, `src: "/home/alice"`)
	assert.NotContains(t, output, `/run/phpanel`, "no socket dir is mounted: the runtime serves the agent's listener")
	assert.Regexp(t, `(?m)^pass_fd: 3$`, output)
	assert.Contains(t, output, "clone_newpid: true")
	assert.Contains(t, output, "clone_newnet: false")
	// No seccomp when empty
	assert.NotContains(t, output, "seccomp_string")
}

func TestRenderNsjailConfigWithSeccomp(t *testing.T) {
	cfg := runtime.NsjailConfig{
		TenantName:     "bob",
		UID:            5002,
		GID:            5002,
		HomeDir:        "/home/bob",
		SeccompProfile: "read write open close mmap",
	}

	output, err := runtime.RenderNsjailConfig(cfg)
	require.NoError(t, err)
	assert.Contains(t, output, `seccomp_string: "ALLOW { read write open close mmap }"`)
}

func TestRenderNsjailConfigMounts(t *testing.T) {
	cfg := runtime.NsjailConfig{
		TenantName: "carol",
		UID:        5003,
		GID:        5003,
		HomeDir:    "/home/carol",
	}

	output, err := runtime.RenderNsjailConfig(cfg)
	require.NoError(t, err)

	// Verify critical mounts. /etc is generated (see
	// TestRenderNsjailConfigBuildsMinimalEtc); the runtime still gets the
	// TLS trust store and the dynamic loader cache from the host.
	assert.Contains(t, output, `src: "/usr"`)
	assert.Contains(t, output, `src: "/lib"`)
	assert.Contains(t, output, `src: "/etc/ssl"`)
	assert.Contains(t, output, `src: "/etc/ld.so.cache"`)
	assert.Contains(t, output, `src: "/dev/null"`)
	assert.Contains(t, output, `src: "/dev/urandom"`)
	assert.Contains(t, output, `fstype: "tmpfs"`) // /tmp
	assert.Contains(t, output, `fstype: "proc"`)  // /proc
}

func TestRenderNsjailConfigCoreSchedulingOptIn(t *testing.T) {
	cfg := runtime.NsjailConfig{
		TenantName:        "dora",
		UID:               5004,
		GID:               5004,
		HomeDir:           "/home/dora",
		RuntimeBinary:     "/usr/sbin/php-fpm8.3",
		UseCoreScheduling: true,
	}

	output, err := runtime.RenderNsjailConfig(cfg)
	require.NoError(t, err)
	assert.Contains(t, output, "use_core_scheduling: true")
}

func TestRenderNsjailConfigOmitsCoreSchedulingByDefault(t *testing.T) {
	cfg := runtime.NsjailConfig{
		TenantName:    "erin",
		UID:           5005,
		GID:           5005,
		HomeDir:       "/home/erin",
		RuntimeBinary: "/usr/sbin/php-fpm8.3",
	}

	output, err := runtime.RenderNsjailConfig(cfg)
	require.NoError(t, err)
	// nsjail builds that predate PR_SCHED_CORE reject the unknown config
	// field outright, so the default rendering must never emit it.
	assert.NotContains(t, output, "use_core_scheduling")
}

func TestRenderNsjailConfigDisablesTimeLimit(t *testing.T) {
	cfg := runtime.NsjailConfig{
		TenantName:    "frank",
		UID:           5006,
		GID:           5006,
		HomeDir:       "/home/frank",
		RuntimeBinary: "/usr/sbin/php-fpm8.3",
	}

	output, err := runtime.RenderNsjailConfig(cfg)
	require.NoError(t, err)
	// nsjail kills a jail with SIGKILL once time_limit seconds pass, 600 by
	// default. Tenant runtimes are long-lived services, so the limit is off.
	assert.Regexp(t, `(?m)^time_limit: 0$`, output)
	// RLIMIT_CPU is independent of wall time and otherwise kills busy
	// services after 600 cumulative CPU seconds, even across requests.
	assert.Regexp(t, `(?m)^rlimit_cpu_type: INF$`, output)
	assert.NotContains(t, output, "disable_rl: true", "other resource limits must remain enforced")
}

// nsjail's own defaults cap every file at 1 MiB, open files at 32 and the
// address space at 4 GiB. The tenant cgroup and the disk quota are the real
// limits, so the jail must not impose those.
func TestRenderNsjailConfigLiftsNsjailDefaultLimits(t *testing.T) {
	output, err := runtime.RenderNsjailConfig(runtime.NsjailConfig{
		TenantName: "frank", UID: 5006, GID: 5006, HomeDir: "/home/frank",
	})
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^rlimit_fsize_type: INF$`, output)
	assert.Regexp(t, `(?m)^rlimit_as_type: INF$`, output)
	assert.Regexp(t, `(?m)^rlimit_nofile_type: HARD$`, output)
	assert.NotRegexp(t, `(?m)^rlimit_(nproc|stack)_type:`, output, "nproc and stack keep nsjail's soft defaults")
}

// The jail passes exactly the listening socket the agent opened and mounts
// no socket directory, so a jailed runtime can neither bind nor replace a
// socket name.
func TestRenderNsjailConfigPassesOnlyTheListener(t *testing.T) {
	output, err := runtime.RenderNsjailConfig(runtime.NsjailConfig{
		TenantName: "alice",
		UID:        5001,
		GID:        5001,
		HomeDir:    "/home/alice",
	})
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(output, "pass_fd:"))
	assert.Contains(t, output, "pass_fd: 3\n")
	for _, mount := range regexp.MustCompile(`(?m)^  (?:src|dst): "([^"]*)"$`).FindAllStringSubmatch(output, -1) {
		assert.NotContains(t, mount[1], "/run/phpanel", "socket dirs stay outside the jail")
	}
}

// The jail's /dev is a read-only tmpfs holding the bound device nodes. Its
// default mode, 1777, made it a sticky world-writable directory, and the
// kernel then refuses an O_CREAT open of /dev/null by a tenant that does
// not own it: every fopen("/dev/null", "w") and shell "> /dev/null" failed.
func TestRenderNsjailConfigDevIsNotSticky(t *testing.T) {
	output, err := runtime.RenderNsjailConfig(runtime.NsjailConfig{
		TenantName: "fred",
		UID:        5006,
		GID:        5006,
		HomeDir:    "/home/fred",
	})
	require.NoError(t, err)
	assert.Contains(t, output, "mount {\n  dst: \"/dev\"\n  fstype: \"tmpfs\"\n  options: \"mode=755\"\n  rw: false\n}")
}

// The jail gets a generated /etc: only the tenant's own account, the host's
// name resolution, and the read-only files runtimes need. Other tenants'
// accounts, vhosts, mail maps and pool configs stay outside.
func TestRenderNsjailConfigBuildsMinimalEtc(t *testing.T) {
	output, err := runtime.RenderNsjailConfig(runtime.NsjailConfig{
		TenantName:       "alice",
		UID:              5001,
		GID:              5001,
		HomeDir:          "/home/alice",
		RuntimeConfigDir: "/etc/phpanel/runtime/alice",
		HostFiles: runtime.JailHostFiles{
			Hosts:  []byte("127.0.0.1 localhost\n192.0.2.10 db.example.test\n"),
			Resolv: []byte("nameserver 192.0.2.53\n"),
		},
	})
	require.NoError(t, err)

	assert.NotRegexp(t, `(?m)^\s*src: "/etc"$`, output, "the host /etc is never mounted")
	assert.Regexp(t, `(?s)mount \{\s*dst: "/etc"\s*fstype: "tmpfs"[^}]*rw: false`, output)

	content := func(dst string) string {
		m := regexp.MustCompile(`(?s)mount \{\s*dst: "` + regexp.QuoteMeta(dst) + `"\s*src_content: "((?:[^"\\]|\\.)*)"`).FindStringSubmatch(output)
		require.NotNil(t, m, "no generated %s", dst)
		return m[1]
	}
	assert.Equal(t, `alice:x:5001:5001::/home/alice:/usr/sbin/nologin\012nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\012`, content("/etc/passwd"))
	assert.Equal(t, `alice:x:5001:\012nogroup:x:65534:\012`, content("/etc/group"))
	assert.Contains(t, content("/etc/nsswitch.conf"), `hosts: files dns`)
	assert.Equal(t, `127.0.0.1 localhost\012192.0.2.10 db.example.test\012`, content("/etc/hosts"))
	assert.Equal(t, `nameserver 192.0.2.53\012`, content("/etc/resolv.conf"))

	bind := func(path string, mandatory bool) {
		t.Helper()
		block := regexp.MustCompile(`(?s)mount \{\s*src: "` + regexp.QuoteMeta(path) + `"\s*dst: "` + regexp.QuoteMeta(path) + `"\s*is_bind: true\s*rw: false\s*(mandatory: false\s*)?\}`).FindStringSubmatch(output)
		require.NotNil(t, block, "no read-only bind of %s", path)
		assert.Equal(t, !mandatory, block[1] != "", "mandatory flag of %s", path)
	}
	bind("/etc/phpanel/runtime/alice", true)
	bind("/etc/ld.so.cache", true)
	bind("/etc/alternatives", true)
	bind("/etc/ssl", true)
	bind("/etc/php", false)
	bind("/etc/localtime", false)
	assert.Contains(t, output, `src: "../usr/lib/os-release"`)
	for _, leak := range []string{`"/etc/nginx"`, `"/etc/postfix"`, `"/etc/phpanel/runtime"`, `"/etc/phpanel"`} {
		assert.NotContains(t, output, "src: "+leak)
	}
}

// A field that would break a passwd or group line is refused, not rendered.
func TestRenderNsjailConfigRefusesUnsafeAccountFields(t *testing.T) {
	for name, cfg := range map[string]runtime.NsjailConfig{
		"etc as home":     {TenantName: "alice", UID: 5001, GID: 5001, HomeDir: "/etc"},
		"etc as config":   {TenantName: "etc", UID: 5001, GID: 5001, HomeDir: "/home/etc", RuntimeConfigDir: "/etc"},
		"quoted home":     {TenantName: "alice", UID: 5001, GID: 5001, HomeDir: `/home/al"ice`},
		"quoted name":     {TenantName: `al"ice`, UID: 5001, GID: 5001, HomeDir: "/home/alice"},
		"overflow name":   {TenantName: "nobody", UID: 5001, GID: 5001, HomeDir: "/home/nobody"},
		"colon in home":   {TenantName: "alice", UID: 5001, GID: 5001, HomeDir: "/home/al:ice"},
		"newline in home": {TenantName: "alice", UID: 5001, GID: 5001, HomeDir: "/home/alice\nroot::0:0::/:/bin/sh"},
		"colon in name":   {TenantName: "al:ice", UID: 5001, GID: 5001, HomeDir: "/home/alice"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := runtime.RenderNsjailConfig(cfg)
			require.Error(t, err)
		})
	}
}

// nsjail takes an empty src_content for no content at all and fails the
// mount, so a host file that is missing or empty is left out of the jail.
func TestRenderNsjailConfigSkipsEmptyHostFiles(t *testing.T) {
	output, err := runtime.RenderNsjailConfig(runtime.NsjailConfig{
		TenantName: "alice", UID: 5001, GID: 5001, HomeDir: "/home/alice",
		HostFiles: runtime.JailHostFiles{Hosts: []byte("127.0.0.1 localhost\n")},
	})
	require.NoError(t, err)
	assert.NotContains(t, output, `src_content: ""`)
	assert.NotContains(t, output, `dst: "/etc/resolv.conf"`)
	assert.Contains(t, output, `dst: "/etc/hosts"`)
}

func TestRenderNsjailConfigRejectsForeignRuntimeMount(t *testing.T) {
	for _, path := range []string{
		"/etc", "/etc/phpanel/runtime", "/etc/phpanel/runtime/bob",
		"/etc/phpanel/runtime/../alice", "runtime/alice",
		"/etc/phpanel/runtime/\"/alice", "/etc/phpanel/runtime/\\/alice",
	} {
		t.Run(path, func(t *testing.T) {
			cfg, err := runtime.RenderNsjailConfig(runtime.NsjailConfig{
				TenantName: "alice", UID: 5001, GID: 5001, HomeDir: "/home/alice",
				RuntimeConfigDir: path,
			})
			require.Error(t, err)
			assert.Empty(t, cfg)
		})
	}
}

func TestRenderNsjailConfigRHEL(t *testing.T) {
	for _, tc := range []struct {
		binary     string
		collection string
	}{
		{"/usr/bin/node", ""},
		{"/opt/remi/php83/root/usr/sbin/php-fpm", "php83"},
		{"/opt/remi/php84/root/usr/sbin/php-fpm", "php84"},
		{"/opt/remi/php85/root/usr/sbin/php-fpm", "php85"},
		{"/opt/remi/other/root/usr/sbin/php-fpm", ""},
	} {
		t.Run(tc.binary, func(t *testing.T) {
			cfg, err := runtime.RenderNsjailConfig(runtime.NsjailConfig{
				TenantName: "alice", UID: 5001, GID: 5001, HomeDir: "/home/alice",
				RuntimeBinary: tc.binary,
			})
			require.NoError(t, err)
			bound := func(path string) bool {
				return strings.Contains(cfg, "src: \""+path+"\"\n  dst: \""+path+"\"\n  is_bind: true\n  rw: false\n")
			}
			assert.True(t, bound("/etc/crypto-policies/back-ends"), "OpenSSL includes the system policy")
			assert.False(t, bound("/opt/remi"))
			assert.False(t, bound("/etc/opt/remi"))
			for _, name := range []string{"php83", "php84", "php85", "other"} {
				want := name == tc.collection
				assert.Equal(t, want, bound("/opt/remi/"+name+"/root/usr"), name)
				assert.Equal(t, want, bound("/etc/opt/remi/"+name+"/php.ini"), name)
				assert.Equal(t, want, bound("/etc/opt/remi/"+name+"/php.d"), name)
			}
		})
	}
}
