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

	// Verify critical mounts. /etc is bind-mounted whole rather than
	// allowlisting individual files: PHP / runtime libs need
	// /etc/nsswitch.conf, /etc/hosts, /etc/services, /etc/php/,
	// /etc/mime.types, /etc/timezone, /etc/localtime, etc., and
	// allowlisting each one is a maintenance nightmare. The whole-
	// /etc mount transitively covers /etc/resolv.conf and
	// /etc/ssl/certs (the two files the runtime actually needs for
	// DNS + TLS); files that contain secrets (/etc/shadow,
	// /etc/opendkim/keys/) are mode 0640 root:* and stay unreadable
	// because the tenant uid mapping is identity (tenant uid !=
	// root inside the namespace).
	assert.Contains(t, output, `src: "/usr"`)
	assert.Contains(t, output, `src: "/lib"`)
	assert.Contains(t, output, `src: "/etc"`)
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
