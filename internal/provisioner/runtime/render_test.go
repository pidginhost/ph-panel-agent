package runtime_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

func TestRenderLaunchSpecPHP(t *testing.T) {
	def := &runtime.Definition{Name: "php"}
	version := &runtime.VersionDef{
		Binary:         "/usr/sbin/php-fpm8.3",
		Args:           []string{"--nodaemonize", "--fpm-config", "{{.FpmConfigPath}}"},
		SocketType:     "unix",
		SocketPath:     "/run/phpanel/{{.Username}}.sock",
		ConfigTemplate: "php-fpm-pool.conf.tmpl",
	}
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.3"},
	}

	spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	require.NoError(t, err)
	assert.Equal(t, "/usr/sbin/php-fpm8.3", spec.Binary)
	assert.Equal(t, "/run/phpanel/alice/alice.sock", spec.SocketPath)
	assert.Contains(t, spec.Args, "--nodaemonize")
	// FPM config path should be in args
	assert.Contains(t, spec.Args[2], "/etc/phpanel/runtime/alice/alice.conf")
	require.Len(t, spec.GeneratedFiles, 1)
	assert.Equal(t, "/etc/phpanel/runtime/alice/alice.conf", spec.GeneratedFiles[0].Path)
	assert.Contains(t, string(spec.GeneratedFiles[0].Content), "[alice]")
	assert.Contains(t, string(spec.GeneratedFiles[0].Content), "listen = /run/phpanel/alice/alice.sock")
}

// phpPoolDef/phpPoolVersion build the standard PHP def+version used by
// the pm.max_children tuning tests.
func phpPoolDefVersion() (*runtime.Definition, *runtime.VersionDef) {
	return &runtime.Definition{Name: "php"},
		&runtime.VersionDef{
			Binary:         "/usr/sbin/php-fpm8.3",
			Args:           []string{"--nodaemonize", "--fpm-config", "{{.FpmConfigPath}}"},
			SocketType:     "unix",
			SocketPath:     "/run/phpanel/{{.Username}}.sock",
			ConfigTemplate: "php-fpm-pool.conf.tmpl",
		}
}

func renderPHPPool(t *testing.T, limits provisioner.ResourceLimits) string {
	t.Helper()
	def, version := phpPoolDefVersion()
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.3"},
		Limits:   limits,
	}
	spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	require.NoError(t, err)
	require.Len(t, spec.GeneratedFiles, 1)
	return string(spec.GeneratedFiles[0].Content)
}

// TestRenderPHPPoolLogsToTenantHome pins the php-fpm error log to the
// shared helper the web provisioner's logrotate policy rotates. php-fpm runs
// as the tenant, so its log stays in the tenant-owned home log dir.
func TestRenderPHPPoolLogsToTenantHome(t *testing.T) {
	pool := renderPHPPool(t, provisioner.ResourceLimits{})
	assert.Contains(t, pool, "error_log = "+provisioner.PHPFPMLogPath("/home/alice")+"\n")
}

func TestRenderPHPPoolDefaultMaxChildren(t *testing.T) {
	// MaxEntryProcs unset (0) keeps the historical 10/2/1/3 tuning.
	pool := renderPHPPool(t, provisioner.ResourceLimits{})
	// Trailing newline anchors the whole value: "= 1" is a prefix of "= 10".
	assert.Contains(t, pool, "pm.max_children = 10\n")
	assert.Contains(t, pool, "pm.start_servers = 2")
	assert.Contains(t, pool, "pm.min_spare_servers = 1")
	assert.Contains(t, pool, "pm.max_spare_servers = 3")
}

func TestRenderPHPPoolUsesMaxEntryProcs(t *testing.T) {
	pool := renderPHPPool(t, provisioner.ResourceLimits{MaxEntryProcs: 25})
	assert.Contains(t, pool, "pm.max_children = 25\n")
	// max_children well above the spare knobs: spares keep their defaults.
	assert.Contains(t, pool, "pm.start_servers = 2")
	assert.Contains(t, pool, "pm.min_spare_servers = 1")
	assert.Contains(t, pool, "pm.max_spare_servers = 3")
}

// A max_children of 1 with the default max_spare=3 would make php-fpm
// refuse to start. The clamp must yield a startable pool where
// max_children >= max_spare >= min_spare >= 1 and start_servers is
// within [min_spare, max_spare].
func TestRenderPHPPoolClampsSmallMaxEntryProcs(t *testing.T) {
	cases := []struct {
		maxEntryProcs                             uint32
		wantChildren, wantStart, wantMin, wantMax int
	}{
		{1, 1, 1, 1, 1},
		{2, 2, 2, 1, 2},
		{3, 3, 2, 1, 3},
	}
	for _, tc := range cases {
		pool := renderPHPPool(t, provisioner.ResourceLimits{MaxEntryProcs: tc.maxEntryProcs})
		assert.Contains(t, pool, "pm.max_children = "+strconv.Itoa(tc.wantChildren)+"\n", "max_children for %d", tc.maxEntryProcs)
		assert.Contains(t, pool, "pm.start_servers = "+strconv.Itoa(tc.wantStart), "start_servers for %d", tc.maxEntryProcs)
		assert.Contains(t, pool, "pm.min_spare_servers = "+strconv.Itoa(tc.wantMin), "min_spare for %d", tc.maxEntryProcs)
		assert.Contains(t, pool, "pm.max_spare_servers = "+strconv.Itoa(tc.wantMax), "max_spare for %d", tc.maxEntryProcs)

		// Invariant: max_children >= max_spare >= min_spare >= 1 and
		// start within [min_spare, max_spare].
		require.GreaterOrEqual(t, tc.wantChildren, tc.wantMax)
		require.GreaterOrEqual(t, tc.wantMax, tc.wantMin)
		require.GreaterOrEqual(t, tc.wantMin, 1)
		require.GreaterOrEqual(t, tc.wantStart, tc.wantMin)
		require.LessOrEqual(t, tc.wantStart, tc.wantMax)
	}
}

func TestRenderPHPMultiPoolSplitsDefaultAndExplicitBudgets(t *testing.T) {
	tests := []struct {
		name          string
		maxEntryProcs uint32
		wantChildren  string
	}{
		{name: "default budget", wantChildren: "5"},
		{name: "explicit budget", maxEntryProcs: 2, wantChildren: "1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			def, version := phpPoolDefVersion()
			tenant := &provisioner.TenantInfo{
				Username: "alice",
				HomeDir:  "/home/alice",
				Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.3"},
				Limits:   provisioner.ResourceLimits{MaxEntryProcs: tt.maxEntryProcs},
			}

			spec, err := runtime.RenderPHPPoolSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime", "8.3", 2)
			require.NoError(t, err)
			require.Len(t, spec.GeneratedFiles, 1)
			assert.Contains(t, string(spec.GeneratedFiles[0].Content), "pm.max_children = "+tt.wantChildren+"\n")
		})
	}
}

func TestRenderLaunchSpecDeterministicallyOverridesDefinitionEnv(t *testing.T) {
	def, version := phpPoolDefVersion()
	version.Env = map[string]string{
		"APP_ENV": "definition",
		"Z_VAR":   "last",
	}
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime: provisioner.RuntimeInfo{
			Runtime: "php",
			Version: "8.3",
			Env: map[string]string{
				"APP_ENV": "tenant",
				"A_VAR":   "first",
			},
			Settings: map[string]string{
				"upload_max_filesize": "64M",
				"memory_limit":        "256M",
			},
		},
	}

	spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"APP_ENV=tenant", "A_VAR=first",
		"FPM_SOCKETS=/run/phpanel/alice/alice.sock=3", "PHPANEL_LISTEN_FD=3",
		"Z_VAR=last",
	}, spec.Env)

	require.Len(t, spec.GeneratedFiles, 1)
	config := string(spec.GeneratedFiles[0].Content)
	assert.Less(t,
		strings.Index(config, "php_admin_value[memory_limit]"),
		strings.Index(config, "php_admin_value[upload_max_filesize]"),
		"settings must render in a stable key order so unchanged pools do not restart",
	)
}

func TestRenderLaunchSpecPython(t *testing.T) {
	def := &runtime.Definition{Name: "python"}
	version := &runtime.VersionDef{
		Binary:     "/usr/bin/python3.12",
		Args:       []string{"-m", "gunicorn", "--bind", "fd://{{.ListenFD}}", "--workers", "{{.Workers}}", "{{.Entrypoint}}"},
		SocketType: "unix",
		SocketPath: "/run/phpanel/{{.Username}}.sock",
	}
	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  "/home/bob",
		Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.12", Entrypoint: "app:app"},
	}

	spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	require.NoError(t, err)
	assert.Equal(t, "/usr/bin/python3.12", spec.Binary)
	assert.Contains(t, spec.Args, "app:app")
	assert.Contains(t, spec.Args, "fd://3", "gunicorn serves the inherited listener")
	assert.Equal(t, "/run/phpanel/bob/bob.sock", spec.SocketPath)
	assert.Contains(t, spec.Env, "PHPANEL_LISTEN_FD=3")
	assert.NotContains(t, strings.Join(spec.Env, "\n"), "FPM_SOCKETS", "only php-fpm pools read FPM_SOCKETS")
	assert.Contains(t, spec.Args, "2") // default workers
}

func TestRenderLaunchSpecPythonCustomWorkers(t *testing.T) {
	def := &runtime.Definition{Name: "python"}
	version := &runtime.VersionDef{
		Binary:     "/usr/bin/python3.12",
		Args:       []string{"-m", "gunicorn", "--workers", "{{.Workers}}", "{{.Entrypoint}}"},
		SocketType: "unix",
		SocketPath: "/run/phpanel/{{.Username}}.sock",
	}
	tenant := &provisioner.TenantInfo{
		Username: "carol",
		HomeDir:  "/home/carol",
		Runtime: provisioner.RuntimeInfo{
			Runtime: "python", Version: "3.12", Entrypoint: "wsgi:app",
			Settings: map[string]string{"workers": "4"},
		},
	}

	spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	require.NoError(t, err)
	assert.Contains(t, spec.Args, "4")
}

func TestRenderLaunchSpecNode(t *testing.T) {
	def := &runtime.Definition{Name: "node"}
	version := &runtime.VersionDef{
		Binary:     "/usr/bin/node",
		Args:       []string{"--require", "/usr/lib/phpanel/node-socket-wrapper.js", "{{.Entrypoint}}"},
		SocketType: "unix",
		SocketPath: "/run/phpanel/{{.Username}}.sock",
		Env:        map[string]string{"NODE_ENV": "production"},
	}
	tenant := &provisioner.TenantInfo{
		Username: "dave",
		HomeDir:  "/home/dave",
		Runtime:  provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}

	spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	require.NoError(t, err)
	assert.Contains(t, spec.Args, "server.js")
	assert.Equal(t, []string{"NODE_ENV=production", "PHPANEL_LISTEN_FD=3"}, spec.Env,
		"the node wrapper listens on the descriptor PHPANEL_LISTEN_FD names")
}

// A definition that binds the socket path itself cannot work once the agent
// owns the tenant socket directory, so it is refused before any pool changes.
func TestRenderLaunchSpecRefusesDefinitionsThatBindTheSocketPath(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  "/home/bob",
		Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.12", Entrypoint: "app:app"},
	}
	for name, version := range map[string]*runtime.VersionDef{
		"gunicorn unix bind": {Args: []string{"--bind", "unix:{{.SocketPath}}"}},
		"socket dir arg":     {Args: []string{"--bind", "unix:{{.SocketDir}}/app.sock"}},
		"env socket path":    {Env: map[string]string{"PHPANEL_SOCKET": "{{.SocketPath}}"}},
		"whole context":      {Args: []string{`{{printf "%v" .}}`}},
		"via variable":       {Args: []string{"{{$c := .}}{{$c.SocketPath}}"}},
	} {
		t.Run(name, func(t *testing.T) {
			version.Binary = "/usr/bin/python3.12"
			version.SocketType = "unix"
			_, err := runtime.RenderLaunchSpec(tenant, &runtime.Definition{Name: "python"}, version, "/run/phpanel", "/etc/phpanel/runtime")
			require.ErrorContains(t, err, "uses the socket path")
			require.ErrorContains(t, runtime.CheckListenContract(version), "uses the socket path")
		})
	}
}

func TestCheckListenContractAcceptsTheBuiltinDefinitions(t *testing.T) {
	defs, err := runtime.BuiltinDefinitions()
	require.NoError(t, err)
	for name, def := range defs {
		for i := range def.Versions {
			assert.NoError(t, runtime.CheckListenContract(&def.Versions[i]), "%s %s", name, def.Versions[i].ID)
		}
	}
	// A static runtime has no socket to bind.
	assert.NoError(t, runtime.CheckListenContract(&runtime.VersionDef{SocketType: "none", Args: []string{"{{.SocketPath}}"}}))
}

func TestRenderLaunchSpecStatic(t *testing.T) {
	def := &runtime.Definition{Name: "static"}
	version := &runtime.VersionDef{SocketType: "none"}
	tenant := &provisioner.TenantInfo{Username: "eve", HomeDir: "/home/eve"}

	spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	require.NoError(t, err)
	assert.Empty(t, spec.Binary)
}

func TestRenderLaunchSpecMissingEntrypoint(t *testing.T) {
	def := &runtime.Definition{Name: "python"}
	version := &runtime.VersionDef{Binary: "/usr/bin/python3.12", SocketType: "unix", SocketPath: "/run/phpanel/{{.Username}}.sock"}
	tenant := &provisioner.TenantInfo{
		Username: "frank",
		HomeDir:  "/home/frank",
		Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.12"},
		// No entrypoint!
	}

	_, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "entrypoint")
}
