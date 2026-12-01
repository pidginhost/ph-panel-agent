package runtime_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/runtime"
)

const phpYAML = `
name: php
versions:
  - id: "8.4"
    binary: /usr/sbin/php-fpm8.4
    binaries:
      rhel: /opt/remi/php84/root/usr/sbin/php-fpm
    args: ["--nodaemonize", "--fpm-config", "{{.FpmConfigPath}}"]
    socket_type: unix
    socket_path: "/run/phpanel/{{.Username}}.sock"
    packages:
      debian: [php8.4-fpm, php8.4-cli, php8.4-common]
    config_template: "php-fpm-pool.conf.tmpl"
    nsjail_profile: "php.cfg"
    health_check:
      type: socket_connect
      timeout: 5s
`

func TestLoadDefinition(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "php.yaml")
	require.NoError(t, os.WriteFile(path, []byte(phpYAML), 0644))

	def, err := runtime.LoadDefinition(path)
	require.NoError(t, err)

	assert.Equal(t, "php", def.Name)
	require.Len(t, def.Versions, 1)

	v := def.Versions[0]
	assert.Equal(t, "8.4", v.ID)
	assert.Equal(t, "/usr/sbin/php-fpm8.4", v.Binary)
	assert.Equal(t, "/opt/remi/php84/root/usr/sbin/php-fpm", v.Binaries["rhel"])
	assert.Equal(t, "/opt/remi/php84/root/usr/sbin/php-fpm", v.BinaryForPlatform("php", "rhel"))
	assert.Equal(t, "/usr/sbin/php-fpm8.4", v.BinaryForPlatform("php", "debian"))
	assert.Equal(t, []string{"--nodaemonize", "--fpm-config", "{{.FpmConfigPath}}"}, v.Args)
	assert.Equal(t, "unix", v.SocketType)
	assert.Equal(t, "/run/phpanel/{{.Username}}.sock", v.SocketPath)
	assert.Equal(t, []string{"php8.4-fpm", "php8.4-cli", "php8.4-common"}, v.Packages["debian"])
	assert.Equal(t, "php-fpm-pool.conf.tmpl", v.ConfigTemplate)
	assert.Equal(t, "php.cfg", v.NsjailProfile)
	assert.Equal(t, "socket_connect", v.HealthCheck.Type)
	assert.Equal(t, "5s", v.HealthCheck.Timeout)
}

func TestBinaryForPlatformMapsExistingBuiltinPHPToRemiOnRHEL(t *testing.T) {
	v := runtime.VersionDef{ID: "8.4", Binary: "/usr/sbin/php-fpm8.4"}
	assert.Equal(t, "/opt/remi/php84/root/usr/sbin/php-fpm", v.BinaryForPlatform("php", "rhel"))
}

func TestBinaryForPlatformPreservesOperatorPHPOverride(t *testing.T) {
	v := runtime.VersionDef{ID: "8.4", Binary: "/opt/custom/php-fpm"}
	assert.Equal(t, "/opt/custom/php-fpm", v.BinaryForPlatform("php", "rhel"))
}

func TestPackagesForPlatformPrefersExactDistro(t *testing.T) {
	tests := []struct {
		name         string
		packages     map[string][]string
		platform     string
		family       string
		want         []string
		wantResolved bool
	}{
		{
			name: "exact distro overrides family",
			packages: map[string][]string{
				"debian":    {"family-package"},
				"debian-13": {"exact-package"},
			},
			platform:     "debian-13",
			family:       "debian",
			want:         []string{"exact-package"},
			wantResolved: true,
		},
		{
			name:         "family fallback",
			packages:     map[string][]string{"debian": {"family-package"}},
			platform:     "ubuntu-26.04",
			family:       "debian",
			want:         []string{"family-package"},
			wantResolved: true,
		},
		{
			name:         "unsupported distro",
			packages:     map[string][]string{"ubuntu-26.04": {"python3.14"}},
			platform:     "debian-13",
			family:       "debian",
			wantResolved: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := runtime.VersionDef{Packages: tt.packages}
			got, resolved := v.PackagesForPlatform(tt.platform, tt.family)
			assert.Equal(t, tt.wantResolved, resolved)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLoadAllDefinitions(t *testing.T) {
	dir := t.TempDir()

	phpContent := "name: php\nversions:\n  - id: \"8.4\"\n"
	pyContent := "name: python\nversions:\n  - id: \"3.12\"\n"

	require.NoError(t, os.WriteFile(filepath.Join(dir, "php.yaml"), []byte(phpContent), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "python.yaml"), []byte(pyContent), 0644))
	// non-yaml file should be ignored
	require.NoError(t, os.WriteFile(filepath.Join(dir, "README.txt"), []byte("ignore me"), 0644))

	defs, err := runtime.LoadAllDefinitions(dir)
	require.NoError(t, err)

	require.Len(t, defs, 2)
	assert.Contains(t, defs, "php")
	assert.Contains(t, defs, "python")
	assert.Equal(t, "php", defs["php"].Name)
	assert.Equal(t, "python", defs["python"].Name)
}

func TestGetVersion(t *testing.T) {
	twoVersionYAML := `
name: php
versions:
  - id: "8.4"
    binary: /usr/sbin/php-fpm8.4
  - id: "8.3"
    binary: /usr/sbin/php-fpm8.3
`
	dir := t.TempDir()
	path := filepath.Join(dir, "php.yaml")
	require.NoError(t, os.WriteFile(path, []byte(twoVersionYAML), 0644))

	def, err := runtime.LoadDefinition(path)
	require.NoError(t, err)

	v, err := def.GetVersion("8.3")
	require.NoError(t, err)
	assert.Equal(t, "8.3", v.ID)
	assert.Equal(t, "/usr/sbin/php-fpm8.3", v.Binary)

	v2, err := def.GetVersion("8.4")
	require.NoError(t, err)
	assert.Equal(t, "8.4", v2.ID)

	_, err = def.GetVersion("9.9")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "9.9")
	assert.Contains(t, err.Error(), "php")
}
