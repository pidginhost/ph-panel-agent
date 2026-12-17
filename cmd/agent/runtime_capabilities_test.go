package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

// The panel builds the same token from a runtime choice and matches it
// exactly, so the encoding is a wire contract.
func TestRuntimeCapabilityToken(t *testing.T) {
	require.Equal(t, "runtime-php-8_5", runtimeCapability("php", "8.5"))
	require.Equal(t, "runtime-python-3_14", runtimeCapability(" Python ", " 3.14 "))
	require.Equal(t, "runtime-static-1", runtimeCapability("static", "1"))
}

// Only versions whose binary is executable here are reported; a version
// with no binary needs nothing installed.
func TestInstalledRuntimeCapabilities(t *testing.T) {
	installed := map[string]bool{
		"/usr/sbin/php-fpm8.5":                  true,
		"/opt/remi/php84/root/usr/sbin/php-fpm": true,
		"/usr/bin/python3.14":                   true,
	}
	defs := map[string]*phpruntime.Definition{
		"php": {Name: "php", Versions: []phpruntime.VersionDef{
			{ID: "8.5", Binary: "/usr/sbin/php-fpm8.5"},
			{ID: "8.4", Binary: "/usr/sbin/php-fpm8.4", Binaries: map[string]string{"rhel": "/opt/remi/php84/root/usr/sbin/php-fpm"}},
			{ID: "8.3", Binary: "/usr/sbin/php-fpm8.3"},
		}},
		"python": {Name: "python", Versions: []phpruntime.VersionDef{{ID: "3.14", Binary: "/usr/bin/python3.14"}}},
		"static": {Name: "static", Versions: []phpruntime.VersionDef{{ID: "1"}}},
	}
	executable := func(path string) bool { return installed[path] }

	require.Equal(t,
		[]string{"runtime-php-8_5", "runtime-python-3_14", "runtime-static-1"},
		installedRuntimeCapabilities(defs, "debian-13", "debian", executable))
	require.Equal(t,
		[]string{"runtime-php-8_4", "runtime-php-8_5", "runtime-python-3_14", "runtime-static-1"},
		installedRuntimeCapabilities(defs, "almalinux-10", "rhel", executable),
		"the platform's binary decides")
	require.Nil(t, installedRuntimeCapabilities(nil, "debian-13", "debian", executable))
}

func TestInstalledRuntimeCapabilitiesLaunchEligibility(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "runtime")
	require.NoError(t, os.WriteFile(exe, nil, 0o755))

	tests := []struct {
		name    string
		runtime string
		version phpruntime.VersionDef
		want    bool
	}{
		{name: "operator binary", version: phpruntime.VersionDef{Binary: exe}, want: true},
		{name: "exact distro", version: phpruntime.VersionDef{Binary: exe, Packages: map[string][]string{"debian-13": {"runtime"}}}, want: true},
		{name: "family fallback", version: phpruntime.VersionDef{Binary: exe, Packages: map[string][]string{"debian": {"runtime"}}}, want: true},
		{name: "unsupported distro", version: phpruntime.VersionDef{Binary: exe, Packages: map[string][]string{"ubuntu-26.04": {"runtime"}}}},
		{name: "unsupported family", version: phpruntime.VersionDef{Binary: exe, Packages: map[string][]string{"rhel": {"runtime"}}}},
		{name: "explicit empty packages", version: phpruntime.VersionDef{Binary: exe, Packages: map[string][]string{"debian-13": nil}}, want: true},
		{name: "missing executable", version: phpruntime.VersionDef{Binary: exe + "-missing"}},
		{name: "untrimmed binary", version: phpruntime.VersionDef{Binary: " " + exe + " "}},
		{name: "whitespace is not an empty binary", version: phpruntime.VersionDef{Binary: " \t "}},
		{name: "empty binary needs no process", version: phpruntime.VersionDef{Packages: map[string][]string{"rhel": {"unused"}}}, want: true},
		{name: "no socket needs no process", version: phpruntime.VersionDef{Binary: exe + "-missing", SocketType: "none", Packages: map[string][]string{"rhel": {"unused"}}}, want: true},
		{name: "static ignores process settings", runtime: "static", version: phpruntime.VersionDef{Binary: exe + "-missing", Packages: map[string][]string{"rhel": {"unused"}}}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := tt.runtime
			if name == "" {
				name = "custom"
			}
			version := tt.version
			version.ID = "1"
			defs := map[string]*phpruntime.Definition{
				name: {Name: name, Versions: []phpruntime.VersionDef{version}},
			}
			caps := installedRuntimeCapabilities(defs, "debian-13", "debian", isExecutableFile)
			if tt.want {
				assert.Equal(t, []string{"runtime-" + name + "-1"}, caps)
			} else {
				assert.Empty(t, caps)
			}
		})
	}
}

func TestInstalledRuntimeCapabilitiesDuplicateVersions(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "runtime")
	require.NoError(t, os.WriteFile(exe, nil, 0o755))
	for _, tt := range []struct {
		name           string
		installedFirst bool
	}{
		{name: "unavailable first"},
		{name: "available first", installedFirst: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			versions := []phpruntime.VersionDef{
				{ID: "1", Binary: exe + "-missing"},
				{ID: "1", Binary: exe},
				{ID: "1", Binary: exe},
			}
			if tt.installedFirst {
				versions[0], versions[1] = versions[1], versions[0]
			}
			def := &phpruntime.Definition{Name: "custom", Versions: versions}
			selected, err := def.GetVersion("1")
			require.NoError(t, err)
			require.Equal(t, tt.installedFirst, isExecutableFile(selected.Binary))
			caps := installedRuntimeCapabilities(map[string]*phpruntime.Definition{"custom": def}, "debian-13", "debian", isExecutableFile)
			if tt.installedFirst {
				assert.Equal(t, []string{"runtime-custom-1"}, caps)
			} else {
				assert.Empty(t, caps, "a later duplicate must not advertise a binary GetVersion never selects")
			}
		})
	}
}

func TestInstalledRuntimeCapabilitiesTokenBounds(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "runtime")
	require.NoError(t, os.WriteFile(exe, nil, 0o755))
	tests := []struct {
		name    string
		runtime string
		version string
		want    string
	}{
		{name: "wire encoding", runtime: " Python ", version: " 3.14 ", want: "runtime-python-3_14"},
		{name: "allowed punctuation", runtime: "custom-app_v2", version: "1.2-rc_1", want: "runtime-custom-app_v2-1_2-rc_1"},
		{name: "maximum length", runtime: "x", version: strings.Repeat("1", 54), want: "runtime-x-" + strings.Repeat("1", 54)},
		{name: "overlong token", runtime: "x", version: strings.Repeat("1", 55)},
		{name: "empty runtime", version: "1"},
		{name: "blank runtime", runtime: " \t ", version: "1"},
		{name: "empty version", runtime: "custom"},
		{name: "blank version", runtime: "custom", version: " \t "},
		{name: "runtime dot", runtime: "custom.app", version: "1"},
		{name: "version plus", runtime: "custom", version: "1+build"},
		{name: "uppercase version", runtime: "custom", version: "1RC"},
		{name: "unicode runtime", runtime: "custom\u00e9", version: "1"},
		{name: "control character", runtime: "custom", version: "1\x00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defs := map[string]*phpruntime.Definition{
				tt.runtime: {Name: tt.runtime, Versions: []phpruntime.VersionDef{{ID: tt.version, Binary: exe}}},
				"nil":      nil,
			}
			caps := installedRuntimeCapabilities(defs, "debian-13", "debian", isExecutableFile)
			if tt.want == "" {
				assert.Empty(t, caps)
			} else {
				assert.Equal(t, []string{tt.want}, caps)
			}
		})
	}
}

func TestInstalledRuntimeCapabilitiesTokenCollisions(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "runtime")
	require.NoError(t, os.WriteFile(exe, nil, 0o755))
	for _, tt := range []struct {
		name         string
		firstName    string
		firstVersion string
		otherName    string
		otherVersion string
	}{
		{name: "version dots", firstName: "custom", firstVersion: "1.0", otherName: "custom", otherVersion: "1_0"},
		{name: "name case", firstName: "custom", firstVersion: "1", otherName: "CUSTOM", otherVersion: "1"},
		{name: "separator", firstName: "custom-app", firstVersion: "1", otherName: "custom", otherVersion: "app-1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			token := runtimeCapability(tt.firstName, tt.firstVersion)
			require.Equal(t, token, runtimeCapability(tt.otherName, tt.otherVersion))
			for _, missing := range []int{-1, 0, 1} {
				defs := make(map[string]*phpruntime.Definition)
				for i, entry := range []struct{ name, version string }{
					{tt.firstName, tt.firstVersion}, {tt.otherName, tt.otherVersion},
				} {
					if defs[entry.name] == nil {
						defs[entry.name] = &phpruntime.Definition{Name: entry.name}
					}
					binary := exe
					if i == missing {
						binary += "-missing"
					}
					defs[entry.name].Versions = append(defs[entry.name].Versions, phpruntime.VersionDef{ID: entry.version, Binary: binary})
				}
				caps := installedRuntimeCapabilities(defs, "debian-13", "debian", isExecutableFile)
				if missing < 0 {
					assert.Equal(t, []string{token}, caps, "shared tokens must be sent once")
				} else {
					assert.Empty(t, caps, "a shared token must not advertise unavailable choice %d", missing)
				}
			}
		})
	}
}

func TestIsExecutableFile(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "exe")
	plain := filepath.Join(dir, "plain")
	require.NoError(t, os.WriteFile(exe, nil, 0o755))
	require.NoError(t, os.WriteFile(plain, nil, 0o644))

	require.True(t, isExecutableFile(exe))
	require.False(t, isExecutableFile(plain))
	require.False(t, isExecutableFile(dir), "a directory is not a runtime binary")
	require.False(t, isExecutableFile(filepath.Join(dir, "missing")))
}

// The heartbeat reports which default extensions each installed PHP
// version's FPM SAPI loads. The panel shows tenants that list, so the
// token encoding is a wire contract like runtimeCapability.
func TestPHPExtensionCapabilityToken(t *testing.T) {
	require.Equal(t, "php-ext-8_5-imagick", phpExtensionCapability("8.5", "imagick"))
	require.Equal(t, "php-ext-8_3-sqlite3", phpExtensionCapability(" 8.3 ", "sqlite3"))
}

func TestInstalledPHPExtensionCapabilities(t *testing.T) {
	root := t.TempDir()
	enable := func(version string, names ...string) {
		dir := filepath.Join(root, version, "fpm", "conf.d")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		for _, name := range names {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0o644))
		}
	}
	// phpenmod links mods-available/<ext>.ini as <priority>-<ext>.ini.
	enable("8.5", "20-imagick.ini", "25-redis.ini", "20-igbinary.ini", "20-soap.ini", "20-gmp.ini", "20-sqlite3.ini", "10-opcache.ini", "20-pdo_sqlite.ini")
	// Only some extensions installed for 8.4; a disabled one keeps no link.
	enable("8.4", "20-soap.ini", "20-imagick.ini.dpkg-old", "imagick.ini", "20-x-redis.ini")
	// 8.3 has conf.d but its binary is gone: it is not a runtime here.
	enable("8.3", "20-imagick.ini")

	defs := map[string]*phpruntime.Definition{
		"php": {Name: "php", Versions: []phpruntime.VersionDef{
			{ID: "8.5", Binary: "/usr/sbin/php-fpm8.5"},
			{ID: "8.4", Binary: "/usr/sbin/php-fpm8.4"},
			{ID: "8.3", Binary: "/usr/sbin/php-fpm8.3"},
			{ID: "../8.5", Binary: "/usr/sbin/php-fpm8.5"},
		}},
		"python": {Name: "python", Versions: []phpruntime.VersionDef{{ID: "8.5", Binary: "/usr/bin/python3"}}},
	}
	runtimeCaps := []string{"runtime-php-8_5", "runtime-php-8_4", "runtime-python-8_5"}

	require.Equal(t, []string{
		"php-ext-8_4-soap",
		"php-ext-8_5-gmp",
		"php-ext-8_5-igbinary",
		"php-ext-8_5-imagick",
		"php-ext-8_5-redis",
		"php-ext-8_5-soap",
		"php-ext-8_5-sqlite3",
	}, installedPHPExtensionCapabilities(defs, runtimeCaps, "debian", root))

	// Remi keeps its ini files elsewhere; RHEL hosts report none.
	require.Nil(t, installedPHPExtensionCapabilities(defs, runtimeCaps, "rhel", root))
	require.Nil(t, installedPHPExtensionCapabilities(nil, runtimeCaps, "debian", root))
	for _, token := range installedPHPExtensionCapabilities(defs, runtimeCaps, "debian", root) {
		require.True(t, validRuntimeCapabilityToken(token), token)
	}
}

func TestPHPExtensionCapabilitiesRequireFPMFiles(t *testing.T) {
	root := t.TempDir()
	long := "8." + strings.Repeat("1", 50)
	php := &phpruntime.Definition{Name: "php"}
	var runtimeCaps []string
	for _, version := range []string{"8.3", "8.4", "8.5", long} {
		dir := filepath.Join(root, version, "fpm", "conf.d")
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "20-gmp.ini"), 0o755))
		require.NoError(t, os.Symlink("missing", filepath.Join(dir, "20-soap.ini")))
		target := filepath.Join(root, version, "imagick.ini")
		require.NoError(t, os.WriteFile(target, []byte("extension=imagick.so\n"), 0o644))
		require.NoError(t, os.Symlink(target, filepath.Join(dir, "20-imagick.ini")))
		v := phpruntime.VersionDef{ID: version, Binary: "/usr/sbin/php-fpm" + version}
		switch version {
		case "8.3":
			v.SocketType = "none"
		case "8.4":
			v.Binary = ""
		}
		php.Versions = append(php.Versions, v)
		runtimeCaps = append(runtimeCaps, runtimeCapability("php", version))
	}
	got := installedPHPExtensionCapabilities(map[string]*phpruntime.Definition{"php": php}, runtimeCaps, "debian", root)
	require.Equal(t, []string{"php-ext-8_5-imagick"}, got)
}
