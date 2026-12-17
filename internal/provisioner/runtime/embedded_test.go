package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuiltinDefinitionsParseable(t *testing.T) {
	defs, err := BuiltinDefinitions()
	if err != nil {
		t.Fatalf("BuiltinDefinitions: %v", err)
	}
	for _, want := range []string{"php", "python", "node", "static"} {
		if _, ok := defs[want]; !ok {
			t.Errorf("missing built-in runtime %q (have %d definitions)", want, len(defs))
		}
	}
	for name, def := range defs {
		if def.Name != name {
			t.Errorf("definitions[%q].Name = %q, want %q", name, def.Name, name)
		}
	}
}

func TestBuiltinPHPDefinitionsIncludePHP85Native(t *testing.T) {
	// Ubuntu 26.04 (and Debian 14+) ship PHP 8.5 in the native archive;
	// the ondrej/sury supplemental archive has no matching suite yet, so
	// 8.5 must be a built-in choice that installs from the base repo.
	defs, err := BuiltinDefinitions()
	if err != nil {
		t.Fatalf("BuiltinDefinitions: %v", err)
	}
	php := defs["php"]
	if php == nil {
		t.Fatal("missing php runtime")
	}
	v, err := php.GetVersion("8.5")
	if err != nil {
		t.Fatalf("php 8.5 missing: %v", err)
	}
	if got := v.BinaryForPlatform("php", "debian"); got != "/usr/sbin/php-fpm8.5" {
		t.Errorf("php 8.5 debian binary = %q, want /usr/sbin/php-fpm8.5", got)
	}
	if got := v.BinaryForPlatform("php", "rhel"); got != "/opt/remi/php85/root/usr/sbin/php-fpm" {
		t.Errorf("php 8.5 rhel binary = %q, want /opt/remi/php85/root/usr/sbin/php-fpm", got)
	}
	if !containsStr(v.Packages["debian"], "php8.5-fpm") {
		t.Errorf("php 8.5 debian packages missing php8.5-fpm: %v", v.Packages["debian"])
	}
}

func TestBuiltinPythonDefinitionsCoverNewDistroInterpreters(t *testing.T) {
	// The single 3.12 pin has no install candidate on Ubuntu 26.04
	// (Python 3.14) or Debian 13 (Python 3.13), so a Python tenant on
	// those hosts never spawns. Ship the matching interpreters as
	// built-in choices, same as PHP 8.5.
	defs, err := BuiltinDefinitions()
	require.NoError(t, err)
	py := defs["python"]
	require.NotNil(t, py)

	tests := []struct {
		name         string
		version      string
		platform     string
		family       string
		wantBinary   string
		wantPackages []string
	}{
		{
			name:         "Ubuntu 26.04",
			version:      "3.14",
			platform:     "ubuntu-26.04",
			family:       "debian",
			wantBinary:   "/usr/bin/python3.14",
			wantPackages: []string{"python3.14", "python3.14-venv", "python3-pip", "python3-gunicorn"},
		},
		{
			name:         "Ubuntu 24.04",
			version:      "3.12",
			platform:     "ubuntu-24.04",
			family:       "debian",
			wantBinary:   "/usr/bin/python3.12",
			wantPackages: []string{"python3.12", "python3.12-venv", "python3-pip", "python3-gunicorn"},
		},
		{
			name:         "Debian 13",
			version:      "3.13",
			platform:     "debian-13",
			family:       "debian",
			wantBinary:   "/usr/bin/python3.13",
			wantPackages: []string{"python3.13", "python3.13-venv", "python3-pip", "python3-gunicorn"},
		},
		{
			name:         "AlmaLinux 10",
			version:      "3.12",
			platform:     "almalinux-10",
			family:       "rhel",
			wantBinary:   "/usr/bin/python3.12",
			wantPackages: []string{"python3", "python3-pip", "python3-gunicorn"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := py.GetVersion(tt.version)
			require.NoError(t, err)
			assert.Equal(t, tt.wantBinary, v.BinaryForPlatform("python", tt.family))
			packages, supported := v.PackagesForPlatform(tt.platform, tt.family)
			require.True(t, supported, "the runtime manager must admit this version on the host")
			assert.Equal(t, tt.wantPackages, packages)
			assert.NotContains(t, v.Packages, tt.family,
				"distro-specific Python packages must not advertise unsupported family-wide availability")
		})
	}
}

func TestShippedPythonDefinitionMatchesBuiltin(t *testing.T) {
	defs, err := BuiltinDefinitions()
	require.NoError(t, err)
	require.Contains(t, defs, "python")

	shipped, err := LoadDefinition(filepath.Join("..", "..", "..", "configs", "runtimes", "python.yaml"))
	require.NoError(t, err)
	assert.Equal(t, defs["python"], shipped)
}

// configs/runtimes is the documented reference copy of the embedded
// definitions, so it must not drift from what the agent ships.
func TestShippedRuntimeDefinitionsMatchBuiltin(t *testing.T) {
	defs, err := BuiltinDefinitions()
	require.NoError(t, err)
	for name, def := range defs {
		shipped, err := LoadDefinition(filepath.Join("..", "..", "..", "configs", "runtimes", name+".yaml"))
		require.NoError(t, err, name)
		assert.Equal(t, def, shipped, name)
	}
}

func containsStr(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func TestBuiltinPHPDefinitionsIncludeRHELRemiBinaries(t *testing.T) {
	defs, err := BuiltinDefinitions()
	if err != nil {
		t.Fatalf("BuiltinDefinitions: %v", err)
	}
	php := defs["php"]
	if php == nil {
		t.Fatal("missing php runtime")
	}
	cases := map[string]string{
		"8.5": "/opt/remi/php85/root/usr/sbin/php-fpm",
		"8.4": "/opt/remi/php84/root/usr/sbin/php-fpm",
		"8.3": "/opt/remi/php83/root/usr/sbin/php-fpm",
	}
	for version, want := range cases {
		v, err := php.GetVersion(version)
		if err != nil {
			t.Fatal(err)
		}
		if got := v.BinaryForPlatform("php", "rhel"); got != want {
			t.Errorf("php %s rhel binary = %q, want %q", version, got, want)
		}
	}
}

func TestEnsureBuiltinDefinitionsOnDisk_FreshDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runtimes")
	written, err := EnsureBuiltinDefinitionsOnDisk(dir)
	if err != nil {
		t.Fatalf("EnsureBuiltinDefinitionsOnDisk: %v", err)
	}
	if len(written) == 0 {
		t.Fatal("expected at least one file written, got 0")
	}
	defs, err := LoadAllDefinitions(dir)
	if err != nil {
		t.Fatalf("LoadAllDefinitions(%s): %v", dir, err)
	}
	for _, want := range []string{"php", "python", "node", "static"} {
		if _, ok := defs[want]; !ok {
			t.Errorf("on-disk dir missing runtime %q after seed", want)
		}
	}
}

func TestEnsureBuiltinDefinitionsOnDisk_PreservesOperatorOverride(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runtimes")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	override := []byte("name: php\nversions:\n  - id: 8.3\n    binary: /opt/custom/php8.3\n")
	if err := os.WriteFile(filepath.Join(dir, "php.yaml"), override, 0o644); err != nil {
		t.Fatal(err)
	}
	written, err := EnsureBuiltinDefinitionsOnDisk(dir)
	if err != nil {
		t.Fatalf("EnsureBuiltinDefinitionsOnDisk: %v", err)
	}
	// php.yaml should be in the existing-set, not in written
	for _, p := range written {
		if filepath.Base(p) == "php.yaml" {
			t.Errorf("php.yaml clobbered operator override: %s", p)
		}
	}
	got, err := os.ReadFile(filepath.Join(dir, "php.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(override) {
		t.Errorf("operator php.yaml was overwritten")
	}

	// Other built-ins still get materialised on first run
	defs, err := LoadAllDefinitions(dir)
	if err != nil {
		t.Fatalf("LoadAllDefinitions: %v", err)
	}
	names := make([]string, 0, len(defs))
	for n := range defs {
		names = append(names, n)
	}
	sort.Strings(names)
	t.Logf("definitions present: %v", names)
}

func TestEnsureBuiltinDefinitionsOnDisk_Idempotent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runtimes")
	first, err := EnsureBuiltinDefinitionsOnDisk(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) == 0 {
		t.Fatal("expected first call to write")
	}
	second, err := EnsureBuiltinDefinitionsOnDisk(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 0 {
		t.Errorf("second call wrote %d files, expected 0 (idempotent)", len(second))
	}
}

func TestLoadLayeredIncludesOperatorDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runtimes")
	operatorDir := filepath.Join(dir, "operator")
	if err := os.MkdirAll(operatorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("name: ruby\nversions:\n  - id: \"3.3\"\n    binary: /usr/bin/ruby3.3\n")
	if err := os.WriteFile(filepath.Join(operatorDir, "ruby.yaml"), body, 0o644); err != nil {
		t.Fatal(err)
	}

	defs, err := LoadLayered(dir)
	if err != nil {
		t.Fatalf("LoadLayered: %v", err)
	}
	def := defs["ruby"]
	if def == nil {
		t.Fatal("operator runtime ruby was not loaded")
	}
	v, err := def.GetVersion("3.3")
	if err != nil {
		t.Fatalf("ruby version missing: %v", err)
	}
	if v.Binary != "/usr/bin/ruby3.3" {
		t.Errorf("ruby binary = %q", v.Binary)
	}
}

// An unedited copy an earlier release materialised is not an operator
// override: it must not hide the packages and settings of the current
// built-in definition, and bootstrap refreshes it on disk.
func TestStaleBuiltinCopyIsUpgraded(t *testing.T) {
	stale := []byte("name: php\nversions:\n  - id: \"8.3\"\n    binary: /usr/sbin/php-fpm8.3\n    packages:\n      debian: [php8.3-fpm]\n")
	sum := sha256.Sum256(stale)
	saved := previousBuiltinSHA256
	previousBuiltinSHA256 = map[string][]string{"php.yaml": {hex.EncodeToString(sum[:])}}
	t.Cleanup(func() { previousBuiltinSHA256 = saved })

	dir := filepath.Join(t.TempDir(), "runtimes")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "php.yaml"), stale, 0o644))

	defs, err := LoadLayered(dir)
	require.NoError(t, err)
	builtin, err := BuiltinDefinitions()
	require.NoError(t, err)
	assert.Equal(t, builtin["php"], defs["php"], "a stale copy must not override the built-in")

	written, err := EnsureBuiltinDefinitionsOnDisk(dir)
	require.NoError(t, err)
	assert.Contains(t, written, filepath.Join(dir, "php.yaml"))
	want, err := builtinDefinitionsFS.ReadFile("builtin/php.yaml")
	require.NoError(t, err)
	got, err := os.ReadFile(filepath.Join(dir, "php.yaml"))
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got))

	// An edited copy stays the operator's.
	edited := append(append([]byte(nil), stale...), "# local\n"...)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "php.yaml"), edited, 0o644))
	written, err = EnsureBuiltinDefinitionsOnDisk(dir)
	require.NoError(t, err)
	assert.Empty(t, written)
	defs, err = LoadLayered(dir)
	require.NoError(t, err)
	v83, err := defs["php"].GetVersion("8.3")
	require.NoError(t, err)
	assert.Equal(t, []string{"php8.3-fpm"}, v83.Packages["debian"])
}

// The hashes name earlier releases only: the current copy is never stale.
func TestPreviousBuiltinHashesAreEarlierReleases(t *testing.T) {
	for name, sums := range previousBuiltinSHA256 {
		body, err := builtinDefinitionsFS.ReadFile("builtin/" + name)
		require.NoError(t, err, name)
		current := sha256.Sum256(body)
		for _, sum := range sums {
			require.Len(t, sum, 64, name)
			_, err := hex.DecodeString(sum)
			require.NoError(t, err, name)
			require.NotEqual(t, hex.EncodeToString(current[:]), sum, name)
		}
	}
}
