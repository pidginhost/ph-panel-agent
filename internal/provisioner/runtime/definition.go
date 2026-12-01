package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type Definition struct {
	Name     string       `yaml:"name"`
	Versions []VersionDef `yaml:"versions"`
}

type VersionDef struct {
	ID             string              `yaml:"id"`
	Binary         string              `yaml:"binary"`
	Binaries       map[string]string   `yaml:"binaries"`
	Args           []string            `yaml:"args"`
	SocketType     string              `yaml:"socket_type"` // "unix" or "none"
	SocketPath     string              `yaml:"socket_path"`
	Packages       map[string][]string `yaml:"packages"`
	ConfigTemplate string              `yaml:"config_template"`
	NsjailProfile  string              `yaml:"nsjail_profile"`
	Env            map[string]string   `yaml:"env"`
	HealthCheck    HealthCheckDef      `yaml:"health_check"`
}

type HealthCheckDef struct {
	Type    string `yaml:"type"`
	Timeout string `yaml:"timeout"`
	Path    string `yaml:"path"`
}

func (d *Definition) GetVersion(id string) (*VersionDef, error) {
	for i := range d.Versions {
		if d.Versions[i].ID == id {
			return &d.Versions[i], nil
		}
	}
	return nil, fmt.Errorf("version %s not found for runtime %s", id, d.Name)
}

func (v *VersionDef) BinaryForPlatform(runtimeName, platformID string) string {
	if v == nil {
		return ""
	}
	if v.Binaries != nil {
		if binary := strings.TrimSpace(v.Binaries[platformID]); binary != "" {
			return binary
		}
	}
	if platformID == "rhel" && runtimeName == "php" {
		if binary := remiPHPFPMBinary(v.ID, v.Binary); binary != "" {
			return binary
		}
	}
	return v.Binary
}

// PackagesForPlatform resolves runtime packages for a concrete distro first,
// then falls back to the platform family. Exact keys such as "debian-13" let
// definitions constrain a version to the distro that actually ships it;
// family keys such as "debian" remain the portable default for runtimes whose
// package names are shared across Debian and Ubuntu releases.
func (v *VersionDef) PackagesForPlatform(platformName, platformID string) ([]string, bool) {
	if v == nil || len(v.Packages) == 0 {
		return nil, false
	}
	for _, key := range []string{platformName, platformID} {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			continue
		}
		if packages, ok := v.Packages[key]; ok {
			return packages, true
		}
	}
	return nil, false
}

func remiPHPFPMBinary(versionID, configured string) string {
	minor := strings.ReplaceAll(strings.TrimSpace(versionID), ".", "")
	if minor != "83" && minor != "84" {
		return ""
	}
	if strings.TrimSpace(configured) != "/usr/sbin/php-fpm"+strings.TrimSpace(versionID) {
		return ""
	}
	return "/opt/remi/php" + minor + "/root/usr/sbin/php-fpm"
}

func LoadDefinition(path string) (*Definition, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path comes from runtime registry (agent-internal configuration)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var def Definition
	if err := yaml.Unmarshal(data, &def); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &def, nil
}

func LoadAllDefinitions(dir string) (map[string]*Definition, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", dir, err)
	}
	defs := make(map[string]*Definition)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		def, err := LoadDefinition(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		defs[def.Name] = def
	}
	return defs, nil
}
