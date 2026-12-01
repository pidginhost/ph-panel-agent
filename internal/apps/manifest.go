package apps

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Manifest is one app definition (one app + version). Pushed from the panel as
// JSON, stored on disk, and consumed by the install engine.
type Manifest struct {
	Slug         string            `json:"slug"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Icon         string            `json:"icon,omitempty"`
	Description  string            `json:"description,omitempty"`
	Category     string            `json:"category,omitempty"`
	Requirements Requirements      `json:"requirements"`
	Fetch        Fetch             `json:"fetch"`
	Inputs       []InputField      `json:"inputs"`
	Sizing       *Sizing           `json:"sizing,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	Files        []FileTemplate    `json:"files,omitempty"`
	Setup        string            `json:"setup"`
	Success      Success           `json:"success"`
}

type Requirements struct {
	Database      *DatabaseReq `json:"database,omitempty"`
	Runtime       *RuntimeReq  `json:"runtime,omitempty"`
	PHPExtensions []string     `json:"php_extensions,omitempty"`
	MinDiskMB     int          `json:"min_disk_mb,omitempty"`
}

type DatabaseReq struct {
	Engine   string `json:"engine"`
	Required bool   `json:"required"`
	Shared   bool   `json:"shared,omitempty"`
}

type RuntimeReq struct {
	Name       string `json:"name"`
	MinVersion string `json:"min_version"`
}

type Fetch struct {
	URL             string `json:"url"`
	SHA256          string `json:"sha256"`
	StripComponents int    `json:"strip_components"`
}

type InputField struct {
	Key        string        `json:"key"`
	Label      string        `json:"label"`
	Type       string        `json:"type"`
	Required   bool          `json:"required"`
	Default    string        `json:"default,omitempty"`
	Options    []InputOption `json:"options,omitempty"`
	Validation string        `json:"validation,omitempty"`
	Secret     bool          `json:"secret,omitempty"`
}

type InputOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type Sizing struct {
	Default string         `json:"default"`
	Presets []SizingPreset `json:"presets"`
}

type SizingPreset struct {
	Level string            `json:"level"`
	Note  string            `json:"note"`
	Apply map[string]string `json:"apply"`
}

type FileTemplate struct {
	Path     string `json:"path"`
	Template string `json:"template"`
}

type Success struct {
	InstalledMarker string `json:"installed_marker,omitempty"`
	URLTemplate     string `json:"url_template,omitempty"`
}

// manifestContainsTablePrefix reports whether any file template or env value in
// m references the db.table_prefix variable (allowing optional inner whitespace).
func manifestContainsTablePrefix(m Manifest) bool {
	const marker = "db.table_prefix"
	contains := func(s string) bool {
		// Strip all spaces from the string and check for the compacted form.
		return strings.Contains(strings.ReplaceAll(s, " ", ""), "{{"+marker+"}}")
	}
	for _, f := range m.Files {
		if contains(f.Template) {
			return true
		}
	}
	for _, v := range m.Env {
		if contains(v) {
			return true
		}
	}
	return false
}

var validInputTypes = map[string]bool{
	"text": true, "password": true, "email": true, "number": true,
	"select": true, "radio": true, "checkbox": true,
}

// sha256Re matches a lowercase hex SHA-256 digest (exactly 64 characters).
var sha256Re = regexp.MustCompile(`^[a-f0-9]{64}$`)

// ParseManifest decodes a JSON manifest. It does not validate; call Validate.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, fmt.Errorf("parse manifest: %w", err)
	}
	return m, nil
}

// Validate enforces the structural + security invariants. See Global Constraints.
func (m Manifest) Validate() error {
	if strings.TrimSpace(m.Slug) == "" || strings.TrimSpace(m.Name) == "" || strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("manifest: slug, name and version are required")
	}
	if strings.TrimSpace(m.Setup) == "" {
		return fmt.Errorf("manifest %s: setup script is required", m.Slug)
	}
	if !strings.HasPrefix(m.Fetch.URL, "https://") {
		return fmt.Errorf("manifest %s: fetch.url must be https", m.Slug)
	}
	if !sha256Re.MatchString(m.Fetch.SHA256) {
		return fmt.Errorf("manifest %s: fetch.sha256 must be a 64-character lowercase hex string", m.Slug)
	}
	if m.Fetch.StripComponents < 0 {
		return fmt.Errorf("manifest %s: fetch.strip_components must be >= 0", m.Slug)
	}
	if m.Requirements.Database != nil && m.Requirements.Database.Shared {
		if !m.Requirements.Database.Required {
			return fmt.Errorf("manifest %s: shared database requires database.required=true", m.Slug)
		}
		if !manifestContainsTablePrefix(m) {
			return fmt.Errorf("manifest %s: shared database requires the app to template {{ db.table_prefix }} (else installs collide)", m.Slug)
		}
	}
	for _, in := range m.Inputs {
		if in.Key == "" || in.Label == "" {
			return fmt.Errorf("manifest %s: input key and label are required", m.Slug)
		}
		if !validInputTypes[in.Type] {
			return fmt.Errorf("manifest %s: invalid input type %q for %q", m.Slug, in.Type, in.Key)
		}
		if (in.Type == "select" || in.Type == "radio") && len(in.Options) == 0 {
			return fmt.Errorf("manifest %s: input %q of type %s requires options", m.Slug, in.Key, in.Type)
		}
	}
	return nil
}
