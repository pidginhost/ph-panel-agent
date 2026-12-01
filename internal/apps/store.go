package apps

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// validSlug rejects slugs that could escape the store directory or aren't a
// plain identifier. The store must not trust its input to be path-safe.
func validSlug(slug string) error {
	if !slugRe.MatchString(slug) {
		return fmt.Errorf("apps store: invalid slug %q", slug)
	}
	return nil
}

// Store persists app manifests as <dir>/<slug>.json on disk. The panel pushes
// the full catalog via SetApps; Store reconciles the directory so that exactly
// the given set is present.
type Store struct {
	dir string
}

// NewStore returns a Store rooted at dir. The directory is created lazily on
// the first Save call.
func NewStore(dir string) *Store {
	return &Store{dir: dir}
}

// Save performs a full reconcile: it writes each manifest as <dir>/<slug>.json
// (pretty JSON, 0644) and removes any existing *.json whose slug is not in the
// given set. An empty or nil catalog clears the directory of all *.json files.
func (s *Store) Save(manifests []Manifest) error {
	if err := os.MkdirAll(s.dir, 0o755); err != nil { // #nosec G301 -- manifests are world-readable, non-secret
		return fmt.Errorf("apps store mkdir %s: %w", s.dir, err)
	}

	// Build a set of slugs being written, validating all slugs first.
	keep := make(map[string]bool, len(manifests))
	for _, m := range manifests {
		if err := validSlug(m.Slug); err != nil {
			return err
		}
		keep[m.Slug] = true
	}

	// Write all manifests.
	for _, m := range manifests {
		data, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return fmt.Errorf("apps store marshal %s: %w", m.Slug, err)
		}
		path := filepath.Join(s.dir, m.Slug+".json")
		if err := os.WriteFile(path, data, 0o644); err != nil { // #nosec G306 -- manifests are world-readable, non-secret
			return fmt.Errorf("apps store write %s: %w", path, err)
		}
	}

	// Remove any *.json whose slug is not in the keep set.
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("apps store readdir %s: %w", s.dir, err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		slug := strings.TrimSuffix(e.Name(), ".json")
		if keep[slug] {
			continue
		}
		path := filepath.Join(s.dir, e.Name())
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("apps store remove %s: %w", path, err)
		}
	}
	return nil
}

// Load reads <dir>/<slug>.json and parses it. Returns an error if the manifest
// is not present.
func (s *Store) Load(slug string) (Manifest, error) {
	if err := validSlug(slug); err != nil {
		return Manifest{}, err
	}
	path := filepath.Join(s.dir, slug+".json")
	data, err := os.ReadFile(path) // #nosec G304 -- agent-confined store dir
	if err != nil {
		if os.IsNotExist(err) {
			return Manifest{}, fmt.Errorf("apps store: manifest %q not found", slug)
		}
		return Manifest{}, fmt.Errorf("apps store read %s: %w", path, err)
	}
	m, err := ParseManifest(data)
	if err != nil {
		return Manifest{}, fmt.Errorf("apps store parse %s: %w", slug, err)
	}
	return m, nil
}

// List reads all *.json files in the store directory and parses each as a
// Manifest. Returns an error on the first unparseable manifest.
func (s *Store) List() ([]Manifest, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("apps store readdir %s: %w", s.dir, err)
	}
	var manifests []Manifest
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(s.dir, e.Name())
		data, err := os.ReadFile(path) // #nosec G304 -- agent-confined store dir
		if err != nil {
			return nil, fmt.Errorf("apps store read %s: %w", path, err)
		}
		slug := strings.TrimSuffix(e.Name(), ".json")
		m, err := ParseManifest(data)
		if err != nil {
			return nil, fmt.Errorf("apps store parse %s: %w", slug, err)
		}
		manifests = append(manifests, m)
	}
	return manifests, nil
}
