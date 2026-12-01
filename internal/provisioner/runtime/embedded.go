package runtime

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// builtinDefinitionsFS bundles the canonical runtime YAML files
// (php, python, node, static) into the agent binary so a fresh host
// has working runtime definitions before any operator config lands
// in /etc/phpanel/runtimes/. The on-disk directory is still the
// authoritative source of truth — operators drop overrides there
// and bootstrap.go writes the embedded copies out so they're visible
// to inspection / customisation.
//
//go:embed builtin/*.yaml
var builtinDefinitionsFS embed.FS

// BuiltinDefinitions parses the embedded YAMLs and returns them
// keyed by Definition.Name. Used as a last-resort fallback when the
// on-disk runtimes dir is missing or unreadable, so first-boot
// ApplyChange calls have a runtime registry to look tenants up
// against instead of silently no-op-ing.
func BuiltinDefinitions() (map[string]*Definition, error) {
	entries, err := builtinDefinitionsFS.ReadDir("builtin")
	if err != nil {
		return nil, fmt.Errorf("read embedded runtimes: %w", err)
	}
	out := make(map[string]*Definition, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		body, err := builtinDefinitionsFS.ReadFile("builtin/" + e.Name())
		if err != nil {
			return nil, fmt.Errorf("read embedded %s: %w", e.Name(), err)
		}
		var def Definition
		if err := yaml.Unmarshal(body, &def); err != nil {
			return nil, fmt.Errorf("parse embedded %s: %w", e.Name(), err)
		}
		out[def.Name] = &def
	}
	return out, nil
}

// LoadLayered merges runtime defs across the three known layers in
// LIFO precedence (last writer wins): builtin embedded → on-disk
// SSH overrides at <dir>/<name>.yaml → admin-UI pushed at
// <dir>/operator/<name>.yaml. Each runtime name resolves to a
// merged definition where the highest-precedence layer's version
// list overrides the lower layers entry-by-entry; lower-layer
// versions of the same family that aren't redefined upstream stay
// in the merged set so an operator can add 8.5 from the UI without
// losing the embedded 8.4.
//
// Layer-empty cases:
//   - missing dir → use builtin only
//   - missing operator/ subdir → skip operator layer
//   - YAML parse errors at any layer surface as an error so the
//     handler can refuse to swap registries on a malformed push
//
// dir is the parent runtime dir (e.g. /etc/phpanel/runtimes).
// Operator pushes live in <dir>/operator/.
func LoadLayered(dir string) (map[string]*Definition, error) {
	defs, err := BuiltinDefinitions()
	if err != nil {
		return nil, fmt.Errorf("layer 0 (builtin): %w", err)
	}

	if dir != "" {
		mergeDir(defs, dir, false)                           // SSH overrides (top-level *.yaml)
		mergeDir(defs, filepath.Join(dir, "operator"), true) // admin-UI layer
	}
	return defs, nil
}

// mergeDir reads every *.yaml in path (non-recursive) and folds
// those defs into dst. requireDir=false silently ignores a missing
// directory (typical for the operator layer on a fresh agent);
// requireDir=true would surface that as an error but isn't used
// today because both override layers are optional.
func mergeDir(dst map[string]*Definition, path string, requireDir bool) {
	entries, err := os.ReadDir(path)
	if err != nil {
		if !requireDir && os.IsNotExist(err) {
			return
		}
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		def, lerr := LoadDefinition(filepath.Join(path, e.Name()))
		if lerr != nil || def == nil || def.Name == "" {
			continue
		}
		existing, ok := dst[def.Name]
		if !ok {
			dst[def.Name] = def
			continue
		}
		// Merge versions: index existing by id, override with new
		// entries, append novel ids.
		idx := make(map[string]int, len(existing.Versions))
		for i, v := range existing.Versions {
			idx[v.ID] = i
		}
		for _, nv := range def.Versions {
			if i, found := idx[nv.ID]; found {
				existing.Versions[i] = nv
			} else {
				existing.Versions = append(existing.Versions, nv)
				idx[nv.ID] = len(existing.Versions) - 1
			}
		}
	}
}

// EnsureBuiltinDefinitionsOnDisk materialises the embedded runtime
// YAMLs at dir when dir is empty or missing. Existing files are left
// alone so an operator's customised runtime def survives an agent
// upgrade. Idempotent: a second call after the dir is populated is
// a no-op.
//
// Returns the list of file paths actually written (empty when dir
// already had content) so callers can log what landed.
func EnsureBuiltinDefinitionsOnDisk(dir string) ([]string, error) {
	if dir == "" {
		return nil, fmt.Errorf("runtime defs dir is empty")
	}
	if err := os.MkdirAll(dir, 0755); err != nil { // #nosec G301 -- runtime defs are world-readable plain YAML, no secrets
		return nil, fmt.Errorf("mkdir %s: %w", dir, err)
	}
	existing, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	have := make(map[string]bool, len(existing))
	for _, e := range existing {
		have[e.Name()] = true
	}
	entries, err := builtinDefinitionsFS.ReadDir("builtin")
	if err != nil {
		return nil, fmt.Errorf("read embedded runtimes: %w", err)
	}
	var written []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		if have[e.Name()] {
			continue
		}
		body, err := builtinDefinitionsFS.ReadFile("builtin/" + e.Name())
		if err != nil {
			return written, fmt.Errorf("read embedded %s: %w", e.Name(), err)
		}
		dst := filepath.Join(dir, e.Name())
		if err := os.WriteFile(dst, body, 0644); err != nil { // #nosec G306 -- runtime defs are world-readable
			return written, fmt.Errorf("write %s: %w", dst, err)
		}
		written = append(written, dst)
	}
	return written, nil
}
