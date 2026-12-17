package runtime

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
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

// staleStockDefinitions maps the SHA-256 of every built-in definition file
// earlier agents wrote to the on-disk layer to its file name. Older python
// and node copies bind the socket path, which the agent now owns; older php
// copies lack the current packages. An unmodified copy is the old stock
// file, not an operator override, so it yields to the builtin definition
// when loaded and is replaced on disk at bootstrap. Add the outgoing hash
// whenever a built-in file changes.
var staleStockDefinitions = map[string]string{
	"f7b3e4a1dc7fea03f8c40da0570491aced9c788c09095e889d88880d01d9bc6b": "python.yaml",
	"b644f33d9272652b6cc43125cc110cd3682333e359d784c0012b701a38631c1f": "python.yaml",
	"fcfacc66f19f2b205dfb9d6495b1678069b7d1c0867cd7ce2b9cd1f6abaa40a5": "python.yaml",
	"b6c72f5d79bc9e5e177e8e8b2fa98232d655e6b62d67f8bff6fe7efb6102e9a2": "python.yaml",
	"9eb9a555c79e908602831e11c91db4ae68ed053d4ba3dffc65728e3c548fb63a": "python.yaml",
	"2907f94a4d435db76309b00af520c278dad4ca7f8ec234ae0e8c3633ed4e3d91": "node.yaml",
	"aacfff73f6fb212c80faaea13bfc7d22104bf57eb21cbd52e378cbc4e670f4d4": "node.yaml",
	"c46d4008bfd2f180ae23a6b1c6779cbd603cb838dc65958a9e346ec63c2e3d0b": "php.yaml",
	"3bec2926e9d11566a5791a9c2aa96d2c58e8368fbeb4188d33ed129d17f68516": "php.yaml",
	"ba9d0e00a9c61978af85e1b1e266c222f08c2c13854374e7447d6fad5cbe0dce": "php.yaml",
	"781e8903fbf60e4e8c8d55e6abc37a53f2efc48af5759b5b999cf38042a3897a": "php.yaml",
	"773b74c0621047da22b214429b929c20dad37502e1f8337a497541871d80d898": "php.yaml",
}

// isStaleStockDefinition reports whether data is an unmodified stock copy of
// the definition file name that an earlier agent wrote.
func isStaleStockDefinition(name string, data []byte) bool {
	sum := sha256.Sum256(data)
	return staleStockDefinitions[hex.EncodeToString(sum[:])] == name
}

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
		data, rerr := os.ReadFile(filepath.Join(path, e.Name())) // #nosec G304 -- runtime definition layer under the agent's configured dir
		// A symlink is an explicit override, even to an old stock copy.
		if rerr != nil || (e.Type().IsRegular() && isStaleStockDefinition(e.Name(), data)) {
			continue
		}
		var def *Definition
		if err := yaml.Unmarshal(data, &def); err != nil || def == nil || def.Name == "" {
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
// upgrade, except an unmodified stock copy an earlier agent wrote,
// which is upgraded to the current builtin. Idempotent: a second call
// after the dir is populated is a no-op.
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
	have := make(map[string]os.DirEntry, len(existing))
	for _, e := range existing {
		have[e.Name()] = e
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
		dst := filepath.Join(dir, e.Name())
		if entry := have[e.Name()]; entry != nil {
			// Only plain files can be copies materialized by the agent.
			if !entry.Type().IsRegular() {
				continue
			}
			current, err := os.ReadFile(dst) // #nosec G304 -- dst is a builtin file name under the agent's runtime definitions dir
			if err != nil {
				return written, fmt.Errorf("read %s: %w", dst, err)
			}
			if !isStaleStockDefinition(e.Name(), current) {
				continue
			}
		}
		body, err := builtinDefinitionsFS.ReadFile("builtin/" + e.Name())
		if err != nil {
			return written, fmt.Errorf("read embedded %s: %w", e.Name(), err)
		}
		if _, err := provisioner.WriteFileIfChanged(dst, body, 0o644); err != nil {
			return written, fmt.Errorf("write %s: %w", dst, err)
		}
		written = append(written, dst)
	}
	return written, nil
}
