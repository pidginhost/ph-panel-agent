package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// checkLinkProtectionConfig checks both systemd-sysctl's sysctl.d load and
// procps sysctl --system, which additionally reads /etc/sysctl.conf last.
// Directory priority masks identical basenames, not later-sorting files.
// Do not rewrite operator configuration or apply unrelated kernel settings.
func checkLinkProtectionConfig(root string) error {
	files := make(map[string]string)
	for _, dir := range []string{
		"/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d",
		"/usr/lib/sysctl.d", "/lib/sysctl.d",
	} {
		entries, err := os.ReadDir(rootedPath(root, dir))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read persistent link protection in %s: %w", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasSuffix(name, ".conf") && files[name] == "" {
				files[name] = filepath.Join(dir, name)
			}
		}
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	settings := make(map[string]linkProtectionAssignment)
	for _, name := range names {
		body, err := readRootedFile(root, files[name])
		if err != nil {
			return fmt.Errorf("read persistent link protection: %w", err)
		}
		readLinkProtectionAssignments(string(body), files[name], settings)
	}
	// Keep this result before /etc/sysctl.conf: systemd does not load that
	// file unless the administrator links it into sysctl.d.
	bootErr := checkLinkProtectionAssignments(settings)
	body, err := readRootedFile(root, "/etc/sysctl.conf")
	if errors.Is(err, os.ErrNotExist) {
		return bootErr
	}
	if err != nil {
		return errors.Join(bootErr, fmt.Errorf("read persistent link protection: %w", err))
	}
	readLinkProtectionAssignments(string(body), "/etc/sysctl.conf", settings)
	return errors.Join(bootErr, checkLinkProtectionAssignments(settings))
}

type linkProtectionAssignment struct {
	value  string
	source string
}

func readLinkProtectionAssignments(body, source string, settings map[string]linkProtectionAssignment) {
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimPrefix(strings.TrimSpace(key), "-")
		// These two keys have only one separator. Both spellings are valid.
		key = strings.ReplaceAll(key, "/", ".")
		for _, setting := range linkProtectionSettings {
			if key == setting.key {
				settings[key] = linkProtectionAssignment{value: strings.TrimSpace(value), source: source}
			}
		}
		// Both loaders exclude explicitly assigned keys from glob rules, so
		// a wildcard cannot override our two explicit managed assignments.
	}
}

func checkLinkProtectionAssignments(settings map[string]linkProtectionAssignment) error {
	var errs []error
	for _, setting := range linkProtectionSettings {
		assignment, ok := settings[setting.key]
		if !ok {
			errs = append(errs, fmt.Errorf("persistent %s is missing, want 1", setting.key))
		} else if assignment.value != "1" {
			errs = append(errs, fmt.Errorf("persistent %s = %q in %s, want 1", setting.key, assignment.value, assignment.source))
		}
	}
	return errors.Join(errs...)
}
