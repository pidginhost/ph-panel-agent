package iothrottle

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// freezer toggles the cgroup v2 freezer for tenant cgroups living under base
// (production: /sys/fs/cgroup/phpanel). It is a thin file actuator; the
// throttle policy lives in Manager. base is injectable so tests can point at a
// temp directory.
type freezer struct{ base string }

func newFreezer(base string) *freezer { return &freezer{base: base} }

func (f *freezer) file(tenant string) (string, error) {
	dir, err := tenantCgroupPath(f.base, tenant)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "cgroup.freeze"), nil
}

func (f *freezer) freeze(tenant string) error { return f.write(tenant, "1") }
func (f *freezer) thaw(tenant string) error   { return f.write(tenant, "0") }

func (f *freezer) write(tenant, v string) error {
	file, err := f.file(tenant)
	if err != nil {
		return err
	}
	// #nosec G306 -- cgroup.freeze is a kernel control file; semantics are
	// kernel-enforced and the path is the agent-owned tenant cgroup dir.
	if err := os.WriteFile(file, []byte(v), 0o644); err != nil {
		return fmt.Errorf("iothrottle: write cgroup.freeze=%s for %s: %w", v, tenant, err)
	}
	return nil
}

func (f *freezer) frozen(tenant string) (bool, error) {
	file, err := f.file(tenant)
	if err != nil {
		return false, err
	}
	b, err := os.ReadFile(file) // #nosec G304 -- agent-owned cgroup path
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(b)) == "1", nil
}
