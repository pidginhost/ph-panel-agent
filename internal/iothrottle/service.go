package iothrottle

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// TenantInfo is a tenant's identity and I/O budget as the agent knows it from
// desired state. The Service resolves Username to the runtime provisioner's
// tenant-<username> cgroup id at runtime.
type TenantInfo struct {
	Username string
	ReadBPS  uint64
	WriteBPS uint64
}

// BudgetProvider returns the current tenants and budgets. It is called every
// control window so newly provisioned or deprovisioned tenants are picked up
// without restarting the Service. Zero read/write budgets mean unlimited; those
// tenants are still active so crash-recovery thaw and meter baselines keep
// tracking their cgroups.
type BudgetProvider func() []TenantInfo

// DefaultCgroupBase is where the runtime provisioner places per-tenant cgroups.
const DefaultCgroupBase = "/sys/fs/cgroup/phpanel"

const tenantCgroupPrefix = "tenant-"

type cgroupIDResolver func(string) (uint64, error)

func tenantCgroupName(username string) (string, error) {
	if err := platform.ValidateUsername(username); err != nil {
		return "", fmt.Errorf("iothrottle: invalid tenant username: %w", err)
	}
	return tenantCgroupPrefix + username, nil
}

func tenantCgroupPath(base, name string) (string, error) {
	if err := validateCgroupLeaf(name); err != nil {
		return "", err
	}
	return filepath.Join(base, name), nil
}

func validateCgroupLeaf(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("iothrottle: invalid tenant cgroup name %q", name)
	}
	return nil
}

func newTenantSource(cgroupBase string, budgets BudgetProvider, resolve cgroupIDResolver) TenantSource {
	return func() []TenantBudget {
		if budgets == nil || resolve == nil {
			return nil
		}

		var out []TenantBudget
		for _, t := range budgets() {
			name, err := tenantCgroupName(t.Username)
			if err != nil {
				continue
			}
			dir, err := tenantCgroupPath(cgroupBase, name)
			if err != nil {
				continue
			}
			id, err := resolve(dir)
			if err != nil {
				// Not provisioned yet (no cgroup dir) -- skip this window.
				continue
			}
			out = append(out, TenantBudget{
				Name:     name,
				CgroupID: id,
				ReadBPS:  t.ReadBPS,
				WriteBPS: t.WriteBPS,
			})
		}
		return out
	}
}
