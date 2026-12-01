package files

import (
	"fmt"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

type TenantInfo struct {
	HomeDir  string
	Username string
	UID      int
	GID      int
	// DiskQuotaBytes and InodesHard are the tenant's plan limits from
	// desired state, zero when unlimited or unknown.
	DiskQuotaBytes uint64
	InodesHard     uint64
}

type TenantResolver struct {
	store    *state.Store
	homeBase string
}

func NewTenantResolver(store *state.Store, homeBase string) *TenantResolver {
	return &TenantResolver{store: store, homeBase: homeBase}
}

func (r *TenantResolver) Resolve(tenantID string) (*TenantInfo, error) {
	ds, err := orchestrator.LoadDesiredState(r.store)
	if err != nil {
		return nil, fmt.Errorf("load state: %w", err)
	}
	if ds == nil {
		return nil, fmt.Errorf("no state available")
	}

	for _, t := range ds.Tenants {
		if t.Id == tenantID {
			if err := platform.ValidateUsername(t.Username); err != nil {
				return nil, fmt.Errorf("resolve tenant account: %w", err)
			}
			info := &TenantInfo{
				HomeDir:        filepath.Join(r.homeBase, t.Username),
				Username:       t.Username,
				DiskQuotaBytes: t.GetLimits().GetDiskQuotaBytes(),
				InodesHard:     t.GetLimits().GetInodesHard(),
			}
			// Try to look up UID/GID from system
			u, err := user.Lookup(t.Username)
			if err == nil {
				info.UID, _ = strconv.Atoi(u.Uid)
				info.GID, _ = strconv.Atoi(u.Gid)
			}
			return info, nil
		}
	}

	return nil, fmt.Errorf("tenant %q not found", tenantID)
}
