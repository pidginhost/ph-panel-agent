package files

import (
	"fmt"
	"os/user"
	"path/filepath"
	"strconv"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

type TenantInfo struct {
	TenantID string
	HomeDir  string
	Username string
	UID      int
	GID      int
	// DiskQuotaBytes and InodesHard are the tenant's plan limits from
	// desired state, zero when unlimited or unknown.
	DiskQuotaBytes uint64
	InodesHard     uint64
	// Revisions is how many earlier versions of each static site the account
	// keeps, nil from a panel that does not know the setting.
	Revisions *int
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
			return r.Info(t)
		}
	}

	return nil, fmt.Errorf("tenant %q not found", tenantID)
}

// Info is Resolve for a caller that has the tenant's desired state.
func (r *TenantResolver) Info(t *agentv1.Tenant) (*TenantInfo, error) {
	if err := platform.ValidateUsername(t.GetUsername()); err != nil {
		return nil, fmt.Errorf("resolve tenant account: %w", err)
	}
	info := &TenantInfo{
		TenantID:       t.GetId(),
		HomeDir:        filepath.Join(r.homeBase, t.GetUsername()),
		Username:       t.GetUsername(),
		DiskQuotaBytes: t.GetLimits().GetDiskQuotaBytes(),
		InodesHard:     t.GetLimits().GetInodesHard(),
		Revisions:      orchestrator.StaticRevisions(t),
	}
	// Try to look up UID/GID from system
	u, err := user.Lookup(t.GetUsername())
	if err == nil {
		info.UID, _ = strconv.Atoi(u.Uid)
		info.GID, _ = strconv.Atoi(u.Gid)
	}
	return info, nil
}
