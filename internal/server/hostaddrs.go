package server

import (
	"net/netip"

	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// hostAddresses is replaced in tests.
var hostAddresses = platform.HostAddresses

// dedicatedAddresses returns the addresses assigned to accounts in the
// stored desired state.
func dedicatedAddresses(store *state.Store) (map[netip.Addr]struct{}, error) {
	out := map[netip.Addr]struct{}{}
	if store == nil {
		return out, nil
	}
	ds, err := orchestrator.LoadDesiredState(store)
	if err != nil {
		return nil, err
	}
	for _, t := range ds.GetTenants() {
		for _, raw := range t.GetAddresses().GetIps() {
			if ip, err := netip.ParseAddr(raw); err == nil {
				out[ip] = struct{}{}
			}
		}
	}
	return out, nil
}
