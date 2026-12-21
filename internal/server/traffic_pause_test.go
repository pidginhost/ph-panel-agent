package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

func TestTrafficPauseFollowsStatus(t *testing.T) {
	stored := &agentv1.Tenant{Status: "active"}
	update := func(status string, paused bool) {
		require.NoError(t, applyTenantChange(stored, agentv1.ChangeType_UPDATE, &agentv1.Tenant{Status: status, TrafficPaused: paused}))
	}
	update("suspended", true)
	require.True(t, stored.TrafficPaused)
	update("", false)
	require.True(t, stored.TrafficPaused)
	update("suspended", false)
	require.False(t, stored.TrafficPaused)
	mergeTenantFromCreate(stored, &agentv1.Tenant{Status: "suspended", TrafficPaused: true})
	require.True(t, stored.TrafficPaused)
	update("active", true)
	require.False(t, stored.TrafficPaused)
}
