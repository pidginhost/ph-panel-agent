package files_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func TestResolveValidTenant(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	// Save a state with one tenant
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice"},
			{Id: "t2", Username: "bob"},
		},
	}))

	resolver := files.NewTenantResolver(store, "/home")

	info, err := resolver.Resolve("t1")
	require.NoError(t, err)
	assert.Equal(t, "/home/alice", info.HomeDir)
	assert.Equal(t, "alice", info.Username)

	info, err = resolver.Resolve("t2")
	require.NoError(t, err)
	assert.Equal(t, "/home/bob", info.HomeDir)
}

func TestResolveMissingTenant(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice"}},
	}))

	resolver := files.NewTenantResolver(store, "/home")
	_, err = resolver.Resolve("nonexistent")
	assert.Error(t, err)
}

func TestResolveEmptyState(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	resolver := files.NewTenantResolver(store, "/home")
	_, err = resolver.Resolve("t1")
	assert.Error(t, err)
}

func TestResolveRefusesReservedTenantNames(t *testing.T) {
	for _, name := range []string{"nobody", "www-data", "_apt", "systemd-network", "../operator"} {
		t.Run(name, func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
			require.NoError(t, err)
			defer store.Close()
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
				Tenants: []*agentv1.Tenant{{Id: "t1", Username: name}},
			}))
			_, err = files.NewTenantResolver(store, "/home").Resolve("t1")
			require.Error(t, err)
		})
	}
}

func TestResolveStaticRevisions(t *testing.T) {
	none, five := 0, 5
	for _, tc := range []struct {
		name   string
		stored *agentv1.StaticRevisions
		want   *int
	}{
		{"the panel does not know the setting", nil, nil},
		{"keeps none", &agentv1.StaticRevisions{}, &none},
		{"keeps five", &agentv1.StaticRevisions{Keep: 5}, &five},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
			require.NoError(t, err)
			defer store.Close()
			tenant := &agentv1.Tenant{Id: "t1", Username: "alice", StaticRevisions: tc.stored}
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{tenant}}))
			resolver := files.NewTenantResolver(store, "/home")

			resolved, err := resolver.Resolve("t1")
			require.NoError(t, err)
			assert.Equal(t, tc.want, resolved.Revisions)
			info, err := resolver.Info(tenant)
			require.NoError(t, err)
			assert.Equal(t, tc.want, info.Revisions)
		})
	}
}
