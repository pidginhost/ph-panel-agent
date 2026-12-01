package files_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/files"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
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
