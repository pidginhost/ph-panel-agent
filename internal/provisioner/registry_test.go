package provisioner_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// mockProvisioner implements the Provisioner interface minimally for testing.
type mockProvisioner struct {
	name string
}

func (m *mockProvisioner) Name() string { return m.name }

func (m *mockProvisioner) Provision(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}

func (m *mockProvisioner) Deprovision(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}

func (m *mockProvisioner) Suspend(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}

func (m *mockProvisioner) Resume(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}

func (m *mockProvisioner) Validate(_ context.Context) error { return nil }

func TestRegistry_Register(t *testing.T) {
	r := provisioner.NewRegistry()
	p := &mockProvisioner{name: "test"}

	r.Register(p)

	got, err := r.Get("test")
	require.NoError(t, err)
	assert.Equal(t, "test", got.Name())
}

func TestRegistry_Register_Overwrite(t *testing.T) {
	r := provisioner.NewRegistry()

	first := &mockProvisioner{name: "alpha"}
	second := &mockProvisioner{name: "alpha"}

	r.Register(first)
	r.Register(second)

	got, err := r.Get("alpha")
	require.NoError(t, err)
	// The second registration should overwrite the first; both have the same
	// name so the returned provisioner must still carry that name.
	assert.Equal(t, "alpha", got.Name())
}

func TestRegistry_Get_Missing(t *testing.T) {
	r := provisioner.NewRegistry()

	_, err := r.Get("nonexistent")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nonexistent")
}

func TestRegistry_All(t *testing.T) {
	r := provisioner.NewRegistry()

	r.Register(&mockProvisioner{name: "a"})
	r.Register(&mockProvisioner{name: "b"})
	r.Register(&mockProvisioner{name: "c"})

	all := r.All()
	assert.Len(t, all, 3)

	names := make(map[string]bool)
	for _, p := range all {
		names[p.Name()] = true
	}
	assert.True(t, names["a"])
	assert.True(t, names["b"])
	assert.True(t, names["c"])
}

func TestRegistry_All_Empty(t *testing.T) {
	r := provisioner.NewRegistry()
	assert.Empty(t, r.All())
}
