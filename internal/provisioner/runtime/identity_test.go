package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/runtime"
)

func nodeDefs() map[string]*runtime.Definition {
	return map[string]*runtime.Definition{
		"node": {
			Name: "node",
			Versions: []runtime.VersionDef{{
				ID: "22", Binary: "/usr/bin/node", Args: []string{"{{.Entrypoint}}"},
				SocketType: "unix", SocketPath: "{{.SocketDir}}/{{.Username}}.sock",
				HealthCheck: runtime.HealthCheckDef{Type: "none"},
			}},
		},
	}
}

// The nsjail config maps the tenant's uid/gid into the jail. A uid of 0 maps
// root, and an id below the floor maps a host service account (www-data owns
// every tenant's web files through group membership). Neither may be rendered
// or launched, whether the id came from the system stage or from the
// runtime's own name lookup.
func TestRuntimeProvisionRefusesIdentityBelowFloor(t *testing.T) {
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		uid, gid int
		plat     platform.Platform
	}{
		{name: "unresolved identity without a platform", uid: 0, gid: 0},
		{name: "name resolves to a system account", plat: &stubPlatform{uid: 33, gid: 33}},
		{name: "name resolves to a system gid", plat: &stubPlatform{uid: floor.UID, gid: 42}},
		{name: "supplied root gid", uid: floor.UID, gid: 0},
		{name: "supplied uid one below the floor", uid: floor.UID - 1, gid: floor.GID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			launcher := runtime.NewFakeLauncher()
			launcher.SetSandboxed(true)
			configBase := filepath.Join(dir, "runtime")
			p := runtime.NewProvisioner(nodeDefs(), filepath.Join(dir, "sockets"), configBase,
				filepath.Join(dir, "cgroup"), "", tc.plat, launcher, nil)
			tenant := &provisioner.TenantInfo{
				ID: "t1", Username: "alice", HomeDir: filepath.Join(dir, "home", "alice"), UID: tc.uid, GID: tc.gid,
				Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
			}
			require.NoError(t, os.MkdirAll(tenant.HomeDir, 0o755))

			_, err := p.Provision(context.Background(), tenant)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "floor")
			assert.Equal(t, 0, launcher.Launches())
			assert.NoFileExists(t, filepath.Join(configBase, "alice", "nsjail.cfg"))
		})
	}
}

func TestRuntimeProvisionRefusesReservedUsername(t *testing.T) {
	dir := t.TempDir()
	launcher := runtime.NewFakeLauncher()
	p := runtime.NewProvisioner(nodeDefs(), filepath.Join(dir, "sockets"), filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "www-data", HomeDir: filepath.Join(dir, "home", "www-data"), UID: 5001, GID: 5001,
		Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "reserved")
	assert.Equal(t, 0, launcher.Launches())
}

// Teardown must still reach runtime state left by a tenant whose name is now
// reserved, so a jail launched before the check existed can be stopped.
func TestRuntimeTeardownAcceptsReservedUsername(t *testing.T) {
	dir := t.TempDir()
	configBase := filepath.Join(dir, "runtime")
	cgroupBase := filepath.Join(dir, "cgroup")
	require.NoError(t, os.MkdirAll(filepath.Join(configBase, "www-data"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(cgroupBase, "tenant-www-data"), 0o755))
	p := runtime.NewProvisioner(nodeDefs(), filepath.Join(dir, "sockets"), configBase, cgroupBase, "", nil, runtime.NewFakeLauncher(), nil)
	tenant := &provisioner.TenantInfo{ID: "t1", Username: "www-data"}

	_, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoDirExists(t, filepath.Join(configBase, "www-data"))
	assert.NoDirExists(t, filepath.Join(cgroupBase, "tenant-www-data"))
}

func TestRenderNsjailConfigRefusesRootMaps(t *testing.T) {
	for _, ids := range [][2]int{{0, 5001}, {5001, 0}, {-1, 5001}} {
		_, err := runtime.RenderNsjailConfig(runtime.NsjailConfig{
			TenantName: "alice", UID: ids[0], GID: ids[1], HomeDir: "/home/alice", TenantSocketDir: "/run/phpanel/alice",
		})
		require.Error(t, err, "uid=%d gid=%d", ids[0], ids[1])
	}
}
