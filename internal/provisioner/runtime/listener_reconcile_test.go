package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

func TestUnchangedPoolStillNeedsAListener(t *testing.T) {
	for _, check := range []string{"socket_connect", "none"} {
		t.Run(check, func(t *testing.T) {
			dir := shortTempDir(t)
			socketDir := sharedSocketDir(t, dir)
			path := filepath.Join(socketDir, "alice", "alice.sock")
			launcher := newServingLauncher(t, path, false)
			p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: check, Timeout: "250ms"}),
				socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
			tenant := nodeTenant(t, dir, 5001, 5001)
			ctx := context.Background()
			t.Cleanup(func() { _, err := p.Deprovision(ctx, tenant); assert.NoError(t, err) })
			_, err := p.Provision(ctx, tenant)
			require.NoError(t, err)
			fd := launcher.base.LastRequest().ExtraFiles[0]
			launcher.close()
			if check == "none" {
				require.NoError(t, os.Remove(path))
			}
			_, err = p.Provision(ctx, tenant)
			require.Error(t, err)
			assert.True(t, launcher.base.LastProcess().Killed())
			_, err = fd.Stat()
			assert.ErrorIs(t, err, os.ErrClosed)
			assert.NoFileExists(t, path)
		})
	}
}
