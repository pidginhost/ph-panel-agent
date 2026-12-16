package nginx_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func TestSuspendRetiresLegacyAuthFilesAfterReload(t *testing.T) {
	config := t.TempDir()
	plat := &recordingPlatform{serviceReloadErr: errors.New("reload failed")}
	p := newTestProvisioner(config, t.TempDir(), t.TempDir(), plat).
		WithSuspendedDir(t.TempDir()).WithLogrotateDir(t.TempDir())
	tenant := &provisioner.TenantInfo{
		Username: "alice", HomeDir: "/home/alice",
		Domains: []provisioner.DomainInfo{{Name: "example.org"}},
	}
	dir := filepath.Join(config, ".auth", tenant.Username)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	unrelated := filepath.Join(dir, "archive.htpasswd")
	require.NoError(t, os.Mkdir(unrelated, 0o700))
	path := filepath.Join(dir, "legacy.htpasswd")
	require.NoError(t, os.WriteFile(path, nil, 0o644))

	_, err := p.Suspend(t.Context(), tenant)
	require.ErrorIs(t, err, plat.serviceReloadErr)
	require.FileExists(t, path)

	plat.serviceReloadErr = nil
	_, err = p.Suspend(t.Context(), tenant)
	require.NoError(t, err)
	require.NoFileExists(t, path)
	require.DirExists(t, unrelated)

	_, err = p.Suspend(t.Context(), tenant)
	require.NoError(t, err)
	require.Equal(t, 2, plat.serviceReloadCalls)
}
