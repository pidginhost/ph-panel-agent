package nginx

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

type identityPlatform struct {
	platform.Platform
	uid, gid   int
	groupCalls int
}

func (p *identityPlatform) LookupUserIDs(context.Context, string) (int, int, error) {
	return p.uid, p.gid, nil
}
func (*identityPlatform) WebServerUser() string { return "www-data" }
func (p *identityPlatform) AddUserToGroup(context.Context, string, string) error {
	p.groupCalls++
	return nil
}
func (*identityPlatform) ID() string                                          { return "debian" }
func (*identityPlatform) ValidateServiceConfig(context.Context, string) error { return nil }
func (*identityPlatform) ServiceReload(context.Context, string) error         { return nil }

func TestProvisionRefusesSystemIdentityBeforeWebChanges(t *testing.T) {
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	for _, tc := range []struct {
		name     string
		uid, gid int
	}{
		{"root uid", 0, floor.GID},
		{"root gid", floor.UID, 0},
		{"system uid", floor.UID - 1, floor.GID},
		{"system gid", floor.UID, floor.GID - 1},
	} {
		for _, supplied := range []bool{false, true} {
			name := "resolved/" + tc.name
			if supplied {
				name = "supplied/" + tc.name
			}
			t.Run(name, func(t *testing.T) {
				configDir, logsDir, rotateDir := t.TempDir(), t.TempDir(), t.TempDir()
				vhost := filepath.Join(configDir, "example.com.conf")
				require.NoError(t, os.WriteFile(vhost, []byte("existing vhost"), 0o600))
				plat := &identityPlatform{uid: tc.uid, gid: tc.gid}
				tenant := &provisioner.TenantInfo{Username: "customservice", HomeDir: t.TempDir(), Domains: []provisioner.DomainInfo{{Name: "example.com"}}}
				if supplied {
					tenant.UID, tenant.GID = tc.uid, tc.gid
				}
				p := NewProvisioner(configDir, t.TempDir(), t.TempDir(), plat).WithDomlogsDir(logsDir).WithLogrotateDir(rotateDir)
				_, err := p.Provision(context.Background(), tenant)
				require.ErrorContains(t, err, "floor")
				require.ErrorIs(t, err, platform.ErrUnsafeTenantIdentity)
				assert.Zero(t, plat.groupCalls)
				assert.NoDirExists(t, filepath.Join(logsDir, tenant.Username))
				assert.NoFileExists(t, filepath.Join(rotateDir, "phpanel-"+tenant.Username))
				body, err := os.ReadFile(vhost)
				require.NoError(t, err)
				assert.Equal(t, "existing vhost", string(body))
			})
		}
	}
}
