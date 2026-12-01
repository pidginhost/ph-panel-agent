package nginx_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

func TestSuspendedRemovalKeepsCertificatesAfterWebFailure(t *testing.T) {
	for _, from := range []string{"active", "suspended"} {
		for _, failedCommand := range []string{"nginx", "systemctl"} {
			t.Run(from+"/"+failedCommand, func(t *testing.T) {
				configDir, certDir := t.TempDir(), t.TempDir()
				vhost := filepath.Join(configDir, "gone.example.conf")
				original := []byte("server_name gone.example;\n")
				require.NoError(t, os.WriteFile(vhost, original, 0o644))
				goneCerts := filepath.Join(certDir, "gone.example")
				require.NoError(t, os.Mkdir(goneCerts, 0o755))

				fail := true
				exec := platform.NewMockExecutor()
				exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
					assert.DirExists(t, goneCerts, "web must validate before SSL removes certificates")
					if _, err := os.Stat(vhost); fail && failedCommand == "nginx" && os.IsNotExist(err) {
						return platform.CmdResult{ExitCode: 1, Stderr: "removal rejected"}, nil
					}
					return platform.CmdResult{}, nil
				})
				exec.RegisterFunc("systemctl", func([]string) (platform.CmdResult, error) {
					assert.DirExists(t, goneCerts, "web must reload before SSL removes certificates")
					if fail && failedCommand == "systemctl" {
						return platform.CmdResult{ExitCode: 1, Stderr: "reload failed"}, nil
					}
					return platform.CmdResult{}, nil
				})
				plat := platform.NewDebianProvider("debian", "13", exec)
				web := nginx.NewProvisioner(configDir, t.TempDir(), certDir, plat).
					WithModsecDir(t.TempDir()).WithSuspendedDir(t.TempDir()).
					WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
				registry := provisioner.NewRegistry()
				registry.Register(web)
				registry.Register(ssl.NewProvisioner(certDir, configDir, t.TempDir(), plat))
				orch := orchestrator.New(registry, t.TempDir(), false, true, false)
				current := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
					Id: "t-1", Username: "alice", Status: from,
					Domains: []*agentv1.Domain{{Name: "gone.example", SslEnabled: true}},
				}}}
				desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
					Id: "t-1", Username: "alice", Status: "suspended",
				}}}

				result, err := orch.Sync(context.Background(), current, desired)
				require.NoError(t, err)
				require.False(t, result.Success)
				require.Len(t, result.Results, 2)
				assert.Equal(t, "web", result.Results[0].Name)
				assert.False(t, result.Results[0].Success)
				assert.Equal(t, "ssl", result.Results[1].Name)
				assert.Equal(t, []string{"skipped: web stage failed"}, result.Results[1].Errors)
				assert.DirExists(t, goneCerts)
				if failedCommand == "nginx" {
					restored, err := os.ReadFile(vhost)
					require.NoError(t, err)
					assert.Equal(t, original, restored)
				} else {
					assert.NoFileExists(t, vhost)
				}

				fail = false
				result, err = orch.Sync(context.Background(), current, desired)
				require.NoError(t, err)
				require.True(t, result.Success, "%v", result.Results)
				assert.NoFileExists(t, vhost)
				assert.NoDirExists(t, goneCerts)
			})
		}
	}
}
