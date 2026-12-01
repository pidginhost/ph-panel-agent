package ssl_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestACMEReaderRepairRequiresActivation(t *testing.T) {
	for _, blockVhost := range []bool{false, true} {
		t.Run(map[bool]string{false: "unchanged vhost", true: "vhost write fails"}[blockVhost], func(t *testing.T) {
			const domain = "site.example"
			certDir, configDir := t.TempDir(), t.TempDir()
			_, err := provisioner.InstallCertPair(filepath.Join(certDir, domain), []byte("cert"), []byte("key"))
			require.NoError(t, err)
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			bundles := acme.NewBundleStore(store)
			require.NoError(t, bundles.Put(&acme.BundleRecord{
				BundleID: acme.BundleID("tenant", "http-01", "", []string{domain}), TenantID: "tenant",
				Domains: []string{domain}, ChallengeType: "http-01", ExpiresAt: time.Now().Add(90 * 24 * time.Hour),
			}))
			checks := 0
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
				checks++
				return platform.CmdResult{}, nil
			})
			helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
				CertDir: certDir, ConfigDir: configDir, SocketDir: t.TempDir(),
				DomlogsDir: preparedDomlogsDir(t, "alice"), BundleStore: bundles,
				Platform:       platform.NewDebianProvider("debian", "13", exec),
				ClassifyDomain: func(provisioner.DomainInfo) (string, string) { return "http-01", "" },
			})
			tenant := &provisioner.TenantInfo{
				ID: "tenant", Username: "alice", HomeDir: t.TempDir(),
				Domains: []provisioner.DomainInfo{{Name: domain, SSLEnabled: true}},
			}
			_, err = helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			beforeChecks := checks
			include, err := provisioner.CertPairConfigPath(filepath.Join(certDir, domain))
			require.NoError(t, err)
			require.NoError(t, os.Remove(include))
			if blockVhost {
				confPath := filepath.Join(configDir, domain+".conf")
				require.NoError(t, os.Remove(confPath))
				require.NoError(t, os.Mkdir(confPath, 0o755))
			}

			result, err := helper.Provision(context.Background(), tenant)
			if blockVhost {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.NotNil(t, result)
			assert.True(t, result.ReloadRequired, "a published include must not lose activation on a later write error")
			assert.Equal(t, beforeChecks+1, checks)
			assert.FileExists(t, include)
		})
	}
}
