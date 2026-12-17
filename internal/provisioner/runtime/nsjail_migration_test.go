package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func TestNsjailTimeLimitMigrationRestartsPoolsOnce(t *testing.T) {
	for _, tc := range []struct {
		name        string
		legacyLimit string
		failOnce    bool
	}{
		{name: "implicit limits"},
		{name: "explicit wall limit", legacyLimit: "time_limit: 600\n"},
		{name: "CPU limit only", legacyLimit: "time_limit: 0\n"},
		{name: "retry after config saved", failOnce: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMultiPoolHarness(t)
			h.launcher.SetSandboxed(true)
			tenant := multiPHPTenant(t, h.dir,
				provisioner.DomainInfo{Name: "a.com", DocumentRoot: "public_html/a"},
				provisioner.DomainInfo{Name: "b.com", DocumentRoot: "public_html/b", PHPVersion: "8.3"},
			)
			t.Cleanup(func() {
				_, err := h.p.Deprovision(context.Background(), tenant)
				require.NoError(t, err)
			})
			_, err := h.p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			require.Equal(t, 2, h.launcher.Launches())
			original := h.launcher.Processes()

			// Represent pools with jail files written by an older agent.
			jails := []string{"nsjail.cfg", "nsjail-php-8.3.cfg"}
			for _, name := range jails {
				path := filepath.Join(h.dir, "runtime", "alice", name)
				content, readErr := os.ReadFile(path)
				require.NoError(t, readErr)
				legacy := strings.ReplaceAll(string(content), "time_limit: 0\n", tc.legacyLimit)
				legacy = strings.ReplaceAll(legacy, "rlimit_cpu_type: INF\n", "")
				require.NoError(t, os.WriteFile(path, []byte(legacy), 0o600))
			}
			if tc.failOnce {
				// Fail after both jail files are updated but before restart.
				// The retry must remember that the live pools are still stale.
				tenant.Limits.MemoryMaxBytes = 64 * 1024 * 1024
				control := filepath.Join(h.dir, "cgroup", "tenant-alice", "memory.max")
				require.NoError(t, os.Mkdir(control, 0o755))
				_, err = h.p.Provision(context.Background(), tenant)
				require.ErrorContains(t, err, "write memory.max")
				require.Equal(t, 2, h.launcher.Launches())
				for _, proc := range original {
					assert.False(t, proc.Killed())
				}
				require.NoError(t, os.Remove(control))
			}

			result, err := h.p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Equal(t, 2, result.Changed)
			require.Equal(t, 4, h.launcher.Launches())
			for _, proc := range original {
				assert.True(t, proc.Killed(), "the old jail must be stopped")
			}
			for _, name := range jails {
				content, readErr := os.ReadFile(filepath.Join(h.dir, "runtime", "alice", name))
				require.NoError(t, readErr)
				assert.Regexp(t, `(?m)^time_limit: 0$`, string(content))
				assert.Regexp(t, `(?m)^rlimit_cpu_type: INF$`, string(content))
			}
			for range 2 {
				result, err = h.p.Provision(context.Background(), tenant)
				require.NoError(t, err)
				assert.Zero(t, result.Changed)
				assert.Equal(t, 4, h.launcher.Launches(), "converged pools must stay running")
			}
		})
	}
}

func TestDirectPoolOmitsJailResolverSnapshots(t *testing.T) {
	h := newMultiPoolHarness(t)
	h.launcher.SetSandboxed(false)
	tenant := multiPHPTenant(t, h.dir, provisioner.DomainInfo{Name: "example.test"})
	t.Cleanup(func() {
		_, err := h.p.Deprovision(context.Background(), tenant)
		require.NoError(t, err)
	})
	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	cfg, err := os.ReadFile(filepath.Join(h.dir, "runtime", "alice", "nsjail.cfg"))
	require.NoError(t, err)
	for _, name := range []string{"hosts", "resolv.conf"} {
		assert.False(t, strings.Contains(string(cfg), `dst: "/etc/`+name+`"`), name)
	}
}
