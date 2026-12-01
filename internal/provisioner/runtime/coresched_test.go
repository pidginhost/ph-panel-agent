package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Core scheduling is opt-in: the operator turns it on, the agent gates it
// on kernel + nsjail support, and only then does the rendered jail carry
// the field.
func TestProvisionEnablesCoreSchedulingWhenConfigured(t *testing.T) {
	profilesDir := t.TempDir()
	p, tenant, configDir := seccompTestProvisioner(t, profilesDir, "", false)
	p.WithCoreScheduling(true)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(configDir, "nsjail.cfg"))
	require.NoError(t, err)
	assert.Contains(t, string(cfg), "use_core_scheduling: true")
}

// The default must stay off: nsjail builds without PR_SCHED_CORE support
// reject the unknown config field and every tenant runtime would fail to
// launch.
func TestProvisionOmitsCoreSchedulingByDefault(t *testing.T) {
	profilesDir := t.TempDir()
	p, tenant, configDir := seccompTestProvisioner(t, profilesDir, "", false)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(configDir, "nsjail.cfg"))
	require.NoError(t, err)
	assert.NotContains(t, string(cfg), "use_core_scheduling")
}
