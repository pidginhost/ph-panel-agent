package knot_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

func TestPromoteZone(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "zone-status" {
			return platform.CmdResult{ExitCode: 0, Stdout: "[example.com.] type: slave | serial: 2026051001\n"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	err := p.PromoteZone(context.Background(), "example.com", knot.PrimaryZoneConfig{
		NotifyRemotes: []string{"secondary-ns2"},
		ACL:           "transfer-acl",
	})
	require.NoError(t, err)

	history := exec.History()
	// zone-status safety probe, conf-begin, conf-unset master, conf-set notify,
	// conf-set acl, conf-commit.
	require.Len(t, history, 6)
	assert.Equal(t, []string{"zone-status", "example.com."}, history[0].Args)
	assert.Equal(t, []string{"conf-begin"}, history[1].Args)
	assert.Equal(t, []string{"conf-unset", "zone[example.com].master"}, history[2].Args)
	assert.Equal(t, []string{"conf-set", "zone[example.com].notify", "secondary-ns2"}, history[3].Args)
	assert.Equal(t, []string{"conf-set", "zone[example.com].acl", "transfer-acl"}, history[4].Args)
	assert.Equal(t, []string{"conf-commit"}, history[5].Args)
}

func TestPromoteZoneRejectsMissingACLWithoutTransaction(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 0}, nil)
	p := knot.NewProvisioner(exec)

	err := p.PromoteZone(context.Background(), "example.com", knot.PrimaryZoneConfig{
		NotifyRemotes: []string{"secondary-ns2"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "acl is required")
	assert.Empty(t, exec.History())
}

func TestPromoteZoneRejectsUnsafeNotifyRemote(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 0}, nil)
	p := knot.NewProvisioner(exec)

	err := p.PromoteZone(context.Background(), "example.com", knot.PrimaryZoneConfig{
		NotifyRemotes: []string{"bad]remote"},
		ACL:           "transfer-acl",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid notify remote")
	assert.Empty(t, exec.History())
}

func TestPromoteZoneRejectsPrimaryZone(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "zone-status" {
			return platform.CmdResult{ExitCode: 0, Stdout: "[example.com.] type: master | serial: 2026051001\n"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	err := p.PromoteZone(context.Background(), "example.com", knot.PrimaryZoneConfig{
		NotifyRemotes: []string{"secondary-ns2"},
		ACL:           "transfer-acl",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "zone example.com is not secondary")
	history := exec.History()
	require.Len(t, history, 1)
	assert.Equal(t, []string{"zone-status", "example.com."}, history[0].Args)
}
