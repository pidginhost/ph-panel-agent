package knot_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

func TestSetDNSSECEnablesSigningAndReturnsDS(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" {
			switch args[1] {
			case "zone[example.com].dnssec-signing":
				return platform.CmdResult{ExitCode: 0, Stdout: "on\n"}, nil
			case "zone[example.com].dnssec-policy":
				return platform.CmdResult{ExitCode: 0, Stdout: "ph-default\n"}, nil
			}
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	exec.RegisterFunc("keymgr", func(args []string) (platform.CmdResult, error) {
		switch {
		case len(args) == 2 && args[1] == "ds":
			return platform.CmdResult{ExitCode: 0, Stdout: "example.com. 3600 IN DS 12345 13 2 abcdef\n\n"}, nil
		case len(args) == 2 && args[1] == "list":
			return platform.CmdResult{ExitCode: 0, Stdout: "abcd ksk=yes zsk=yes\n"}, nil
		default:
			return platform.CmdResult{ExitCode: 1, Stderr: "unexpected keymgr args"}, nil
		}
	})
	p := knot.NewProvisioner(exec)

	status, err := p.SetDNSSEC(context.Background(), "example.com", true, "ph-default")
	require.NoError(t, err)

	assert.True(t, status.Enabled)
	assert.Equal(t, "ph-default", status.Policy)
	assert.Equal(t, []string{"example.com. 3600 IN DS 12345 13 2 abcdef"}, status.DSRecords)
	assert.Equal(t, []string{"abcd ksk=yes zsk=yes"}, status.KeySummary)

	history := exec.History()
	require.GreaterOrEqual(t, len(history), 7)
	assert.Equal(t, []string{"conf-begin"}, history[0].Args)
	assert.Equal(t, []string{"conf-set", "zone[example.com].dnssec-signing", "on"}, history[1].Args)
	assert.Equal(t, []string{"conf-set", "zone[example.com].dnssec-policy", "ph-default"}, history[2].Args)
	assert.Equal(t, []string{"conf-commit"}, history[3].Args)
	assert.Equal(t, []string{"-b", "zone-sign", "example.com."}, history[4].Args)
}

func TestSetDNSSECDisablesSigningAndClearsPolicy(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" {
			switch args[1] {
			case "zone[example.com].dnssec-signing":
				return platform.CmdResult{ExitCode: 0, Stdout: "off\n"}, nil
			case "zone[example.com].dnssec-policy":
				return platform.CmdResult{ExitCode: 1, Stderr: "not found"}, nil
			}
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	status, err := p.SetDNSSEC(context.Background(), "example.com", false, "")
	require.NoError(t, err)

	assert.False(t, status.Enabled)
	assert.Empty(t, status.Policy)
	history := exec.History()
	require.GreaterOrEqual(t, len(history), 6)
	assert.Equal(t, []string{"conf-begin"}, history[0].Args)
	assert.Equal(t, []string{"conf-set", "zone[example.com].dnssec-signing", "off"}, history[1].Args)
	assert.Equal(t, []string{"conf-unset", "zone[example.com].dnssec-policy"}, history[2].Args)
	assert.Equal(t, []string{"conf-commit"}, history[3].Args)
	assert.Equal(t, []string{"zone-reload", "example.com."}, history[4].Args)
}

func TestDNSSECStatusSkipsKeymgrWhenSigningDisabled(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("knotc", func(args []string) (platform.CmdResult, error) {
		if len(args) >= 2 && args[0] == "conf-read" && strings.Contains(args[1], "dnssec-signing") {
			return platform.CmdResult{ExitCode: 0, Stdout: "off\n"}, nil
		}
		if len(args) >= 2 && args[0] == "conf-read" && strings.Contains(args[1], "dnssec-policy") {
			return platform.CmdResult{ExitCode: 1, Stderr: "not set"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p := knot.NewProvisioner(exec)

	status, err := p.DNSSECStatus(context.Background(), "example.com")
	require.NoError(t, err)

	assert.False(t, status.Enabled)
	assert.Empty(t, status.DSRecords)
	for _, call := range exec.History() {
		assert.NotEqual(t, "keymgr", call.Command)
	}
}

func TestRotateDNSSECKey(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 0}, nil)
	p := knot.NewProvisioner(exec)

	require.NoError(t, p.RotateDNSSECKey(context.Background(), "example.com", "ksk"))

	history := exec.History()
	require.Len(t, history, 1)
	assert.Equal(t, []string{"-b", "zone-key-rollover", "example.com.", "ksk"}, history[0].Args)
}

func TestRotateDNSSECKeyRejectsUnsafeType(t *testing.T) {
	exec := platform.NewMockExecutor()
	p := knot.NewProvisioner(exec)

	err := p.RotateDNSSECKey(context.Background(), "example.com", "all")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key_type must be ksk or zsk")
	assert.Empty(t, exec.History())
}

func TestConfirmDNSSECKSKSubmittedUsesParentTTL(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{ExitCode: 0}, nil)
	p := knot.NewProvisioner(exec)

	require.NoError(t, p.ConfirmDNSSECKSKSubmitted(context.Background(), "example.com", 86400))

	history := exec.History()
	require.Len(t, history, 1)
	assert.Equal(t, []string{"zone-ksk-submitted", "example.com.", "+ttl", "86400"}, history[0].Args)
}
