package host

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
)

// CSM blocks every SSH login from an address outside infra_ips, including the
// logins it reads from auth.log when it first starts, and the agent lists only
// the panel and control hosts. Until the operator lists an address of their
// own, auto_response must neither turn on the firewall nor block.
func TestWriteCSMRuntimeConfig_AutoResponseNeedsOperatorAddress(t *testing.T) {
	for _, tc := range []struct {
		name      string
		infra     []string
		member    bool
		wantBlock bool
	}{
		{name: "no infra_ips"},
		{name: "only the panel and control hosts", infra: []string{"192.0.2.10", "198.51.100.20/32"}},
		{name: "mapped panel host", infra: []string{"::ffff:192.0.2.10/128"}},
		{name: "mapped control host", infra: []string{"::ffff:198.51.100.20/128"}},
		{name: "loopback is not an operator", infra: []string{"127.0.0.1", "::1/128"}},
		{name: "loopback range is not an operator", infra: []string{"127.0.0.0/8"}},
		{name: "unspecified is not an operator", infra: []string{"0.0.0.0", "::"}},
		{name: "multicast is not an operator", infra: []string{"224.0.0.18", "ff02::1/128"}},
		{name: "multicast range is not an operator", infra: []string{"224.0.0.0/4", "ff00::/8"}},
		{name: "link local operator", infra: []string{"169.254.1.2", "fe80::1"}, wantBlock: true},
		{name: "operator address", infra: []string{"203.0.113.7"}, wantBlock: true},
		{name: "private operator address", infra: []string{"10.20.30.40"}, wantBlock: true},
		{name: "mapped operator range", infra: []string{"::ffff:203.0.113.7/120"}, wantBlock: true},
		{name: "operator range beside the panel", infra: []string{"192.0.2.10", "203.0.113.0/24"}, wantBlock: true},
		{name: "operator IPv6 address", infra: []string{"2001:db8::7"}, wantBlock: true},
		{name: "member without an operator address", member: true},
		{name: "member with only a mapped panel address", infra: []string{"::ffff:192.0.2.10/128"}, member: true},
		{name: "member with an operator address", infra: []string{"203.0.113.7"}, member: true, wantBlock: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			cfg := &config.Config{}
			cfg.Control.PanelEndpoint = "198.51.100.20:9090"
			var peers []string
			if tc.member {
				cfg.DBCluster.Role = "member"
				peers = []string{"10.0.0.2"}
			}
			cfg.Provisioners.Security.CSMConfig = config.CSMConfig{
				AutoResponse: true, PanelBaseURL: "https://192.0.2.10", InfraIPs: tc.infra,
			}
			path := filepath.Join(t.TempDir(), "runtime.yaml")
			_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "11111111-1111-1111-1111-111111111111", []int{22}, peers, path)
			require.NoError(t, err)

			got := readFileString(t, path)
			var parsed struct {
				InfraIPs []string `yaml:"infra_ips"`
				Firewall struct {
					Enabled       *bool       `yaml:"enabled"`
					ProtocolAllow []yaml.Node `yaml:"protocol_allow"`
				} `yaml:"firewall"`
				AutoResponse struct {
					Enabled  bool `yaml:"enabled"`
					DryRun   bool `yaml:"dry_run"`
					BlockIPs bool `yaml:"block_ips"`
				} `yaml:"auto_response"`
			}
			require.NoError(t, yaml.Unmarshal([]byte(got), &parsed), got)
			assert.Subset(t, parsed.InfraIPs, []string{"192.0.2.10", "198.51.100.20"},
				"the panel keeps reaching the agent either way")
			if tc.member {
				assert.Len(t, parsed.Firewall.ProtocolAllow, 1, "verified peer rules stay in visibility mode")
			}

			var warnings []string
			for _, line := range strings.Split(logs.String(), "\n") {
				if strings.Contains(line, "level=WARN") && strings.Contains(line, "csm_config.infra_ips") {
					warnings = append(warnings, line)
				}
			}
			if tc.wantBlock {
				require.NotNil(t, parsed.Firewall.Enabled)
				assert.True(t, *parsed.Firewall.Enabled)
				assert.True(t, parsed.AutoResponse.Enabled)
				assert.False(t, parsed.AutoResponse.DryRun)
				assert.Contains(t, got, "verdict_callback:")
				assert.Empty(t, warnings)
				return
			}
			assert.Nil(t, parsed.Firewall.Enabled, "the firewall would enforce the block on the operator's own SSH login")
			assert.False(t, parsed.AutoResponse.Enabled)
			assert.True(t, parsed.AutoResponse.DryRun)
			assert.False(t, parsed.AutoResponse.BlockIPs)
			assert.NotContains(t, got, "verdict_callback:")
			assert.Len(t, warnings, 1, "one warning tells the operator which key to set")
		})
	}
}

func TestCSMOperatorAddressExcludesResolvedPanelHosts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		infra     []string
		addresses []string
		lookupErr error
		wantBlock bool
	}{
		{name: "panel IPv4", infra: []string{"192.0.2.10"}, addresses: []string{"192.0.2.10"}},
		{name: "panel mapped IPv4", infra: []string{"::ffff:192.0.2.10/128"}, addresses: []string{"192.0.2.10"}},
		{name: "panel IPv6", infra: []string{"2001:db8::10/128"}, addresses: []string{"192.0.2.10", "2001:db8::10"}},
		{name: "range contains only panel hosts", infra: []string{"192.0.2.10/31"}, addresses: []string{"192.0.2.10", "192.0.2.11"}},
		{name: "range includes an operator", infra: []string{"192.0.2.10/30"}, addresses: []string{"192.0.2.10", "192.0.2.11"}, wantBlock: true},
		{name: "operator address", infra: []string{"203.0.113.7"}, addresses: []string{"192.0.2.10"}, wantBlock: true},
		{name: "resolution failed", infra: []string{"203.0.113.7"}, lookupErr: errors.New("lookup failed")},
		{name: "resolution empty", infra: []string{"203.0.113.7"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Control.PanelEndpoint = "panel.example.com:9090"
			cfg.Provisioners.Security.CSMConfig = config.CSMConfig{AutoResponse: true, InfraIPs: tc.infra}
			calls := 0
			lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				calls++
				assert.Equal(t, "ip", network)
				assert.Equal(t, "panel.example.com", host)
				deadline, bounded := ctx.Deadline()
				assert.True(t, bounded)
				assert.LessOrEqual(t, time.Until(deadline), 5*time.Second)
				var addresses []netip.Addr
				for _, address := range tc.addresses {
					addresses = append(addresses, netip.MustParseAddr(address))
				}
				return addresses, tc.lookupErr
			}
			path := filepath.Join(t.TempDir(), "runtime.yaml")
			_, err := writeCSMRuntimeConfigTo(context.Background(), cfg, csmSecrets{}, "agent", []int{22}, nil, path, lookup)
			require.NoError(t, err)
			assert.Equal(t, 1, calls, "the shared panel/control name is resolved once")
			got := readFileString(t, path)
			assert.Equal(t, tc.wantBlock, strings.Contains(got, "firewall:\n  enabled: true"))
			assert.Equal(t, tc.wantBlock, strings.Contains(got, "auto_response:\n  enabled: true\n  dry_run: false"))
			assert.Equal(t, !tc.wantBlock, strings.Contains(got, "auto_response:\n  enabled: false\n  dry_run: true"))
		})
	}
}

func TestCSMOperatorAddressLookupCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	nets, err := parseCSMInfraIPs([]string{"203.0.113.7"})
	require.NoError(t, err)
	lookup := func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		cancel()
		<-ctx.Done()
		return nil, ctx.Err()
	}
	assert.False(t, csmListsOperatorAddress(ctx, nets, []string{"panel.example.com"}, lookup))
}

func TestCSMOperatorAddressGuardOnReload(t *testing.T) {
	for _, member := range []bool{false, true} {
		t.Run(strconv.FormatBool(member), func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Control.PanelEndpoint = "192.0.2.10:9090"
			cfg.Provisioners.Security.CSMConfig = config.CSMConfig{
				AutoResponse: true, InfraIPs: []string{"203.0.113.7"},
				WebUIToken: "deprecated-test-token", UpstreamURL: "https://old.example.com", UpstreamToken: "deprecated-test-token",
			}
			var peers []string
			if member {
				cfg.DBCluster.Role = "member"
				peers = []string{"10.0.0.2"}
			}
			path := filepath.Join(t.TempDir(), "runtime.yaml")
			_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "agent", []int{22}, peers, path)
			require.NoError(t, err)
			require.NoError(t, completeCSMWrites(path))
			require.Contains(t, readFileString(t, path), "dry_run: false")
			for _, infra := range [][]string{{"::ffff:192.0.2.10/128"}, nil} {
				cfg.Provisioners.Security.CSMConfig.InfraIPs = infra
				changed, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "agent", []int{22}, peers, path)
				require.NoError(t, err)
				assert.True(t, changed)
				got := readFileString(t, path)
				assert.Contains(t, got, "auto_response:\n  enabled: false\n  dry_run: true")
				assert.NotContains(t, got, "firewall:\n  enabled: true")
				assert.NotContains(t, got, "deprecated-test-token")
				if member {
					assert.Contains(t, got, "protocol_allow:")
				}
				require.NoError(t, completeCSMWrites(path))
			}
		})
	}
}

// An entry CSM cannot parse is silently ignored by CSM, so a typo would drop
// the operator's access, and a /0 range would exempt every address.
func TestCSMRejectsInvalidInfraIPs(t *testing.T) {
	for _, entry := range []string{
		"", "panel.example.com", " 203.0.113.7", "203.0.113.0/33", "0.0.0.0/0", "::/0", "203.0.113.7/0", "fe80::1%eth0",
		"::ffff:0.0.0.0/96", "::ffff:203.0.113.7/96", "::ffff:203.0.113.7/80",
	} {
		t.Run(strconv.Quote(entry), func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Provisioners.Security.CSMConfig = config.CSMConfig{
				AutoResponse: true, InfraIPs: []string{"203.0.113.7", entry},
			}
			path := filepath.Join(t.TempDir(), "runtime.yaml")
			changed, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "agent", []int{22}, nil, path)
			require.ErrorContains(t, err, "csm_config.infra_ips")
			assert.Contains(t, err.Error(), strconv.Quote(entry))
			assert.False(t, changed)
			for _, name := range []string{path, path + ".pending"} {
				_, statErr := os.Stat(name)
				require.ErrorIs(t, statErr, os.ErrNotExist)
			}

			// Bootstrap refuses before it installs or writes anything.
			cfg.Provisioners.Security.CSM = "csm"
			err = ensureCSM(context.Background(), nil, cfg, "agent")
			require.ErrorContains(t, err, "csm_config.infra_ips")
		})
	}
}
