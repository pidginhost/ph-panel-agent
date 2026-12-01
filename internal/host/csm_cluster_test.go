package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
)

func TestCSMMemberFirewallPrerequisites(t *testing.T) {
	const initial = "name: m1\ninitial-advertise-peer-urls: https://10.0.0.1:2380\n" +
		"initial-cluster: m1=https://10.0.0.1:2380,m2=https://10.0.0.2:2380,m3=https://[2001:db8::3]:2380\n"
	for _, tc := range []struct {
		name, config, caps string
		capsErr            error
		visibility, ready  bool
	}{
		{name: "ready", config: initial, caps: csmProtocolAllowCapability, ready: true},
		{name: "visibility keeps peer rules", config: initial, caps: csmProtocolAllowCapability, visibility: true, ready: true},
		{name: "capability absent", config: initial},
		{name: "capability prefix is not support", config: initial, caps: csmProtocolAllowCapability + ".extra"},
		{name: "probe failed", config: initial, caps: csmProtocolAllowCapability, capsErr: exitStatus(1)},
		{name: "config missing", caps: csmProtocolAllowCapability},
		{name: "partial hostname list", caps: csmProtocolAllowCapability, config: strings.ReplaceAll(initial, "[2001:db8::3]", "db3.example.com")},
		{name: "duplicate self drops a peer", caps: csmProtocolAllowCapability, config: strings.ReplaceAll(initial, "m2=", "m1=")},
		{name: "malformed peer URL", caps: csmProtocolAllowCapability, config: strings.ReplaceAll(initial, "https://10.0.0.2:2380", "https://10.0.0.2:2380/path")},
		{name: "unspecified peer", caps: csmProtocolAllowCapability, config: strings.ReplaceAll(initial, "10.0.0.2", "0.0.0.0")},
		{name: "mapped unspecified peer", caps: csmProtocolAllowCapability, config: strings.ReplaceAll(initial, "10.0.0.2", "[::ffff:0.0.0.0]")},
		{name: "loopback peer", caps: csmProtocolAllowCapability, config: strings.ReplaceAll(initial, "10.0.0.2", "127.0.0.2")},
		{name: "multicast peer", caps: csmProtocolAllowCapability, config: strings.ReplaceAll(initial, "10.0.0.2", "224.0.0.18")},
		{name: "zoned peer", caps: csmProtocolAllowCapability, config: strings.ReplaceAll(initial, "[2001:db8::3]", "[fe80::3%25eth0]")},
		{name: "mapped zoned peer", caps: csmProtocolAllowCapability, config: strings.ReplaceAll(initial, "10.0.0.2", "[::ffff:10.0.0.2%25eth0]")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.config != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "etcd.conf.yml"), []byte(tc.config), 0600))
			}
			cfg := &config.Config{}
			cfg.DBCluster.Role = "member"
			cfg.Provisioners.Security.CSMConfig.AutoResponse = !tc.visibility
			cfg.Provisioners.Security.CSMConfig.InfraIPs = []string{"203.0.113.7"}
			run := func(_ context.Context, argv, _ []string) ([]byte, error) {
				assert.Equal(t, []string{csmBinaryPath, "capabilities"}, argv)
				return []byte(tc.caps), tc.capsErr
			}
			peers := csmVRRPPeers(context.Background(), cfg, run, dir)
			path := filepath.Join(dir, "runtime.yaml")
			_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "node", nil, peers, path)
			require.NoError(t, err)
			var parsed struct {
				Firewall struct {
					Enabled       *bool         `yaml:"enabled"`
					InfraIPs      []string      `yaml:"infra_ips"`
					ProtocolAllow []interface{} `yaml:"protocol_allow"`
				} `yaml:"firewall"`
			}
			require.NoError(t, yaml.Unmarshal([]byte(readFileString(t, path)), &parsed))
			if tc.ready {
				assert.Equal(t, []string{"10.0.0.2", "2001:db8::3"}, parsed.Firewall.InfraIPs)
				assert.Len(t, parsed.Firewall.ProtocolAllow, 1)
			} else {
				assert.Empty(t, peers)
				assert.Empty(t, parsed.Firewall.ProtocolAllow)
				assert.Empty(t, parsed.Firewall.InfraIPs)
			}
			if tc.ready && !tc.visibility {
				require.NotNil(t, parsed.Firewall.Enabled)
				assert.True(t, *parsed.Firewall.Enabled)
			} else {
				assert.Nil(t, parsed.Firewall.Enabled)
			}
		})
	}
}

func TestCSMMemberRefusesToWithdrawPeerRules(t *testing.T) {
	for _, pending := range []bool{false, true} {
		for _, autoResponse := range []bool{false, true} {
			t.Run(strings.Join([]string{map[bool]string{true: "pending", false: "applied"}[pending], map[bool]string{true: "blocking", false: "visibility"}[autoResponse]}, "/"), func(t *testing.T) {
				cfg := &config.Config{}
				cfg.DBCluster.Role = "member"
				cfg.Provisioners.Security.CSMConfig.AutoResponse = true
				cfg.Provisioners.Security.CSMConfig.InfraIPs = []string{"203.0.113.7"}
				path := filepath.Join(t.TempDir(), "runtime.yaml")
				peers := []string{"10.0.0.2", "10.0.0.3"}
				_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "node", nil, peers, path)
				require.NoError(t, err)
				if !pending {
					require.NoError(t, completeCSMWrites(path))
				}
				before := readFileString(t, path)
				cfg.Provisioners.Security.CSMConfig.AutoResponse = autoResponse
				changed, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "node", nil, nil, path)
				require.ErrorContains(t, err, "VRRP")
				assert.False(t, changed)
				assert.Equal(t, before, readFileString(t, path))
				_, err = os.Stat(path + ".pending")
				if pending {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, os.ErrNotExist)
				}
				// Restored prerequisites allow the next reconcile to converge.
				_, err = writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "node", nil, peers, path)
				require.NoError(t, err)
				assert.Contains(t, readFileString(t, path), "protocol_allow:")
			})
		}
	}
}

func TestCSMMemberChecksPreviousPolicyBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name, previous string
		wantError      bool
		directory      bool
	}{
		{name: "legacy inactive policy", previous: "firewall:\n  tcp_in: [22, 2379]\n"},
		{name: "enabled without peer rules", previous: "firewall:\n  enabled: true\n", wantError: true},
		{name: "visibility peer rules", previous: "firewall:\n  protocol_allow:\n    - protocol: vrrp\n      peers: [10.0.0.2]\n", wantError: true},
		{name: "malformed existing policy", previous: "firewall:\n  enabled: private-value\n", wantError: true},
		{name: "unreadable previous policy", directory: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "runtime.yaml")
			if tc.directory {
				require.NoError(t, os.Mkdir(path, 0700))
			} else {
				require.NoError(t, os.WriteFile(path, []byte(tc.previous), 0600))
			}
			cfg := &config.Config{}
			cfg.DBCluster.Role = "member"
			changed, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "node", nil, nil, path)
			if tc.wantError {
				require.Error(t, err)
				assert.NotContains(t, err.Error(), "private-value")
				assert.False(t, changed)
				if !tc.directory {
					assert.Equal(t, tc.previous, readFileString(t, path))
				}
				_, statErr := os.Stat(path + ".pending")
				require.ErrorIs(t, statErr, os.ErrNotExist)
				return
			}
			require.NoError(t, err)
			assert.True(t, changed)
			assert.NotContains(t, readFileString(t, path), "protocol_allow:")
		})
	}
}
