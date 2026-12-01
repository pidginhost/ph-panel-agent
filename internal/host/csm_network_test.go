package host

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
)

func TestCSMAllowsDistinctControlHost(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, publicURL string
		infra, want               []string
	}{
		{
			name: "separate control and public hosts", endpoint: "10.0.0.8:9090", publicURL: "https://panel.example.com",
			infra: []string{"192.0.2.10"}, want: []string{"192.0.2.10", "panel.example.com", "10.0.0.8"},
		},
		{
			name: "IPv6 control host", endpoint: "[2001:db8::8]:9090", publicURL: "https://panel.example.com",
			want: []string{"panel.example.com", "2001:db8::8"},
		},
		{
			name: "same host is not duplicated", endpoint: "panel.example.com:9090", publicURL: "https://panel.example.com",
			want: []string{"panel.example.com"},
		},
		{
			name: "explicit control entry is not duplicated", endpoint: "10.0.0.8:9090", publicURL: "https://panel.example.com",
			infra: []string{"10.0.0.8"}, want: []string{"10.0.0.8", "panel.example.com"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Control.PanelEndpoint = tc.endpoint
			cfg.Provisioners.Security.CSMConfig = config.CSMConfig{
				AutoResponse: true, PanelBaseURL: tc.publicURL, InfraIPs: tc.infra,
			}
			path := filepath.Join(t.TempDir(), "runtime.yaml")
			_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "agent", []int{22}, nil, path)
			require.NoError(t, err)
			var parsed struct {
				Infra []string `yaml:"infra_ips"`
			}
			require.NoError(t, yaml.Unmarshal([]byte(readFileString(t, path)), &parsed))
			assert.Equal(t, tc.want, parsed.Infra, "the control host must reach the agent's private gRPC port")
			assert.Equal(t, tc.infra, cfg.Provisioners.Security.CSMConfig.InfraIPs)
		})
	}
}

func TestCSMAllowsConfiguredServiceEgress(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*config.Config)
		want      []int
	}{
		{
			name: "custom webhook port",
			configure: func(cfg *config.Config) {
				cfg.Provisioners.Security.CSMConfig.WebhookURL = "https://alerts.example.com:8443/findings"
			},
			want: []int{8443},
		},
		{
			name: "custom panel origin port",
			configure: func(cfg *config.Config) {
				cfg.Provisioners.Security.CSMConfig.PanelBaseURL = "https://panel.example.com:8443"
			},
			want: []int{8443},
		},
		{
			name: "custom verdict port",
			configure: func(cfg *config.Config) {
				cfg.Provisioners.Security.CSMConfig.VerdictURL = "https://[2001:db8::9]:9444/verdict"
			},
			want: []int{9444},
		},
		{
			name: "inactive verdict needs no port",
			configure: func(cfg *config.Config) {
				cfg.Provisioners.Security.CSMConfig.AutoResponse = false
				cfg.Provisioners.Security.CSMConfig.VerdictURL = "https://panel.example.com:9444/verdict"
			},
		},
		{
			name: "loopback callbacks need no public egress",
			configure: func(cfg *config.Config) {
				cfg.Provisioners.Security.CSMConfig.WebhookURL = "https://localhost:8443/findings"
				cfg.Provisioners.Security.CSMConfig.VerdictURL = "https://[::1]:9444/verdict"
			},
		},
		{
			name: "shared ports are declared once",
			configure: func(cfg *config.Config) {
				cfg.Control.PanelEndpoint = "panel.example.com:8443"
				cfg.Provisioners.Security.CSMConfig.WebhookURL = "https://alerts.example.com:8443/findings"
				cfg.Provisioners.Security.CSMConfig.VerdictURL = "https://panel.example.com:8443/verdict"
			},
			want: []int{8443},
		},
		{
			name: "remote application Redis",
			configure: func(cfg *config.Config) {
				cfg.Apps.Redis = config.RedisAppCfg{Enabled: true, Host: "redis.example.com", Port: 6379}
			},
			want: []int{6379},
		},
		{
			name: "Redis socket overrides TCP",
			configure: func(cfg *config.Config) {
				cfg.Apps.Redis = config.RedisAppCfg{Enabled: true, Host: "redis.example.com", Port: 6379, Socket: "/run/redis.sock"}
			},
		},
		{
			name:      "disabled Redis needs no port",
			configure: func(cfg *config.Config) { cfg.Apps.Redis = config.RedisAppCfg{Host: "redis.example.com", Port: 6379} },
		},
		{
			name: "loopback Redis needs no public egress",
			configure: func(cfg *config.Config) {
				cfg.Apps.Redis = config.RedisAppCfg{Enabled: true, Host: "127.0.0.1", Port: 6379}
			},
		},
		{
			name: "invalid ports never enter CSM configuration",
			configure: func(cfg *config.Config) {
				cfg.Apps.Redis = config.RedisAppCfg{Enabled: true, Host: "redis.example.com", Port: -1}
				cfg.Provisioners.Security.CSMConfig.WebhookURL = "https://alerts.example.com:65536/findings"
				cfg.Provisioners.Security.CSMConfig.VerdictURL = "https://panel.example.com:0/verdict"
			},
		},
		{
			name: "remote draft IMAP",
			configure: func(cfg *config.Config) {
				cfg.DAV.Enabled = true
				cfg.DAV.Draft = config.DAVDraftConfig{Enabled: true, IMAPHost: "mail.example.com", IMAPPort: 1993}
			},
			want: []int{1993},
		},
		{
			name: "disabled draft IMAP needs no port",
			configure: func(cfg *config.Config) {
				cfg.DAV.Draft = config.DAVDraftConfig{IMAPHost: "mail.example.com", IMAPPort: 1993}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Provisioners.Security.CSMConfig.AutoResponse = true
			cfg.Provisioners.Security.CSMConfig.InfraIPs = []string{"203.0.113.7"}
			tc.configure(cfg)
			path := filepath.Join(t.TempDir(), "runtime.yaml")
			_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{}, "agent", []int{22}, nil, path)
			require.NoError(t, err)
			var parsed struct {
				Firewall struct {
					TCPOut   []int `yaml:"tcp_out"`
					Required []int `yaml:"required_tcp_out"`
				} `yaml:"firewall"`
			}
			require.NoError(t, yaml.Unmarshal([]byte(readFileString(t, path)), &parsed))
			assert.Equal(t, tc.want, parsed.Firewall.TCPOut)
			assert.Equal(t, tc.want, parsed.Firewall.Required)
		})
	}
}
