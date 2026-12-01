package host

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
)

// Existing rendering fixtures use panel.example.com. Keep its DNS answer
// deterministic while exercising the production operator-access guard.
func writeTestCSMRuntimeConfigTo(cfg *config.Config, secrets csmSecrets, agentID string, sshPorts []int, vrrpPeers []string, path string) (bool, error) {
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host != "panel.example.com" {
			return nil, fmt.Errorf("unexpected test hostname %q", host)
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	}
	return writeCSMRuntimeConfigTo(context.Background(), cfg, secrets, agentID, sshPorts, vrrpPeers, path, lookup)
}

func TestWriteCSMRuntimeConfig_FreshFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")

	cfg := &config.Config{}
	cfg.Provisioners.Mail.Spam = "rspamd"
	cfg.Provisioners.Security.CSMConfig = config.CSMConfig{
		AlertEmail:   "ops@example.com",
		InfraIPs:     []string{"10.0.0.0/8"},
		AutoResponse: true,
		WebUIPort:    9444,
		PanelBaseURL: "https://panel.example.com",
	}

	secrets := csmSecrets{WebUIAdminToken: "agent-admin-token", WebhookHMAC: "hook-secret", VerdictHMAC: "verdict-secret"}
	_, err := writeTestCSMRuntimeConfigTo(cfg, secrets, "11111111-1111-1111-1111-111111111111", nil, nil, path)
	require.NoError(t, err)
	got := readFileString(t, path)

	assert.NotContains(t, got, "/opt/csm/csm.yaml")
	assert.NotContains(t, got, "auth_token")
	assert.Contains(t, got, `to: ["ops@example.com"]`)
	assert.Contains(t, got, `from: "csm@`)
	assert.Contains(t, got, `listen: "127.0.0.1:9444"`, "the web UI is reachable only from the node")
	assert.Contains(t, got, "tokens:\n    - name: phpanel-agent\n      token: \"agent-admin-token\"\n      scope: admin\n")
	assert.NotContains(t, got, "phpanel-readonly")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm(), "the fragment carries an admin credential")
	assert.Contains(t, got, `url: "https://panel.example.com/api/csm/findings"`)
	assert.Contains(t, got, "hmac_secret_env: CSM_PHPANEL_HMAC")
	assert.NotContains(t, got, "per_finding", "CSM 4.3.0 removed the key and warns on every validate")
	assert.NotContains(t, got, "reputation:")
	assert.NotContains(t, got, "CSM_UPSTREAM_TOKEN")
	assert.Contains(t, got, `url: "https://panel.example.com/api/csm/agents/11111111-1111-1111-1111-111111111111/verdict"`)
	assert.Contains(t, got, "hmac_secret_env: CSM_VERDICT_HMAC")
	assert.Contains(t, got, "dry_run: false")
	assert.Contains(t, got, "block_ips: true")
	assert.Contains(t, got, "permblock: true")
	assert.Contains(t, got, `- "10.0.0.0/8"`)
	assert.Contains(t, got, `- "panel.example.com"`)
	assert.Contains(t, got, "web_server:\n  modsec_audit_logs:\n    - "+wafAuditLogPath+"\n",
		"the CSM drop-in must consume the same audit log the WAF writes")
	assert.Equal(t, 1, strings.Count(got, "modsec_audit_logs:"))
}

func TestWriteCSMRuntimeConfig_AutoResponseOffIsExplicitDryRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")
	cfg := &config.Config{}
	cfg.Provisioners.Security.CSMConfig = config.CSMConfig{AlertEmail: "ops@example.com"}
	secrets := csmSecrets{WebUIAdminToken: "tok"}

	_, err := writeTestCSMRuntimeConfigTo(cfg, secrets, "agent-123", nil, nil, path)
	require.NoError(t, err)
	got := readFileString(t, path)

	assert.Contains(t, got, "auto_response:")
	assert.Contains(t, got, "  enabled: false")
	assert.Contains(t, got, "  dry_run: true")
	assert.NotContains(t, got, "block_ips: true")
	assert.NotContains(t, got, "verdict_callback:")
}

func TestWriteCSMRuntimeConfig_FallbackEmailWritesRequiredFrom(t *testing.T) {
	path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")
	cfg := &config.Config{}

	_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{WebUIAdminToken: "tok"}, "agent-123", nil, nil, path)
	require.NoError(t, err)
	got := readFileString(t, path)

	assert.Contains(t, got, `to: ["root@`)
	assert.Contains(t, got, `from: "csm@`)
	assert.Contains(t, got, `smtp: "localhost:25"`)
}

func TestWriteCSMRuntimeConfig_PanelEndpointWithBracketedIPv6(t *testing.T) {
	path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")
	cfg := &config.Config{}
	cfg.Control.PanelEndpoint = "[::1]:9090"

	_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{WebUIAdminToken: "tok"}, "agent-123", nil, nil, path)
	require.NoError(t, err)
	got := readFileString(t, path)

	assert.Contains(t, got, `- "::1"`)
	assert.Contains(t, got, `url: "https://[::1]/api/csm/findings"`)

	var parsed struct {
		Firewall struct {
			TCPOut []int `yaml:"tcp_out"`
		} `yaml:"firewall"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(got), &parsed))
	assert.Equal(t, []int{9090}, parsed.Firewall.TCPOut,
		"a bracketed IPv6 control endpoint must still emit valid numeric YAML")
}

func TestWriteCSMRuntimeConfig_SkipsDefaultVerdictCallbackWithoutUUIDAgentID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")
	cfg := &config.Config{}
	cfg.Provisioners.Security.CSMConfig = config.CSMConfig{
		PanelBaseURL: "https://panel.example.com",
		AutoResponse: true,
		InfraIPs:     []string{"203.0.113.7"},
	}

	_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{WebUIAdminToken: "tok"}, "node1.example.com", nil, nil, path)
	require.NoError(t, err)
	got := readFileString(t, path)
	assert.Contains(t, got, "auto_response:\n  enabled: true", "exercise the callback decision with live response enabled")
	assert.NotContains(t, got, "verdict_callback:")
}

// The panel-supplied web UI token and upstream threat-intel settings are
// deprecated. Existing agent.yaml files may still carry them; the agent
// ignores them rather than rendering a token or stanza CSM no longer uses.
func TestWriteCSMRuntimeConfig_IgnoresDeprecatedSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")
	cfg := &config.Config{}
	cfg.Provisioners.Mail.Spam = "rspamd"
	cfg.Provisioners.Security.CSMConfig = config.CSMConfig{
		PanelBaseURL:  "https://panel.example.com",
		WebUIToken:    "panel-supplied-token",
		UpstreamURL:   "https://ti.example.com/api/csm/ti",
		UpstreamToken: "panel-upstream-token",
	}

	_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{WebUIAdminToken: "agent-admin-token"}, "agent-123", nil, nil, path)
	require.NoError(t, err)
	got := readFileString(t, path)

	assert.NotContains(t, got, "panel-supplied-token")
	assert.NotContains(t, got, "ti.example.com")
	assert.NotContains(t, got, "/api/csm/ti")
	assert.NotContains(t, got, "panel-upstream-token")
	assert.NotContains(t, got, "reputation:")
	assert.Equal(t, 1, strings.Count(got, "token:"), "only the agent-local admin token is rendered")
}

func TestWriteCSMRuntimeEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.env")
	secrets := csmSecrets{WebhookHMAC: "hook", VerdictHMAC: "verdict"}

	_, err := writeCSMRuntimeEnvTo(secrets, path)
	require.NoError(t, err)
	got := readFileString(t, path)

	assert.Equal(t, "CSM_PHPANEL_HMAC=hook\nCSM_VERDICT_HMAC=verdict\n", got)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestCSMRuntimeEnvVars(t *testing.T) {
	got := csmRuntimeEnvVars(csmSecrets{WebUIAdminToken: "admin", WebhookHMAC: "hook", VerdictHMAC: "verdict"})
	assert.Equal(t, []string{
		"CSM_PHPANEL_HMAC=hook",
		"CSM_VERDICT_HMAC=verdict",
	}, got, "the admin token lives in the root-only fragment, never in a process environment")
}

func TestWriteCSMSystemdDropIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "10-phpanel.conf")

	_, err := writeCSMSystemdDropInTo(path)
	require.NoError(t, err)
	got := readFileString(t, path)

	assert.Equal(t, "[Service]\nEnvironmentFile=-/etc/csm/runtime.env\n", got)
}

func TestInstallCSMProfileDropInCopiesProfile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "phpanel-agent.yaml")
	dst := filepath.Join(dir, "conf.d", "00-phpanel.yaml")
	require.NoError(t, os.WriteFile(src, []byte("account_roots:\n  - /var/www/*\n"), 0644))

	changed, err := installCSMProfileDropInFromTo(src, dst)
	require.NoError(t, err)
	assert.True(t, changed, "first install should mark drop-in as changed")
	got := readFileString(t, dst)

	assert.Equal(t, "account_roots:\n  - /var/www/*\n", got)

	require.NoError(t, completeCSMWrites(dst))
	changed, err = installCSMProfileDropInFromTo(src, dst)
	require.NoError(t, err)
	assert.False(t, changed, "second install with identical content should be a no-op")
}

func TestLoadOrCreateCSMSecretUsesConfiguredValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")

	got, err := loadOrCreateCSMSecret(path, "configured-secret")
	require.NoError(t, err)

	assert.Equal(t, "configured-secret", got)
	_, err = os.Stat(path)
	assert.True(t, os.IsNotExist(err))
}

func TestLoadOrCreateCSMSecretGeneratesOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm", "webui-admin-token")

	first, err := loadOrCreateCSMSecret(path, "")
	require.NoError(t, err)
	assert.Len(t, first, 64)

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	dirInfo, err := os.Stat(filepath.Dir(path))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0700), dirInfo.Mode().Perm())

	second, err := loadOrCreateCSMSecret(path, "")
	require.NoError(t, err)
	assert.Equal(t, first, second, "a generated secret is reused, not rotated on every bootstrap")
}

func TestCSMPanelBaseURLRejectsRelativeURL(t *testing.T) {
	cfg := &config.Config{}
	cfg.Provisioners.Security.CSMConfig.PanelBaseURL = "panel.example.com"

	_, err := csmPanelBaseURL(cfg)
	require.Error(t, err)
}

func TestCSMCommandPathUsesPackagedBinary(t *testing.T) {
	assert.Equal(t, "/opt/csm/csm", csmBinaryPath)
}

func TestCSMYumRepoBodyAlmaLinux10(t *testing.T) {
	body, err := csmYumRepoBody("almalinux-10")
	require.NoError(t, err)
	got := string(body)

	assert.Contains(t, got, "[csm]")
	assert.Contains(t, got, "baseurl=https://mirrors.pidginhost.com/csm/rpm/el10/$basearch")
	assert.Contains(t, got, "gpgcheck=1")
	assert.Contains(t, got, "gpgkey=https://mirrors.pidginhost.com/csm/csm-signing.gpg")
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(body)
}

// CSM's firewall profile is built for a cPanel host: its default egress
// allowlist has no entry for the panel's control-channel port. Enabling
// the firewall therefore severed the agent's own uplink -- the outbound
// chain is policy drop ending in "reject with tcp reset", which the
// agent reports as "connection refused" on every heartbeat and event
// drain. The generated fragment has to declare the port it needs.
func TestWriteCSMRuntimeConfig_AllowsControlChannelEgress(t *testing.T) {
	path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")

	cfg := &config.Config{}
	cfg.Control.PanelEndpoint = "panel.example.com:9090"
	cfg.Provisioners.Security.CSMConfig = config.CSMConfig{
		AlertEmail:   "ops@example.com",
		PanelBaseURL: "https://panel.example.com",
	}

	_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{WebUIAdminToken: "t"}, "11111111-1111-1111-1111-111111111111", nil, nil, path)
	require.NoError(t, err)

	got := readFileString(t, path)
	assert.Contains(t, got, "firewall:\n  tcp_out:\n    - 9090\n",
		"the agent must keep its uplink open when an operator turns CSM's firewall on")
}

func TestWriteCSMRuntimeConfig_OmitsEgressWithoutAControlPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")

	cfg := &config.Config{}
	cfg.Provisioners.Security.CSMConfig = config.CSMConfig{
		AlertEmail:   "ops@example.com",
		PanelBaseURL: "https://panel.example.com",
	}

	_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{WebUIAdminToken: "t"}, "11111111-1111-1111-1111-111111111111", nil, nil, path)
	require.NoError(t, err)

	assert.NotContains(t, readFileString(t, path), "tcp_out:",
		"an agent with no control endpoint has no port to declare")
}

// CSM's default inbound allowlist is cPanel's and has no entry for the
// agent's DAV listener, so enabling the firewall cut off CalDAV/CardDAV
// clients and a remote webmail host. tcp6_in falls back to tcp_in in CSM.
func TestWriteCSMRuntimeConfig_AllowsDAVIngress(t *testing.T) {
	for _, tc := range []struct {
		name     string
		enabled  bool
		listen   string
		endpoint string
		wantIn   []int
		wantOut  []int
	}{
		{name: "dav on", enabled: true, listen: ":8843", endpoint: "panel.example.com:9090", wantIn: []int{8843}, wantOut: []int{9090}},
		{name: "dav on ipv6 listen", enabled: true, listen: "[::]:8843", endpoint: "panel.example.com:9090", wantIn: []int{8843}, wantOut: []int{9090}},
		{name: "dav on without control endpoint", enabled: true, listen: "0.0.0.0:8443", wantIn: []int{8443}},
		{name: "dav off", listen: ":8843", endpoint: "panel.example.com:9090", wantOut: []int{9090}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")
			cfg := &config.Config{}
			cfg.Control.PanelEndpoint = tc.endpoint
			cfg.DAV.Enabled = tc.enabled
			cfg.DAV.Listen = tc.listen
			cfg.Provisioners.Security.CSMConfig = config.CSMConfig{PanelBaseURL: "https://panel.example.com"}

			_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{WebUIAdminToken: "t"}, "11111111-1111-1111-1111-111111111111", nil, nil, path)
			require.NoError(t, err)

			got := readFileString(t, path)
			var parsed struct {
				Firewall map[string][]int `yaml:"firewall"`
			}
			require.NoError(t, yaml.Unmarshal([]byte(got), &parsed), got)
			assert.Equal(t, tc.wantIn, parsed.Firewall["tcp_in"])
			assert.Equal(t, tc.wantOut, parsed.Firewall["tcp_out"])
			assert.NotContains(t, got, "tcp6_in:")
		})
	}
}

// account_roots bounds what CSM scans and also where it may remediate or
// restore quarantined files, so it names only the document root tree,
// never the whole home with its mail and private files.
func TestWriteCSMRuntimeConfig_AccountRoots(t *testing.T) {
	for _, tc := range []struct {
		name     string
		homeBase string
		want     []string
	}{
		{name: "default home base", homeBase: "/home", want: []string{"/home/*/public_html"}},
		{name: "custom home base is cleaned", homeBase: "/srv/tenants/", want: []string{"/srv/tenants/*/public_html"}},
		{name: "unset home base", homeBase: ""},
		{name: "relative home base", homeBase: "home"},
		{name: "root home base", homeBase: "/"},
		{name: "glob in home base", homeBase: "/home*"},
		{name: "control character", homeBase: "/home\n/x"},
		{name: "backslash", homeBase: `/home\x`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")
			cfg := &config.Config{}
			cfg.Tenants.HomeBase = tc.homeBase

			_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{WebUIAdminToken: "t"}, "agent-123", nil, nil, path)
			require.NoError(t, err)

			got := readFileString(t, path)
			var parsed struct {
				AccountRoots []string `yaml:"account_roots"`
			}
			require.NoError(t, yaml.Unmarshal([]byte(got), &parsed), got)
			assert.Equal(t, tc.want, parsed.AccountRoots)
			if tc.want == nil {
				assert.NotContains(t, got, "account_roots:")
			}
		})
	}
}

func TestControlEndpointPort(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		want     string
	}{
		{name: "hostname", endpoint: "panel.example.com:8443", want: "8443"},
		{name: "bracketed IPv6", endpoint: "[2001:db8::1]:9090", want: "9090"},
		{name: "leading zeros are canonicalized", endpoint: "panel.example.com:09090", want: "9090"},
		{name: "unset"},
		{name: "missing port", endpoint: "panel.example.com"},
		{name: "named port", endpoint: "panel.example.com:https"},
		{name: "zero", endpoint: "panel.example.com:0"},
		{name: "negative", endpoint: "panel.example.com:-1"},
		{name: "above maximum", endpoint: "panel.example.com:65536"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, endpointPort(tt.endpoint))
		})
	}
}

func TestReconcileCSMServiceCommands(t *testing.T) {
	secrets := csmSecrets{WebhookHMAC: "hook", VerdictHMAC: "verdict"}
	tests := []struct {
		name    string
		changes csmChanges
		want    []string
	}{
		{
			name: "managed profile changed",
			changes: csmChanges{
				profileDropIn: true,
			},
			want: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				csmBinaryPath + " rehash",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
		},
		{
			name: "managed runtime fragment changed",
			changes: csmChanges{
				runtimeConfig: true,
			},
			want: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				csmBinaryPath + " rehash",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
		},
		{
			name: "runtime environment only",
			changes: csmChanges{
				runtimeEnv: true,
			},
			want: []string{
				csmBinaryPath + " validate",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
		},
		{
			name: "systemd drop-in only",
			changes: csmChanges{
				systemdDropIn: true,
			},
			want: []string{
				"systemctl daemon-reload",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
			},
		},
		{
			name: "no writes changed",
			want: []string{
				"systemctl enable --now csm.service",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []csmCommandCall
			run := func(_ context.Context, argv, extraEnv []string) ([]byte, error) {
				calls = append(calls, csmCommandCall{
					argv:     append([]string(nil), argv...),
					extraEnv: append([]string(nil), extraEnv...),
				})
				return nil, nil
			}

			err := reconcileCSMService(context.Background(), tt.changes, secrets, run)
			require.NoError(t, err)
			assert.Equal(t, tt.want, csmCommandNames(calls))
			for _, call := range calls {
				if call.argv[0] == csmBinaryPath {
					assert.Equal(t, csmRuntimeEnvVars(secrets), call.extraEnv)
				} else {
					assert.Empty(t, call.extraEnv)
				}
			}
		})
	}
}

func TestReconcileCSMServiceFailureHandling(t *testing.T) {
	tests := []struct {
		name        string
		fail        map[string]error
		wantErr     string
		wantCalls   []string
		wantRunning bool
	}{
		{
			name: "invalid config is not blessed or restarted",
			fail: map[string]error{
				csmBinaryPath + " validate": errors.New("invalid webhook URL"),
			},
			wantErr: "validate generated config",
			wantCalls: []string{
				csmBinaryPath + " validate",
			},
		},
		{
			name:    "failed full rehash stops service actions",
			fail:    map[string]error{csmBinaryPath + " rehash": errors.New("cannot update hash")},
			wantErr: "rehash failed, not restarting: cannot update hash",
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				csmBinaryPath + " rehash",
			},
		},
		{
			name: "baseline remains best effort",
			fail: map[string]error{
				csmBinaryPath + " baseline": errors.New("daemon not running yet"),
			},
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				csmBinaryPath + " rehash",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
			wantRunning: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []csmCommandCall
			running := false
			run := func(_ context.Context, argv, extraEnv []string) ([]byte, error) {
				calls = append(calls, csmCommandCall{
					argv:     append([]string(nil), argv...),
					extraEnv: append([]string(nil), extraEnv...),
				})
				name := strings.Join(argv, " ")
				err := tt.fail[name]
				if name == "systemctl restart csm.service" && err == nil {
					running = true
				}
				return []byte(errString(err)), err
			}

			err := reconcileCSMService(context.Background(), csmChanges{runtimeConfig: true}, csmSecrets{}, run)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
			assert.Equal(t, tt.wantCalls, csmCommandNames(calls))
			assert.Equal(t, tt.wantRunning, running)
		})
	}
}

type csmCommandCall struct {
	argv     []string
	extraEnv []string
}

func csmCommandNames(calls []csmCommandCall) []string {
	names := make([]string, 0, len(calls))
	for _, call := range calls {
		names = append(names, strings.Join(call.argv, " "))
	}
	return names
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// auto_response is the single switch for blocking. Without the firewall no
// CSM block is enforced, so it turns the firewall on; either way the
// fragment declares every port the node needs, so an operator who enables
// the firewall by hand does not cut the node off.
func TestWriteCSMRuntimeConfig_FirewallModes(t *testing.T) {
	clusterPorts := []int{2379, 2380, 5000, 5001, 5432, 8008}
	for _, tc := range []struct {
		name         string
		autoResponse bool
		member       bool
		wantEnabled  bool
		wantIn       []int
		wantOut      []int
		peers        []string
		// Set only when the member's firewall is scoped to its peers.
		wantPeerInfra []string
		wantOutAllow  []outAllow
	}{
		{
			name: "auto response enables the firewall", autoResponse: true, wantEnabled: true,
			wantIn: []int{22, 2222, 8843}, wantOut: []int{9090},
		},
		{
			name:   "visibility mode declares ports only",
			wantIn: []int{22, 2222, 8843}, wantOut: []int{9090},
		},
		{
			name: "database cluster member keeps the firewall off", autoResponse: true, member: true,
			wantIn:  append([]int{22, 2222, 8843}, clusterPorts...),
			wantOut: append([]int{9090}, clusterPorts...),
		},
		{
			name: "database cluster member in visibility mode", member: true,
			wantIn:  append([]int{22, 2222, 8843}, clusterPorts...),
			wantOut: append([]int{9090}, clusterPorts...),
		},
		{
			name: "visibility mode preserves peer access", member: true, peers: []string{"192.0.2.11"},
			wantIn: []int{22, 2222, 8843, 5000, 5001}, wantOut: []int{9090},
			wantPeerInfra: []string{"192.0.2.11"},
			wantOutAllow: []outAllow{
				{"192.0.2.11", 2379, 2380}, {"192.0.2.11", 5432, 5432}, {"192.0.2.11", 8008, 8008},
			},
		},
		{
			name: "member with VRRP peers enables the firewall", autoResponse: true, member: true,
			peers: []string{"192.0.2.11", "2001:db8::11"}, wantEnabled: true,
			wantIn: []int{22, 2222, 8843, 5000, 5001}, wantOut: []int{9090},
			wantPeerInfra: []string{"192.0.2.11", "2001:db8::11"},
			wantOutAllow: []outAllow{
				{"192.0.2.11", 2379, 2380}, {"192.0.2.11", 5432, 5432}, {"192.0.2.11", 8008, 8008},
				{"2001:db8::11", 2379, 2380}, {"2001:db8::11", 5432, 5432}, {"2001:db8::11", 8008, 8008},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")
			cfg := &config.Config{}
			cfg.Control.PanelEndpoint = "panel.example.com:9090"
			cfg.DAV.Enabled = true
			cfg.DAV.Listen = ":8843"
			if tc.member {
				cfg.DBCluster.Role = "member"
			}
			cfg.Provisioners.Security.CSMConfig = config.CSMConfig{
				PanelBaseURL: "https://panel.example.com",
				AutoResponse: tc.autoResponse,
				InfraIPs:     []string{"203.0.113.7"},
			}

			_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{WebUIAdminToken: "t"}, "agent-123", []int{22, 2222}, tc.peers, path)
			require.NoError(t, err)

			got := readFileString(t, path)
			var parsed struct {
				Firewall struct {
					Enabled        *bool      `yaml:"enabled"`
					TCPIn          []int      `yaml:"tcp_in"`
					TCPOut         []int      `yaml:"tcp_out"`
					RequiredTCPOut []int      `yaml:"required_tcp_out"`
					InfraIPs       []string   `yaml:"infra_ips"`
					TCPOutAllow    []outAllow `yaml:"tcp_out_allow"`
					ProtocolAllow  []struct {
						Protocol string   `yaml:"protocol"`
						Peers    []string `yaml:"peers"`
					} `yaml:"protocol_allow"`
				} `yaml:"firewall"`
				InfraIPs []string `yaml:"infra_ips"`
			}
			require.NoError(t, yaml.Unmarshal([]byte(got), &parsed), got)
			if tc.wantEnabled {
				require.NotNil(t, parsed.Firewall.Enabled)
				assert.True(t, *parsed.Firewall.Enabled)
			} else {
				assert.Nil(t, parsed.Firewall.Enabled,
					"the agent never renders enabled: false, which would override an operator who turned the firewall on")
			}
			assert.Equal(t, tc.wantIn, parsed.Firewall.TCPIn)
			assert.Equal(t, tc.wantOut, parsed.Firewall.TCPOut)
			assert.Equal(t, tc.wantOut, parsed.Firewall.RequiredTCPOut,
				"csm doctor flags a policy that drops a required service")
			assert.Equal(t, []string{"203.0.113.7", "panel.example.com"}, parsed.InfraIPs,
				"top-level infra_ips feeds both the firewall and alert suppression")
			assert.NotContains(t, got, "tcp6_in:", "CSM applies tcp_in to IPv6 when tcp6_in is empty")
			assert.Equal(t, tc.wantPeerInfra, parsed.Firewall.InfraIPs,
				"peers reach the cluster ports through firewall.infra_ips, which does not suppress their alerts")
			assert.Equal(t, tc.wantOutAllow, parsed.Firewall.TCPOutAllow)
			if tc.wantPeerInfra == nil {
				assert.Empty(t, parsed.Firewall.ProtocolAllow, "protocol_allow is never rendered without peers")
			} else {
				require.Len(t, parsed.Firewall.ProtocolAllow, 1)
				assert.Equal(t, "vrrp", parsed.Firewall.ProtocolAllow[0].Protocol)
				assert.Equal(t, tc.wantPeerInfra, parsed.Firewall.ProtocolAllow[0].Peers)
			}
		})
	}
}

type outAllow struct {
	Dst       string `yaml:"dst"`
	PortStart int    `yaml:"port_start"`
	PortEnd   int    `yaml:"port_end"`
}

// A member enables CSM's firewall only when CSM can pass keepalived's VRRP
// between the members and the agent knows every other member's address.
func TestCSMVRRPPeers(t *testing.T) {
	const etcdConf = "name: m1\n" +
		"initial-cluster: m1=https://10.0.0.1:2380,m2=https://10.0.0.2:2380,m3=https://[2001:db8::3]:2380\n" +
		"initial-advertise-peer-urls: https://10.0.0.1:2380\n"
	capable := "confd.rehash.fragment.v1\n" + csmProtocolAllowCapability + "\n"
	for _, tc := range []struct {
		name         string
		member       bool
		autoResponse bool
		caps         string
		capsErr      error
		etcdConfig   string
		want         []string
		wantProbe    bool
	}{
		{
			name: "capability with known peers", member: true, autoResponse: true, caps: capable, etcdConfig: etcdConf,
			want: []string{"10.0.0.2", "2001:db8::3"}, wantProbe: true,
		},
		{
			name: "capability without peers", member: true, autoResponse: true, caps: capable, wantProbe: true,
		},
		{
			name: "capability absent", member: true, autoResponse: true, caps: "confd.rehash.fragment.v1\n", etcdConfig: etcdConf,
			wantProbe: true,
		},
		{
			name: "capabilities command missing", member: true, autoResponse: true, caps: capable, capsErr: exitStatus(1),
			etcdConfig: etcdConf, wantProbe: true,
		},
		{
			name: "peer named by host", member: true, autoResponse: true, caps: capable, wantProbe: true,
			etcdConfig: "name: m1\ninitial-cluster: m1=https://10.0.0.1:2380,m2=https://db2.example.com:2380\n" +
				"initial-advertise-peer-urls: https://10.0.0.1:2380\n",
		},
		{
			name: "auto_response off on a member", member: true, caps: capable, etcdConfig: etcdConf,
			want: []string{"10.0.0.2", "2001:db8::3"}, wantProbe: true,
		},
		{name: "not a member", autoResponse: true, caps: capable, etcdConfig: etcdConf},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.etcdConfig != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "etcd.conf.yml"), []byte(tc.etcdConfig), 0600))
			}
			cfg := &config.Config{}
			if tc.member {
				cfg.DBCluster.Role = "member"
			}
			cfg.Provisioners.Security.CSMConfig.AutoResponse = tc.autoResponse
			probed := false
			run := func(_ context.Context, argv, _ []string) ([]byte, error) {
				assert.Equal(t, []string{csmBinaryPath, "capabilities"}, argv)
				probed = true
				return []byte(tc.caps), tc.capsErr
			}

			assert.Equal(t, tc.want, csmVRRPPeers(context.Background(), cfg, run, dir))
			assert.Equal(t, tc.wantProbe, probed)
		})
	}
}

func TestSSHDPorts(t *testing.T) {
	write := func(t *testing.T, path, body string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
		require.NoError(t, os.WriteFile(path, []byte(body), 0600))
	}
	probe := func(out string, err error) CSMCommandRunner {
		return func(_ context.Context, argv, _ []string) ([]byte, error) {
			assert.Equal(t, []string{"sshd", "-T"}, argv)
			return []byte(out), err
		}
	}
	failed := probe("Missing privilege separation directory: /run/sshd\n", errors.New("exit status 255"))

	for _, tc := range []struct {
		name   string
		run    CSMCommandRunner
		config map[string]string
		want   []int
	}{
		{
			name: "effective config from sshd",
			run:  probe("port 2222\nport 22\naddressfamily any\nlistenaddress [::]:2222\nlistenaddress 0.0.0.0:2222\nlistenaddress 192.0.2.1:2200\n", nil),
			want: []int{22, 2200, 2222},
		},
		{
			name: "sshd output without ports falls back to the config",
			run:  probe("garbage\n", nil),
			config: map[string]string{
				"sshd_config": "Port 2022\n",
			},
			want: []int{2022},
		},
		{
			name: "config with include drop-ins",
			run:  failed,
			config: map[string]string{
				"sshd_config":                "# comment\nInclude sshd_config.d/*.conf\nPort 22\n",
				"sshd_config.d/10-alt.conf":  "Port=2200\n",
				"sshd_config.d/20-addr.conf": "ListenAddress 192.0.2.1:2201\nListenAddress 192.0.2.2\n",
				"sshd_config.d/30-loop.conf": "Include sshd_config\n",
			},
			want: []int{22, 2200, 2201},
		},
		{
			name:   "config without a port uses the default",
			run:    failed,
			config: map[string]string{"sshd_config": "PermitRootLogin no\n"},
			want:   []int{22},
		},
		{
			name: "unreadable config still keeps SSH reachable",
			run:  failed,
			want: []int{22},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range tc.config {
				write(t, filepath.Join(dir, name), body)
			}
			assert.Equal(t, tc.want, sshdPorts(context.Background(), tc.run, filepath.Join(dir, "sshd_config")))
		})
	}
}

// exitStatus is a command failure with an exit code, as *exec.ExitError
// reports it.
type exitStatus int

func (e exitStatus) Error() string { return "exit status " + strconv.Itoa(int(e)) }
func (e exitStatus) ExitCode() int { return int(e) }

type csmCommandResult struct {
	out string
	err error
}

// CSM with confd.rehash.fragment.v1 re-signs only the fragments the agent
// changed. Its exit code says whether anything else in conf.d, the main
// config or the binary changed too, which the agent must not bless.
func TestReconcileCSMServiceFragmentRehash(t *testing.T) {
	const capable = "confd.dropins.v1\nconfd.rehash.fragment.v1\n"
	runtimeFragment := csmBinaryPath + " rehash --fragment 10-phpanel-runtime.yaml"
	tests := []struct {
		name      string
		changes   csmChanges
		results   map[string]csmCommandResult
		wantErr   string
		wantCalls []string
	}{
		{
			name:    "without the capability the whole directory is re-signed",
			changes: csmChanges{runtimeConfig: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: "confd.dropins.v1\n"},
			},
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				csmBinaryPath + " rehash",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
		},
		{
			name:    "CSM without the capabilities command",
			changes: csmChanges{runtimeConfig: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: "unknown command: capabilities\n", err: exitStatus(1)},
			},
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				csmBinaryPath + " rehash",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
		},
		{
			name:    "failed capability probe cannot advertise fragment support",
			changes: csmChanges{runtimeConfig: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: capable, err: exitStatus(1)},
			},
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				csmBinaryPath + " rehash",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
		},
		{
			name:    "changed fragment is re-signed alone",
			changes: csmChanges{runtimeConfig: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: capable},
			},
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				runtimeFragment,
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
		},
		{
			name:    "both agent fragments",
			changes: csmChanges{profileDropIn: true, runtimeConfig: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: capable},
			},
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				csmBinaryPath + " rehash --fragment 00-phpanel.yaml --fragment 10-phpanel-runtime.yaml",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
		},
		{
			name:    "no per-fragment baseline yet falls back to the whole directory",
			changes: csmChanges{runtimeConfig: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: capable},
				runtimeFragment:                 {out: "no per-fragment baseline\n", err: exitStatus(5)},
			},
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				runtimeFragment,
				csmBinaryPath + " rehash",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
		},
		{
			name:    "fallback whole-directory rehash failure stops the restart",
			wantErr: "rehash failed, not restarting",
			changes: csmChanges{runtimeConfig: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: capable},
				runtimeFragment:                 {err: exitStatus(5)},
				csmBinaryPath + " rehash":       {out: "cannot sign", err: exitStatus(1)},
			},
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				runtimeFragment,
				csmBinaryPath + " rehash",
			},
		},
		{
			name:    "other changes in conf.d are not blessed and CSM is not restarted",
			changes: csmChanges{runtimeConfig: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: capable},
				runtimeFragment:                 {out: "conf.d/99-unknown.yaml changed since the last rehash\n", err: exitStatus(4)},
			},
			wantErr: "conf.d/99-unknown.yaml changed since the last rehash",
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				runtimeFragment,
			},
		},
		{
			name:    "any other fragment rehash failure stops before restart",
			changes: csmChanges{runtimeConfig: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: capable},
				runtimeFragment:                 {out: "cannot write hash", err: exitStatus(1)},
			},
			wantErr: "cannot write hash",
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				runtimeFragment,
			},
		},
		{
			name:    "fragment rehash that cannot run stops before restart",
			changes: csmChanges{runtimeConfig: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: capable},
				runtimeFragment:                 {err: errors.New("context deadline exceeded")},
			},
			wantErr: "context deadline exceeded",
			wantCalls: []string{
				csmBinaryPath + " validate",
				csmBinaryPath + " capabilities",
				runtimeFragment,
			},
		},
		{
			name:    "environment-only change never probes or re-signs",
			changes: csmChanges{runtimeEnv: true},
			results: map[string]csmCommandResult{
				csmBinaryPath + " capabilities": {out: capable},
			},
			wantCalls: []string{
				csmBinaryPath + " validate",
				"systemctl enable csm.service",
				"systemctl restart csm.service",
				csmBinaryPath + " baseline",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []csmCommandCall
			run := func(_ context.Context, argv, extraEnv []string) ([]byte, error) {
				calls = append(calls, csmCommandCall{argv: append([]string(nil), argv...), extraEnv: extraEnv})
				r := tt.results[strings.Join(argv, " ")]
				return []byte(r.out), r.err
			}

			err := reconcileCSMService(context.Background(), tt.changes, csmSecrets{}, run)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
			assert.Equal(t, tt.wantCalls, csmCommandNames(calls))
		})
	}
}

// The production runner's failures carry the exit code the fragment rehash
// branches on.
func TestCSMExitCodeFromRunner(t *testing.T) {
	out, err := runCSMCommand(context.Background(), []string{"/bin/sh", "-c", "echo changed >&2; exit 4"}, nil)
	require.Error(t, err)
	assert.Equal(t, csmRehashOtherChanges, csmExitCode(err))
	assert.Equal(t, "changed", strings.TrimSpace(string(out)), "stderr reaches the error message")
	assert.Equal(t, -1, csmExitCode(errors.New("not started")))
}

// CSM prints one "confd: ... overrides" line per override before the reason it
// refuses to re-sign, so a long override list must not push the reason out of
// the error the operator sees.
func TestCSMRefusalKeepsReasonAfterLongOverrideList(t *testing.T) {
	var out strings.Builder
	for i := 0; out.Len() <= 3*maxCSMOutputInError; i++ {
		fmt.Fprintf(&out, "confd: /etc/csm/conf.d/50-test.yaml overrides thresholds.check_%d: \"5\" -> \"6\"\n", i)
	}
	const reason = "Refusing to re-sign: changed besides the named fragments: fragment 50-test.yaml (added)\n" +
		"Review these changes, then run `csm rehash` to sign everything."
	out.WriteString(reason + "\n")

	run := func(_ context.Context, argv, _ []string) ([]byte, error) {
		switch strings.Join(argv, " ") {
		case csmBinaryPath + " capabilities":
			return []byte(csmFragmentRehashCapability), nil
		case csmBinaryPath + " rehash --fragment 10-phpanel-runtime.yaml":
			return []byte(out.String()), exitStatus(csmRehashOtherChanges)
		}
		return nil, nil
	}
	err := reconcileCSMService(context.Background(), csmChanges{runtimeConfig: true}, csmSecrets{}, run)
	require.Error(t, err)
	assert.Contains(t, err.Error(), reason)
	assert.Contains(t, err.Error(), "(earlier output omitted)")
	assert.NotContains(t, err.Error(), "check_0:", "the head of the override list is dropped")
	assert.Less(t, len(err.Error()), maxCSMOutputInError+512)
}

func TestCSMOutputForError(t *testing.T) {
	assert.Equal(t, "(no output)", csmOutputForError([]byte(" \n")))
	assert.Equal(t, "short", csmOutputForError([]byte("short\n")))

	// The cut never splits a multi-byte character.
	long := strings.Repeat("é", maxCSMOutputInError)
	got := csmOutputForError([]byte(long))
	assert.True(t, utf8.ValidString(got))
	assert.True(t, strings.HasPrefix(got, "(earlier output omitted) "))
	assert.LessOrEqual(t, len(strings.TrimPrefix(got, "(earlier output omitted) ")), maxCSMOutputInError)
}

// csm baseline is a request to the running daemon and records the config the
// daemon loaded, so it follows the start or restart. A stopped CSM, as on a
// first install, starts once on the new config instead of starting and then
// restarting.
func TestReconcileCSMServiceStartsBeforeBaseline(t *testing.T) {
	firstInstall := csmChanges{profileDropIn: true, runtimeEnv: true, systemdDropIn: true, runtimeConfig: true}
	for _, tc := range []struct {
		name          string
		active        bool
		changes       csmChanges
		wantStarts    int
		wantStops     int
		wantBaselines int
	}{
		{name: "first install", changes: firstInstall, wantStarts: 1, wantBaselines: 1},
		{name: "update of a running daemon", active: true, changes: csmChanges{runtimeConfig: true}, wantStarts: 1, wantStops: 1, wantBaselines: 1},
		{name: "stopped daemon with unchanged config", wantStarts: 1},
		{name: "running daemon with unchanged config", active: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active := tc.active
			starts, stops, baselines := 0, 0, 0
			run := func(ctx context.Context, argv, _ []string) ([]byte, error) {
				switch strings.Join(argv, " ") {
				case "systemctl enable --now csm.service":
					if !active {
						starts++
						active = true
					}
				case "systemctl restart csm.service":
					if active {
						stops++
					}
					starts++
					active = true
				case csmBinaryPath + " baseline":
					if !active {
						return []byte("csm: daemon not running (start with: systemctl start csm)\n"), exitStatus(2)
					}
					_, bounded := ctx.Deadline()
					assert.True(t, bounded, "a baseline scan must not hold host bootstrap indefinitely")
					baselines++
				}
				return nil, nil
			}

			require.NoError(t, reconcileCSMService(context.Background(), tc.changes, csmSecrets{}, run))
			assert.True(t, active)
			assert.Equal(t, tc.wantStarts, starts, "starts")
			assert.Equal(t, tc.wantStops, stops, "stops")
			assert.Equal(t, tc.wantBaselines, baselines, "baselines against a running daemon")
		})
	}
}

// The phpanel profile reads reputation from rspamd's controller, but the
// agent installs rspamd only when mail.spam is rspamd. Elsewhere the
// fragment turns the source off instead of letting every lookup fail.
func TestWriteCSMRuntimeConfig_RspamdReputationFollowsSpamEngine(t *testing.T) {
	for _, tc := range []struct {
		spam string
		off  bool
	}{{"rspamd", false}, {" RSPAMD ", false}, {"", true}, {"spamassassin", true}} {
		t.Run(tc.spam, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")
			cfg := &config.Config{}
			cfg.Provisioners.Mail.Spam = tc.spam
			cfg.Provisioners.Security.CSMConfig = config.CSMConfig{PanelBaseURL: "https://panel.example.com"}
			_, err := writeTestCSMRuntimeConfigTo(cfg, csmSecrets{WebUIAdminToken: "agent-admin-token"}, "agent-123", nil, nil, path)
			require.NoError(t, err)

			var doc struct {
				Reputation map[string]map[string]any `yaml:"reputation"`
			}
			require.NoError(t, yaml.Unmarshal([]byte(readFileString(t, path)), &doc))
			if !tc.off {
				assert.Empty(t, doc.Reputation, "the profile's rspamd source stays on")
				return
			}
			assert.Equal(t, map[string]map[string]any{"rspamd": {"enabled": false}}, doc.Reputation,
				"only the rspamd source is turned off; upstream stays the profile's")
		})
	}
}
