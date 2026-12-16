package nginx

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// liveNginxCheck runs `nginx -t` from PHPANEL_TEST_NGINX over vhosts inside
// an http block holding the agent's own http-level snippets and one rate
// limit zone per tenant, the way the host's nginx.conf includes them. It
// skips the test when the variable is unset. The returned error carries
// nginx's own message.
func liveNginxCheck(t *testing.T, tenants []*provisioner.TenantInfo, vhosts ...string) error {
	t.Helper()
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	if nginxBin == "" {
		t.Skip("set PHPANEL_TEST_NGINX to an nginx binary to run nginx -t over rendered vhosts")
	}
	dir := t.TempDir()
	var http strings.Builder
	http.WriteString(sharedTemplate)
	http.WriteString(ServerNamesHashConfig)
	for _, tenant := range tenants {
		require.NoError(t, tenantZoneTmpl.Execute(&http, tenant))
	}
	for _, name := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		fmt.Fprintf(&http, "%s_temp_path %s;\n", name, filepath.Join(dir, name))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "fastcgi_params"), nil, 0o644))
	// A node serves many vhosts per address. nginx builds the server name
	// hash only then, so a lone vhost would hide a name the hash cannot hold.
	http.WriteString("server {\n    listen 80 default_server;\n    server_name _;\n    return 444;\n}\n")
	conf := fmt.Sprintf("pid %s;\nerror_log stderr;\nevents {}\nhttp {\nlog_format phpanel_usage '$msec|$bytes_sent';\n%s\n%s\n}\n",
		filepath.Join(dir, "nginx.pid"), http.String(), strings.Join(vhosts, "\n"))
	confPath := filepath.Join(dir, "nginx.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(conf), 0o644))
	var out bytes.Buffer
	cmd := exec.CommandContext(t.Context(), nginxBin, "-t", "-q", "-e", "stderr", "-p", dir+"/", "-c", confPath) // #nosec G204 -- test-only binary from the operator's environment
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nginx -t: %w: %s", err, out.String())
	}
	return nil
}

// liveTenant is a static-site tenant whose logs go to a temporary domlogs
// tree, so nginx -t can open them.
func liveTenant(t *testing.T, username string) (*provisioner.TenantInfo, string) {
	t.Helper()
	domlogsDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(domlogsDir, username), 0o755))
	return &provisioner.TenantInfo{
		Username: username,
		HomeDir:  "/home/" + username,
		Runtime:  provisioner.RuntimeInfo{Runtime: "static"},
	}, domlogsDir
}

// TestRenderedSiteControlsPassLiveNginx renders vhosts for the tenant inputs
// that once produced a config nginx rejects, and checks each with nginx -t.
func TestRenderedSiteControlsPassLiveNginx(t *testing.T) {
	tests := []struct {
		name   string
		domain provisioner.DomainInfo
	}{
		{"whole-site redirect", provisioner.DomainInfo{
			Name: "redirect.example", DocumentRoot: "public_html",
			Redirects: []provisioner.HTTPRedirectInfo{
				{SourcePath: "/", TargetURL: "https://www.example.net/", StatusCode: 301, PreservePath: true},
				{SourcePath: "/old", TargetURL: "https://www.example.net/new", StatusCode: 302},
				{SourcePath: "/docs/", TargetURL: "https://docs.example.net", StatusCode: 308, PreservePath: true},
			},
		}},
	}
	// The longest names the agent accepts: 244 bytes for a primary name
	// (it must fit "<name>-access.log") and 253 for an alias.
	label := strings.Repeat
	longName := label("a", 63) + "." + label("b", 63) + "." + label("c", 63) + "." + label("d", 44) + ".example"
	longAlias := label("e", 63) + "." + label("f", 63) + "." + label("g", 63) + "." + label("h", 57) + ".net"
	require.Len(t, longName, 244)
	require.Len(t, longAlias, 253)
	tests = append(tests,
		struct {
			name   string
			domain provisioner.DomainInfo
		}{"longest server names", provisioner.DomainInfo{Name: longName, DocumentRoot: "public_html", Aliases: []string{longAlias}}},
		struct {
			name   string
			domain provisioner.DomainInfo
		}{"hotlink protection with longest names", provisioner.DomainInfo{
			Name: longName, DocumentRoot: "public_html", Aliases: []string{longAlias},
			HotlinkProtection: &provisioner.HotlinkProtectionInfo{
				Enabled: true, ProtectedExtensions: []string{"jpg"},
				AllowedHosts: []string{label("i", 63) + "." + label("j", 63) + "." + label("k", 63) + "." + label("l", 57) + ".org"},
			},
		}},
	)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tenant, domlogsDir := liveTenant(t, "alice")
			tenant.Domains = []provisioner.DomainInfo{tt.domain}
			vhost, err := renderVHostFull(tenant, tt.domain, VHostDirs{SocketDir: "/run/phpanel", CertDir: t.TempDir(), ModsecDir: DefaultModsecDir, DomlogsDir: domlogsDir}, nil, nil, "")
			require.NoError(t, err)
			require.NoError(t, liveNginxCheck(t, []*provisioner.TenantInfo{tenant}, vhost))
		})
	}
}
