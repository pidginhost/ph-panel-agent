package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

var testHtpasswdUser = []provisioner.ProtectedDirectoryUserInfo{{Username: "u", PasswordHash: "$apr1$fake$hash"}}

func protectedDir(path string) provisioner.ProtectedDirectoryInfo {
	return provisioner.ProtectedDirectoryInfo{Path: path, Users: testHtpasswdUser}
}

// Conflicting rules can replace credentials or prevent nginx from loading
// any vhost on the node, so rendering must reject them before publication.
func TestRenderRefusesLocationsNginxRejects(t *testing.T) {
	redirect := func(source string, keepPath bool) provisioner.HTTPRedirectInfo {
		return provisioner.HTTPRedirectInfo{SourcePath: source, TargetURL: "https://target.example", PreservePath: keepPath}
	}
	tests := []struct {
		name   string
		domain provisioner.DomainInfo
		want   string
	}{
		{"protected ACME challenges", provisioner.DomainInfo{
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{protectedDir("/.well-known/acme-challenge")},
		}, "reserved"},
		{"protected path below ACME challenges", provisioner.DomainInfo{
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{protectedDir("/.well-known/acme-challenge/tokens/")},
		}, "reserved"},
		{"protected error pages", provisioner.DomainInfo{
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{protectedDir("/__phpanel_errors")},
		}, "reserved"},
		{"redirect over error pages", provisioner.DomainInfo{
			Redirects: []provisioner.HTTPRedirectInfo{redirect("/__phpanel_errors/", true)},
		}, "reserved"},
		{"redirect over ACME challenges", provisioner.DomainInfo{
			Redirects: []provisioner.HTTPRedirectInfo{redirect("/.well-known/acme-challenge", false)},
		}, "reserved"},
		{"protected directory equals exact redirect", provisioner.DomainInfo{
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{protectedDir("/members")},
			Redirects:     []provisioner.HTTPRedirectInfo{redirect("/members", false)},
		}, "location = /members"},
		{"protected directory equals prefix redirect", provisioner.DomainInfo{
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{protectedDir("/members")},
			Redirects:     []provisioner.HTTPRedirectInfo{redirect("/members/", true)},
		}, "location /members/"},
		{"same protected directory twice", provisioner.DomainInfo{
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{protectedDir("/members"), protectedDir("/members/")},
		}, "location = /members"},
		{"same root protection twice", provisioner.DomainInfo{
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{protectedDir("/"), protectedDir("/")},
		}, "duplicate protected directory /"},
		{"normalized root protection twice", provisioner.DomainInfo{
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{protectedDir(""), protectedDir("/./")},
		}, "duplicate protected directory /"},
		{"same redirect source twice", provisioner.DomainInfo{
			Redirects: []provisioner.HTTPRedirectInfo{redirect("/old", false), redirect("/old", false)},
		}, "location = /old"},
		{"two whole-site redirects", provisioner.DomainInfo{
			Redirects: []provisioner.HTTPRedirectInfo{redirect("/", true), redirect("/", true)},
		}, "location /"},
		{"prefix redirect equals directory index rule", provisioner.DomainInfo{
			Redirects:           []provisioner.HTTPRedirectInfo{redirect("/docs/", true)},
			DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{{Path: "/docs", Mode: "enabled"}},
		}, "location /docs/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: home, Runtime: provisioner.RuntimeInfo{Runtime: "static"}}
			tt.domain.Name = "conflict.example"
			tt.domain.DocumentRoot = "public_html"
			_, err := RenderVHostWithDirs(tenant, tt.domain, VHostDirs{
				ConfigDir: t.TempDir(), SocketDir: "/run/phpanel", CertDir: t.TempDir(),
				ModsecDir: DefaultModsecDir, DomlogsDir: t.TempDir(),
			})
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestRenderAllowsRootProtectionWithDistinctLocations(t *testing.T) {
	for _, keepPath := range []bool{false, true} {
		name := "exact root redirect"
		if keepPath {
			name = "prefix root redirect"
		}
		t.Run(name, func(t *testing.T) {
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice", Runtime: provisioner.RuntimeInfo{Runtime: "static"}}
			domain := provisioner.DomainInfo{
				Name: "auth.example",
				ProtectedDirs: []provisioner.ProtectedDirectoryInfo{
					{Path: "/", Realm: "Whole site", Users: testHtpasswdUser}, protectedDir("/members"),
				},
				Redirects: []provisioner.HTTPRedirectInfo{{SourcePath: "/", TargetURL: "https://target.example", PreservePath: keepPath}},
			}
			vhost, err := RenderVHostWithDirs(tenant, domain, VHostDirs{
				ConfigDir: t.TempDir(), SocketDir: "/run/phpanel", CertDir: t.TempDir(), DomlogsDir: t.TempDir(),
			})
			require.NoError(t, err)
			require.Contains(t, vhost, `auth_basic "Whole site";`)
			require.Contains(t, vhost, "location ^~ /members/ {")
		})
	}
}

// TestRenderedLocationMixPassesLiveNginx renders every kind of tenant
// location next to each other and checks the result with nginx -t.
func TestRenderedLocationMixPassesLiveNginx(t *testing.T) {
	tenant, domlogsDir := liveTenant(t, "alice")
	tenant.Runtime = provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"}
	domain := provisioner.DomainInfo{
		Name: "mix.example", DocumentRoot: "public_html",
		ProtectedDirs: []provisioner.ProtectedDirectoryInfo{protectedDir("/members"), protectedDir("/.well-known"),
			{Path: "/staff", Realm: `Staff "only" \ area`, Users: testHtpasswdUser}},
		Redirects: []provisioner.HTTPRedirectInfo{
			{SourcePath: "/old", TargetURL: "https://target.example/new"},
			{SourcePath: "/docs/", TargetURL: "https://docs.example", PreservePath: true},
		},
		DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{{Path: "/files", Mode: "enabled"}},
		ErrorPages:          []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "<p>gone</p>"}},
	}
	configDir := t.TempDir()
	vhost, err := RenderVHostWithDirs(tenant, domain, VHostDirs{
		ConfigDir: configDir, SocketDir: "/run/phpanel", CertDir: t.TempDir(),
		ModsecDir: DefaultModsecDir, DomlogsDir: domlogsDir,
	})
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(configDir, ".auth"), 0o755))
	require.NoError(t, liveNginxCheck(t, []*provisioner.TenantInfo{tenant}, vhost))
}

// TestRenderRefusesRealmNginxWouldParse covers realms auth_basic cannot
// carry literally: nginx expands "$name" as a variable (an unknown one fails
// nginx -t for the node), and decodes "\r" and "\n" escapes into the
// WWW-Authenticate header.
func TestRenderRefusesRealmNginxWouldParse(t *testing.T) {
	for name, realm := range map[string]string{
		"variable": "Members $area", "braced variable": "Members ${area}",
		"header break": "Members\r\nX-Injected: 1", "tab": "Tab\tRealm",
	} {
		t.Run(name, func(t *testing.T) {
			dir := protectedDir("/members")
			dir.Realm = realm
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice", Runtime: provisioner.RuntimeInfo{Runtime: "static"}}
			_, err := RenderVHostWithDirs(tenant, provisioner.DomainInfo{
				Name: "auth.example", DocumentRoot: "public_html",
				ProtectedDirs: []provisioner.ProtectedDirectoryInfo{dir},
			}, VHostDirs{ConfigDir: t.TempDir(), SocketDir: "/run/phpanel", CertDir: t.TempDir(), ModsecDir: DefaultModsecDir, DomlogsDir: t.TempDir()})
			require.ErrorContains(t, err, "realm")
		})
	}
}

// TestValidateVHostInputsRefusesNameTooLongForLogs covers a primary name
// that fits "<name>.conf" but not "<name>-access.log": nginx opens that log
// on nginx -t, and the open fails with ENAMETOOLONG for the whole node.
func TestValidateVHostInputsRefusesNameTooLongForLogs(t *testing.T) {
	label := strings.Repeat
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	fits := label("a", 63) + "." + label("b", 63) + "." + label("c", 63) + "." + label("d", 44) + ".example"
	require.Len(t, fits, 244)
	require.NoError(t, ValidateVHostInputs(tenant, provisioner.DomainInfo{Name: fits}))
	tooLong := label("a", 63) + "." + label("b", 63) + "." + label("c", 63) + "." + label("d", 45) + ".example"
	require.ErrorContains(t, ValidateVHostInputs(tenant, provisioner.DomainInfo{Name: tooLong}), "log file")
}
