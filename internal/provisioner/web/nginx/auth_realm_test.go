package nginx

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func TestProtectedDirectoryRealmRejection(t *testing.T) {
	for name, realm := range map[string]string{
		"authentication disabled": "off",
		"trimmed off":             " off ",
		"leading control":         "\nMembers",
		"trailing control":        "Members\r",
		"only controls":           "\r\n\t",
		"nul":                     "Members\x00Area",
		"delete":                  "Members\x7fArea",
		"unicode control":         "Members\u0085Area",
		"invalid UTF-8":           "Members\xffArea",
		"oversized plain":         strings.Repeat("a", 4095),
		"oversized backslashes":   strings.Repeat(`\`, 1024),
		"oversized quotes":        strings.Repeat(`"`, 1365),
	} {
		t.Run(name, func(t *testing.T) {
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
			domain := provisioner.DomainInfo{
				Name: "auth.example",
				ProtectedDirs: []provisioner.ProtectedDirectoryInfo{{
					Path: "/members", Realm: realm, Users: testHtpasswdUser,
				}},
			}
			dirs := VHostDirs{ConfigDir: t.TempDir(), SocketDir: "/run/phpanel", CertDir: t.TempDir(), DomlogsDir: t.TempDir()}
			vhost, err := RenderVHostWithDirs(tenant, domain, dirs)
			require.ErrorContains(t, err, "realm")
			assert.Empty(t, vhost)

			p := NewProvisioner(dirs.ConfigDir, "/run/phpanel", dirs.CertDir, nil)
			_, err = p.writeProtectedDirectoryFiles(context.Background(), tenant, domain)
			require.ErrorContains(t, err, "realm")
			assert.NoDirExists(t, authDir(dirs.ConfigDir, tenant.Username))
		})
	}
}

func TestProtectedDirectoryRealmRendering(t *testing.T) {
	for _, tc := range []struct {
		name, realm, directive string
	}{
		{"default", "", `auth_basic "Protected Area";`},
		{"spaces", "   ", `auth_basic "Protected Area";`},
		{"trimmed", " Members ", `auth_basic "Members";`},
		{"uppercase off", "OFF", `auth_basic "OFF";`},
		{"quotes", `Staff "only"`, `auth_basic "Staff \\\"only\\\"";`},
		{"backslash", `Staff\`, `auth_basic "Staff\\\\";`},
		{"literal escapes", `Staff\r\n\t`, `auth_basic "Staff\\\\r\\\\n\\\\t";`},
		{"unicode space", "Staff\u00a0area", "auth_basic \"Staff\u00a0area\";"},
		{"punctuation", `Staff '; # { area }`, `auth_basic "Staff '; # { area }";`},
		{"longest plain", strings.Repeat("a", 4094), `auth_basic "` + strings.Repeat("a", 4094) + `";`},
		{"longest escaped", strings.Repeat(`\`, 1023) + "aa", `auth_basic "` + strings.Repeat(`\\\\`, 1023) + `aa";`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, path := range []string{"/", "/members"} {
				t.Run(path, func(t *testing.T) {
					tenant, domlogsDir := liveTenant(t, "alice")
					domain := provisioner.DomainInfo{
						Name: "auth.example",
						ProtectedDirs: []provisioner.ProtectedDirectoryInfo{{
							Path: path, Realm: tc.realm, Users: testHtpasswdUser,
						}},
					}
					vhost, err := RenderVHostWithDirs(tenant, domain, VHostDirs{
						ConfigDir: t.TempDir(), SocketDir: "/run/phpanel", CertDir: t.TempDir(), DomlogsDir: domlogsDir,
					})
					require.NoError(t, err)
					count := 2
					if path == "/" {
						count = 1
					}
					assert.Equal(t, count, strings.Count(vhost, tc.directive))
					t.Run("nginx config", func(t *testing.T) {
						require.NoError(t, liveNginxCheck(t, []*provisioner.TenantInfo{tenant}, vhost))
					})
				})
			}
		})
	}
}
