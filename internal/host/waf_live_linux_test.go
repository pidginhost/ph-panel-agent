package host

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// Request fixtures follow CSM's scripts/test-litespeed-modsec.py, which proves
// the same rules on Apache ModSecurity v2. Tenant vhosts run them on nginx's
// ModSecurity v3, whose variable and cookie parsing can differ.
const (
	liveWeakSimulation = "litespeed_role=1; litespeed_hash=Ab3Xz9"
	liveSession        = "wordpress_logged_in_0123456789abcdef=admin%7C1789000000%7Ctoken%7Chmac"
	liveBoundary       = "csm-upload-probe"
)

var liveStrongSimulation = "litespeed_role=1; litespeed_hash=" + strings.Repeat("Ab3Xz9", 5) + "a1"

type liveWAFCase struct {
	name    string
	method  string
	target  string
	cookies []string
	headers [][2]string
	body    string
	want    string // matching rule ID, empty when no rule should match
	status  int    // expected status when it is not the deny or pass default
	audited bool   // full stack only: the request must leave an audit entry
}

func liveCase(name, method, target, cookie string, headers [][2]string, want string) liveWAFCase {
	c := liveWAFCase{name: name, method: method, target: target, headers: headers, want: want}
	if cookie != "" {
		c.cookies = []string{cookie}
	}
	return c
}

func liveRoleSimulationCases() []liveWAFCase {
	var cases []liveWAFCase
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
		write := "1900129"
		if method == "GET" || method == "HEAD" {
			write = ""
		}
		cases = append(cases,
			liveCase(method+" users", method, "/wp-json/wp/v2/users", liveWeakSimulation, nil, "1900128"),
			liveCase(method+" public", method, "/shop/", liveWeakSimulation, nil, write),
			liveCase(method+" fixed hash", method, "/shop/", liveStrongSimulation, nil, ""),
			liveCase(method+" fixed hash users", method, "/wp-json/wp/v2/users", liveStrongSimulation, nil, ""),
			liveCase(method+" no cookies", method, "/shop/", "", nil, ""))
	}
	for _, role := range []string{"%31", "+1", "1.0", "1e0", "%201", "1%20"} {
		cases = append(cases, liveCase("role "+role, "POST", "/", "litespeed_role="+role+"; litespeed_hash=Ab3Xz9", nil, "1900129"))
	}
	for _, name := range []string{"litespeed.role", "litespeed role", "litespeed[role"} {
		cases = append(cases, liveCase("role alias "+name, "POST", "/", name+"=1; litespeed_hash=Ab3Xz9", nil, "1900129"))
	}
	for _, name := range []string{"litespeed.hash", "litespeed hash", "litespeed[hash"} {
		cases = append(cases, liveCase("hash alias "+name, "POST", "/", "litespeed_role=1; "+name+"=Ab3Xz9", nil, "1900129"))
	}
	for _, value := range []string{"%41b3Xz9", "%41%62%33%58%7a%39", "+123456", "123456.0", "1.23456e5", "1.23456e+5", "1.23456e%2b5", "00000000000000000000000000123456", "%20123456%20"} {
		cases = append(cases, liveCase("hash "+value, "POST", "/", "litespeed_role=1; litespeed_hash="+value, nil, "1900129"))
	}
	for _, query := range []string{"_method=POST", "%5fmethod=POST", ".method=POST", "+_method=POST", "_method=post", "_method%00ignored=POST", ".method%00ignored=POST"} {
		cases = append(cases, liveCase("query override "+query, "GET", "/wp-json/wp/v2/plugins?"+query, liveWeakSimulation, nil, "1900129"))
	}
	cases = append(cases, liveCase("header override X-HTTP-Method-Override", "GET", "/wp-json/wp/v2/plugins", liveWeakSimulation, [][2]string{{"X-HTTP-Method-Override", "POST"}}, "1900129"))
	// nginx drops header names with underscores or dots (ignore_invalid_headers),
	// so neither ModSecurity nor PHP sees these spellings.
	for _, header := range []string{"X_HTTP_Method_Override", "X.HTTP.Method.Override"} {
		cases = append(cases, liveCase("dropped header override "+header, "GET", "/wp-json/wp/v2/plugins", liveWeakSimulation, [][2]string{{header, "POST"}}, ""))
	}
	for _, target := range []string{"/wp-admin", "/wp-admin?x=1", "/blog/wp-admin/", "/wp-admin/../wp-admin/users.php", "/wp-json/wp/v2/users/me", "/?rest_route=wp/v2/users", "/?rest.route=/wp/v2/users", "/?+rest_route=/wp/v2/users", "/?rest_route=%2Fwp%2Fv2%2Fusers", "/wp-json/wp/v2/users%5C", "/?rest_route=/wp/v2/users%5C%5C/", "/?rest_route%00ignored=/wp/v2/users"} {
		cases = append(cases, liveCase("privileged "+target, "GET", target, liveWeakSimulation, nil, "1900128"))
	}
	for _, target := range []string{"/", "/shop/product/", "/wp-json/wp/v2/posts", "/?next=/wp-admin/", "/?next=/wp-json/wp/v2/users", "/?next=rest_route=/wp/v2/users", "/wp-json/wp/v2/users-guide", "/?rest_route=/wp/v2/users-guide", "/?rest_route=/wp/v2/posts"} {
		cases = append(cases, liveCase("crawler "+target, "GET", target, liveWeakSimulation, nil, ""))
	}
	for _, target := range []string{"/wp/v2/users", "/docs/wp/v2/users", "/?rest_route=/custom/wp/v2/users", "/?rest_route=/wp-json/wp/v2/users", "/?rest_route=/custom/../wp/v2/users", "/?rest_route=%252Fwp%252Fv2%252Fusers", "/?rest_route=/wp-admin/", "/?rest_route=/wp/v2/users%5Cguide"} {
		cases = append(cases, liveCase("unrelated route "+target, "GET", target, liveWeakSimulation, nil, ""))
	}
	for _, cookie := range []string{"litespeed_role=1", "litespeed_hash=Ab3Xz9", "other_role=1; litespeed_hash=Ab3Xz9", "litespeed_role=1; other_hash=Ab3Xz9", liveStrongSimulation} {
		cases = append(cases, liveCase("unrelated "+cookie, "POST", "/", cookie, nil, ""))
	}
	return cases
}

// CSM also exempts a wordpress_logged_in_ cookie alone. The agent's rule
// exempts X-WP-Nonce instead, which every cookie-authenticated WordPress REST
// call carries, so a session cookie without a nonce stays denied here.
func liveUserEnumerationCases() []liveWAFCase {
	nonce := [][2]string{{"X-WP-Nonce", "0123456789"}}
	var cases []liveWAFCase
	for _, target := range []string{"/wp-json/wp/v2/users", "/wp-json/wp/v2/users/", "//wp-json/wp/v2/users/", "/wp-json/wp/v2/users/1", "/wp-json/wp/v2/users?per_page=100", "/WP-JSON/WP/V2/USERS", "/blog/wp-json/wp/v2/users", "/wp-json/wp/v2/%75sers"} {
		cases = append(cases, liveCase("anonymous "+target, "GET", target, "", nil, "1900112"))
	}
	for _, target := range []string{"/?rest_route=/wp/v2/users", "/?rest_route=wp/v2/users", "/?rest_route=%2Fwp%2Fv2%2Fusers", "/?rest_route=/wp/v2/users/1", "/?rest_route=/WP/V2/Users"} {
		cases = append(cases, liveCase("anonymous query "+target, "GET", target, "", nil, "1900112"))
	}
	for _, name := range []string{"rest.route", "rest%20route", "+rest_route", "rest[route", "rest_route%00ignored", "rest.route%00ignored"} {
		cases = append(cases, liveCase("rest_route alias "+name, "GET", "/?"+name+"=/wp/v2/users", "", nil, "1900112"))
	}
	for _, target := range []string{"/wp-json/wp/v2/users%5C", "/?rest_route=/wp/v2/users%5C", "/?rest_route=/wp/v2/users%5C%5C/"} {
		cases = append(cases, liveCase("trailing backslash "+target, "GET", target, "", nil, "1900112"))
	}
	cases = append(cases, liveCase("anonymous write", "POST", "/wp-json/wp/v2/users/me/application-passwords", "", nil, "1900112"))
	for _, cookie := range []string{"wp-settings-1=libraryContent%3Dbrowse", "wordpress_test_cookie=WP%20Cookie%20check", "a=wordpress_logged_in_0123456789abcdef", "wordpress_sec_0123456789abcdef=x", liveSession, "wordpress_logged_in_fixture="} {
		cases = append(cases, liveCase("cookie without nonce "+cookie, "GET", "/wp-json/wp/v2/users", cookie, nil, "1900112"))
	}
	cases = append(cases,
		liveCase("admin application password", "POST", "/wp-json/wp/v2/users/me/application-passwords?_locale=user", liveSession, nonce, ""),
		liveCase("admin profile", "GET", "/wp-json/wp/v2/users/me?context=edit&_locale=user", "wp-settings-1=x; "+liveSession+"; wp-settings-time-1=1", nonce, ""),
		liveCase("editor author list", "GET", "/wp-json/wp/v2/users?who=authors&per_page=100", liveSession, nonce, ""),
		liveCase("admin query route", "GET", "/?rest_route=/wp/v2/users/me", liveSession, nonce, ""),
		liveCase("application password client", "GET", "/wp-json/wp/v2/users/me", "", [][2]string{{"Authorization", "Basic YWRtaW46eHh4eA=="}}, ""),
		liveWAFCase{name: "split session cookies with nonce", method: "GET", target: "/wp-json/wp/v2/users", cookies: []string{"a=b", "c=d", liveSession}, headers: nonce},
		liveWAFCase{name: "split visitor cookies", method: "GET", target: "/wp-json/wp/v2/users", cookies: []string{"a=b", "c=d"}, want: "1900112"},
		liveCase("anonymous after session", "GET", "/wp-json/wp/v2/users", "", nil, "1900112"))
	for _, target := range []string{"/", "/shop/", "/wp-json/wp/v2/posts", "/wp-json/wp/v2/users-guide", "/wp-json/wp/v2/usersx", "/?rest_route=/wp/v2/users-guide", "/?rest_route=/wp/v2/posts", "/?next=/wp-json/wp/v2/users", "/?redirect_to=/wp/v2/users", "/wp-login.php?redirect_to=%2Fwp-json%2Fwp%2Fv2%2Fusers", "/wp/v2/users", "/docs/wp/v2/users", "/?rest_route=/custom/wp/v2/users", "/?rest_route=/wp-json/wp/v2/users", "/?rest_route=/custom/../wp/v2/users", "/?rest_route=%252Fwp%252Fv2%252Fusers", "/?rest_route=/wp/v2/users%252Fguide", "/?rest_route=/wp/v2/users%5Cguide"} {
		cases = append(cases, liveCase("unrelated "+target, "GET", target, "", nil, ""))
	}
	for _, route := range []string{"/wp/v2/users", "/WP/V2/Users", "/wp/v2/users\\", "/wp/v2/users/me"} {
		for _, field := range []string{"rest_route", "rest.route", " rest_route", "rest[route"} {
			for _, multipart := range []bool{false, true} {
				c := liveWAFCase{
					name:   fmt.Sprintf("body route %s field %s multipart %v", route, field, multipart),
					method: "POST", target: "/?_method=GET", want: "1900112",
					headers: [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}},
					body:    url.QueryEscape(field) + "=" + url.QueryEscape(route),
				}
				if multipart {
					c.headers[0][1] = "multipart/form-data; boundary=" + liveBoundary
					c.body = liveMultipartValue(field, route)
				}
				cases = append(cases, c)
				c.name += " with nonce"
				c.headers = append(c.headers, nonce...)
				c.want = ""
				cases = append(cases, c)
			}
		}
	}
	return append(cases,
		liveWAFCase{name: "unrelated body route", method: "POST", target: "/?_method=GET", headers: [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}}, body: "rest_route=%252Fwp%252Fv2%252Fusers"},
		liveWAFCase{name: "JSON is not a form route", method: "POST", target: "/?_method=GET", headers: [][2]string{{"Content-Type", "application/json"}}, body: `{"rest_route":"/wp/v2/users"}`},
		liveWAFCase{name: "GET body is not a form route", method: "GET", target: "/", headers: [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}}, body: "rest_route=/wp/v2/users"})
}

// An exemption from user enumeration must not disable the role-simulation patch.
func liveCombinedCases() []liveWAFCase {
	nonce := [][2]string{{"X-WP-Nonce", "0123456789"}}
	var cases []liveWAFCase
	for _, cookie := range []string{liveSession, "wordpress_logged_in_fixture="} {
		for _, target := range []string{"/wp-json/wp/v2/users", "/?rest_route=/wp/v2/users", "/wp-json/wp/v2/users%5C", "/?rest_route=/wp/v2/users%5C%5C/"} {
			cases = append(cases, liveCase("nonce with weak simulation "+target, "GET", target, cookie+"; "+liveWeakSimulation, nonce, "1900128"))
		}
	}
	return append(cases,
		liveCase("visitor with strong simulation", "GET", "/wp-json/wp/v2/users", liveStrongSimulation, nil, "1900112"),
		liveCase("nonce with strong simulation", "GET", "/wp-json/wp/v2/users", liveSession+"; "+liveStrongSimulation, nonce, ""))
}

func liveMultipart(field string) string {
	return liveMultipartValue(field, "probe")
}

func liveMultipartValue(field, value string) string {
	return "--" + liveBoundary + "\r\nContent-Disposition: form-data; name=\"" + field + "\"\r\n\r\n" + value + "\r\n" +
		"--" + liveBoundary + "\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"probe.txt\"\r\n" +
		"Content-Type: text/plain\r\n\r\nprobe\r\n--" + liveBoundary + "--\r\n"
}

func liveUploadProgressCases() []liveWAFCase {
	contentType := [2]string{"Content-Type", "multipart/form-data; boundary=" + liveBoundary}
	var cases []liveWAFCase
	for _, field := range []string{"PHP_SESSION_UPLOAD_PROGRESS", "'PHP_SESSION_UPLOAD_PROGRESS'", "php_session_upload_progress", "ordinary_field"} {
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
			for _, browser := range [][][2]string{nil, {{"Origin", "null"}}, {{"Origin", "http://192.0.2.1"}}, {{"Sec-Fetch-Site", "cross-site"}}} {
				for _, inQuery := range []bool{false, true} {
					c := liveWAFCase{method: method, target: "/", body: liveMultipart(field), headers: append([][2]string{contentType}, browser...)}
					c.name = fmt.Sprintf("%s %s body %v", method, field, browser)
					if inQuery {
						c.name = fmt.Sprintf("%s %s query %v", method, field, browser)
						c.target, c.body = "/?"+url.QueryEscape(field)+"=probe", ""
					}
					if field != "ordinary_field" && method != "GET" && method != "HEAD" {
						c.want = "1900133"
						if browser != nil {
							c.want = "1900134"
						}
					}
					cases = append(cases, c)
				}
			}
		}
	}
	return cases
}

// liveFullStackCases run through the agent's complete per-domain include chain,
// OWASP CRS included, and also check the audit log CSM reads.
func liveFullStackCases() []liveWAFCase {
	contentType := [2]string{"Content-Type", "multipart/form-data; boundary=" + liveBoundary}
	field, ordinary := liveMultipart("PHP_SESSION_UPLOAD_PROGRESS"), liveMultipart("ordinary_field")
	// Larger than the Debian baseline. Only the file part should be large.
	upload := "--" + liveBoundary + "\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"probe.txt\"\r\n" +
		"Content-Type: text/plain\r\n\r\n" + strings.Repeat("a", 13<<20) + "\r\n--" + liveBoundary + "--\r\n"
	return []liveWAFCase{
		{name: "large multipart upload", method: "POST", target: "/", headers: [][2]string{contentType}, body: upload},
		{name: "PHP2Shell tool POST", method: "POST", target: "/", headers: [][2]string{contentType}, body: field, want: "1900133", audited: true},
		{name: "PHP2Shell browser POST with Origin", method: "POST", target: "/", headers: [][2]string{contentType, {"Origin", "https://third-party.example"}}, body: field, want: "1900134"},
		{name: "PHP2Shell browser POST with Sec-Fetch-Site", method: "POST", target: "/", headers: [][2]string{contentType, {"Sec-Fetch-Site", "cross-site"}}, body: field, want: "1900134"},
		{name: "PHP2Shell browser POST with both headers", method: "POST", target: "/", headers: [][2]string{contentType, {"origin", "null"}, {"sec-fetch-site", "cross-site"}}, body: field, want: "1900134"},
		{name: "PHP2Shell browser POST with empty Origin", method: "POST", target: "/", headers: [][2]string{contentType, {"Origin", ""}}, body: field, want: "1900134"},
		{name: "browser POST to a failing page", method: "POST", target: "/status/500", headers: [][2]string{contentType, {"Origin", "https://third-party.example"}}, body: ordinary, status: http.StatusInternalServerError, audited: true},
		{name: "ordinary multipart POST", method: "POST", target: "/", headers: [][2]string{contentType}, body: ordinary},
		{name: "GET with the field in the query", method: "GET", target: "/?PHP_SESSION_UPLOAD_PROGRESS=probe"},
		{name: "LiteSpeed weak hash admin", method: "GET", target: "/wp-admin/", cookies: []string{liveWeakSimulation}, want: "1900128", audited: true},
		{name: "LiteSpeed weak hash write", method: "POST", target: "/", cookies: []string{liveWeakSimulation}, headers: [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}}, body: "a=b", want: "1900129", audited: true},
		{name: "LiteSpeed fixed hash admin", method: "GET", target: "/wp-admin/", cookies: []string{liveStrongSimulation}},
		{name: "LiteSpeed unrelated route", method: "GET", target: "/?rest_route=/custom/wp/v2/users", cookies: []string{liveWeakSimulation}},
		{name: "user enumeration path", method: "GET", target: "/wp-json/wp/v2/users", want: "1900112", audited: true},
		{name: "user enumeration rest_route", method: "GET", target: "/?rest_route=/wp/v2/users", want: "1900112", audited: true},
		{name: "user enumeration form route", method: "POST", target: "/?_method=GET", headers: [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}}, body: "rest_route=/wp/v2/users", want: "1900112", audited: true},
		{name: "user list with nonce", method: "GET", target: "/wp-json/wp/v2/users", cookies: []string{liveSession}, headers: [][2]string{{"X-WP-Nonce", "0123456789"}}},
	}
}

func liveDetectionCases() []liveWAFCase {
	cases := liveFullStackCases()
	for i := range cases {
		if cases[i].status == 0 {
			cases[i].status = http.StatusOK
		}
		if cases[i].want == "1900134" {
			// A successful response leaves no audit entry even if the rule
			// never matches. A relevant error proves audit suppression ran.
			c := cases[i]
			c.name += " on a failing page"
			c.target = "/status/500"
			c.status = http.StatusInternalServerError
			cases = append(cases, c)
		}
	}
	return cases
}

// Use the provisioned upload limit and rule chain with the test proxy backend.
func liveWAFDirectives(t *testing.T, modsecDir, mode string) string {
	t.Helper()
	configDir := t.TempDir()
	web := nginx.NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithModsecDir(modsecDir).WithDomlogsDir(t.TempDir()).
		WithLogrotateDir(t.TempDir()).WithPageCacheDir(t.TempDir())
	name := mode + ".example"
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: t.TempDir(),
		Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.4", Settings: map[string]string{"post_max_size": "128M"}},
		Domains: []provisioner.DomainInfo{{Name: name, WAFMode: mode}},
	}
	_, err := web.Provision(t.Context(), tenant)
	require.NoError(t, err)
	vhost, err := os.ReadFile(filepath.Join(configDir, name+".conf"))
	require.NoError(t, err)
	var directives []string
	for line := range strings.Lines(string(vhost)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "client_max_body_size ") || line == "modsecurity on;" || strings.HasPrefix(line, "modsecurity_rules_file ") {
			directives = append(directives, line)
		}
	}
	require.Len(t, directives, 3)
	return strings.Join(directives, "\n        ")
}

// TestCSMRulePackWithLiveNginx loads the managed WAF tree, as host bootstrap
// writes it, into the distro nginx ModSecurity connector.
func TestCSMRulePackWithLiveNginx(t *testing.T) {
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	if nginxBin == "" {
		t.Skip("set PHPANEL_TEST_NGINX to an nginx binary with the Debian WAF packages installed")
	}
	root := t.TempDir()
	modsecDir := filepath.Join(root, "modsec")
	require.NoError(t, ensureWAFWithLayout(t.Context(), &recordingInstaller{}, "debian", modsecDir, debianWAFHostLayout))

	// Keep test transactions out of the host audit log CSM watches.
	auditLog := filepath.Join(root, "modsec_audit.log")
	basePath := filepath.Join(modsecDir, "modsecurity.conf")
	base, err := os.ReadFile(basePath)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(base), wafAuditLogPath))
	require.NoError(t, os.WriteFile(basePath, []byte(strings.Replace(string(base), wafAuditLogPath, auditLog, 1)), 0o644))

	packIDs := regexp.MustCompile(`\bid:(\d+)`).FindAllStringSubmatch(string(csmRulePack), -1)
	groups := []struct {
		name    string
		engine  string
		enabled []string // nil runs the complete per-domain chain with CRS
		cases   []liveWAFCase
	}{
		{"role simulation", "On", []string{"1900128", "1900129", "1900130", "1900131", "1900900"}, liveRoleSimulationCases()},
		{"user enumeration", "On", []string{"1900112", "1900130", "1900131", "1900901"}, liveUserEnumerationCases()},
		{"combined", "On", []string{"1900112", "1900128", "1900129", "1900130", "1900131", "1900900", "1900901"}, liveCombinedCases()},
		{"upload progress", "On", []string{"1900133", "1900134"}, liveUploadProgressCases()},
		{"full stack", "On", nil, liveFullStackCases()},
		{"detection only", "DetectionOnly", nil, liveDetectionCases()},
	}
	freeAddr := func() string {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		addr := listener.Addr().String()
		require.NoError(t, listener.Close())
		return addr
	}
	backend := freeAddr()
	var servers strings.Builder
	addrs := make([]string, len(groups))
	for i, group := range groups {
		var directives string
		if group.enabled == nil {
			mode := provisioner.WAFModeOn
			if group.engine == "DetectionOnly" {
				mode = provisioner.WAFModeDetect
			}
			directives = liveWAFDirectives(t, modsecDir, mode)
		} else {
			// Isolate the group so another pack rule cannot answer for it.
			var removed []string
			for _, id := range packIDs {
				if !slices.Contains(group.enabled, id[1]) {
					removed = append(removed, id[1])
				}
			}
			rules := filepath.Join(modsecDir, fmt.Sprintf("group-%d.conf", i))
			content := fmt.Sprintf("Include %s\nSecRuleEngine %s\nInclude %s\nSecRuleRemoveById %s\n",
				basePath, group.engine, filepath.Join(modsecDir, "csm-pack.conf"), strings.Join(removed, " "))
			require.NoError(t, os.WriteFile(rules, []byte(content), 0o644))
			directives = "modsecurity on;\n        modsecurity_rules_file " + rules + ";"
		}
		addrs[i] = freeAddr()
		fmt.Fprintf(&servers, `    server {
        listen %s;
        error_log %s/group-%d-error.log;
        %s
        location / { proxy_pass http://%s; }
    }
`, addrs[i], root, i, directives, backend)
	}
	conf := fmt.Sprintf(`load_module %s;
daemon off;
master_process off;
pid %s/nginx.pid;
error_log %s/nginx-error.log;
events {}
http {
    access_log off;
    client_body_temp_path %s/client;
    proxy_temp_path %s/proxy;
    fastcgi_temp_path %s/fastcgi;
    uwsgi_temp_path %s/uwsgi;
    scgi_temp_path %s/scgi;
    server {
        listen %s;
        client_max_body_size 128m;
        location / { return 200 "ok\n"; }
        location = /status/500 { return 500; }
    }
%s}
`, debianWAFHostLayout.moduleBinary, root, root, root, root, root, root, root, backend, servers.String())
	confPath := filepath.Join(root, "nginx.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(conf), 0o644))
	check, err := exec.CommandContext(t.Context(), nginxBin, "-t", "-p", root+"/", "-c", confPath).CombinedOutput()
	require.NoError(t, err, "nginx -t: %s", check)

	output, err := os.Create(filepath.Join(root, "nginx-output.log"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, output.Close()) })
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, nginxBin, "-p", root+"/", "-c", confPath)
	cmd.Stdout, cmd.Stderr = output, output
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		cancel()
		err := cmd.Wait()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			assert.NoError(t, err)
		}
		if t.Failed() {
			data, readErr := os.ReadFile(output.Name())
			assert.NoError(t, readErr)
			t.Logf("nginx output: %s", data)
		}
	})
	for _, addr := range append([]string{backend}, addrs...) {
		require.Eventually(t, func() bool {
			conn, dialErr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
			if dialErr != nil {
				return false
			}
			return conn.Close() == nil
		}, 5*time.Second, 20*time.Millisecond, "nginx must start with the managed WAF tree")
	}

	ids := regexp.MustCompile(`\[id "(\d+)"\]`)
	auditStart := regexp.MustCompile(`(?m)^-+[A-Za-z0-9]+-+A--$`)
	since := func(t *testing.T, path string, offset int64) (string, int64) {
		t.Helper()
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return "", 0
		}
		require.NoError(t, err)
		return string(data[offset:]), int64(len(data))
	}
	deniedBy := func(log string) []string {
		var found []string
		for _, match := range ids.FindAllStringSubmatch(log, -1) {
			found = append(found, match[1])
		}
		return found
	}
	for i, group := range groups {
		errorLog := filepath.Join(root, fmt.Sprintf("group-%d-error.log", i))
		t.Run(group.name, func(t *testing.T) {
			for _, c := range group.cases {
				t.Run(c.name, func(t *testing.T) {
					if group.enabled == nil {
						// CRS scores requests without the headers browsers send.
						c.headers = append([][2]string{{"Accept", "*/*"}, {"User-Agent", "phpanel-live-test/1.0"}}, c.headers...)
					}
					_, errorOffset := since(t, errorLog, 0)
					_, auditOffset := since(t, auditLog, 0)
					status := liveWAFRequest(t, addrs[i], c)
					if group.enabled == nil {
						// nginx writes the audit entry after the response. Its single
						// process serves this unaudited request only afterwards.
						assert.Equal(t, http.StatusOK, liveWAFRequest(t, addrs[i], liveWAFCase{method: "GET", target: "/", headers: [][2]string{{"Accept", "*/*"}, {"User-Agent", "phpanel-live-test/1.0"}}}))
					}
					want := c.status
					if want == 0 {
						want = http.StatusOK
						if c.want != "" {
							want = http.StatusForbidden
						}
					}
					assert.Equal(t, want, status)
					var wantIDs []string
					if c.want != "" {
						wantIDs = []string{c.want}
					}
					wantErrorIDs := wantIDs
					if group.engine == "DetectionOnly" {
						// At nginx's default level the vhost error log records only denies.
						wantErrorIDs = nil
					}
					errorLines, _ := since(t, errorLog, errorOffset)
					assert.Equal(t, wantErrorIDs, deniedBy(errorLines), "denying rules in the vhost error log")
					if group.enabled != nil {
						return
					}
					audit, _ := since(t, auditLog, auditOffset)
					if !c.audited {
						assert.Empty(t, audit, "this request must not reach the audit log CSM reads")
						return
					}
					assert.Len(t, auditStart.FindAllString(audit, -1), 1, "audit entries: %s", audit)
					if c.want != "" {
						assert.Equal(t, wantIDs, deniedBy(audit), "audit entries: %s", audit)
					}
				})
			}
		})
	}
}

// liveWAFRequest writes the request verbatim: cookie and header spellings are
// what the rules under test parse.
func liveWAFRequest(t *testing.T, addr string, c liveWAFCase) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	defer func() { assert.NoError(t, conn.Close()) }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	var request strings.Builder
	fmt.Fprintf(&request, "%s %s HTTP/1.1\r\nHost: waf.example\r\nConnection: close\r\n", c.method, c.target)
	for _, cookie := range c.cookies {
		fmt.Fprintf(&request, "Cookie: %s\r\n", cookie)
	}
	for _, header := range c.headers {
		fmt.Fprintf(&request, "%s: %s\r\n", header[0], header[1])
	}
	if c.body != "" {
		fmt.Fprintf(&request, "Content-Length: %d\r\n", len(c.body))
	}
	request.WriteString("\r\n" + c.body)
	_, err = io.WriteString(conn, request.String())
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: c.method})
	require.NoError(t, err)
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	return resp.StatusCode
}
