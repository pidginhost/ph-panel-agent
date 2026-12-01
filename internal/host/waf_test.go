package host

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingInstaller struct {
	packages []string
	err      error
}

func (r *recordingInstaller) InstallPackages(_ context.Context, pkgs ...string) error {
	r.packages = append(r.packages, pkgs...)
	return r.err
}

func testWAFHostLayout(t *testing.T) wafHostLayout {
	t.Helper()
	root := t.TempDir()
	layout := wafHostLayout{
		moduleConfig: filepath.Join(root, "modules-enabled", "50-mod-http-modsecurity.conf"),
		moduleBinary: filepath.Join(root, "modules", "ngx_http_modsecurity_module.so"),
		vendorConfig: filepath.Join(root, "nginx", "modsecurity.conf"),
		unicodeMap:   filepath.Join(root, "nginx", "unicode.mapping"),
		crsSetup:     filepath.Join(root, "modsecurity", "crs", "crs-setup.conf"),
		crsInitRule:  filepath.Join(root, "modsecurity-crs", "rules", "REQUEST-901-INITIALIZATION.conf"),
	}
	for _, path := range layout.requiredFiles() {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
		require.NoError(t, os.WriteFile(path, []byte("present\n"), 0644))
	}
	return layout
}

func TestEnsureWAFDebianInstallsAndRenders(t *testing.T) {
	dir := t.TempDir()
	inst := &recordingInstaller{}
	layout := testWAFHostLayout(t)

	err := ensureWAFWithLayout(context.Background(), inst, "debian", dir, layout)
	require.NoError(t, err)

	assert.Equal(t, []string{"libnginx-mod-http-modsecurity", "modsecurity-crs"}, inst.packages)

	base, err := os.ReadFile(filepath.Join(dir, "modsecurity.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(base), "Include /etc/nginx/modsecurity.conf")
	assert.Contains(t, string(base), "SecAuditLog /var/log/nginx/modsec_audit.log")
	assert.NotContains(t, string(base), "SecRuleEngine",
		"engine mode is per-domain; the shared base must not set it")

	crs, err := os.ReadFile(filepath.Join(dir, "crs.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(crs), "Include /etc/modsecurity/crs/crs-setup.conf")
	assert.Contains(t, string(crs), "Include /usr/share/modsecurity-crs/rules/*.conf")

	pack, err := os.ReadFile(filepath.Join(dir, "csm-pack.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(pack), "id:1900001")
	assert.FileExists(t, filepath.Join(dir, wafReadyMarker))
}

func TestEnsureWAFIdempotent(t *testing.T) {
	dir := t.TempDir()
	inst := &recordingInstaller{}
	layout := testWAFHostLayout(t)
	require.NoError(t, ensureWAFWithLayout(context.Background(), inst, "debian", dir, layout))

	before, err := os.Stat(filepath.Join(dir, "modsecurity.conf"))
	require.NoError(t, err)

	require.NoError(t, ensureWAFWithLayout(context.Background(), inst, "debian", dir, layout))
	after, err := os.Stat(filepath.Join(dir, "modsecurity.conf"))
	require.NoError(t, err)
	assert.Equal(t, before.ModTime(), after.ModTime(), "unchanged files must not be rewritten")
}

func TestEnsureWAFRHELIsDeferred(t *testing.T) {
	dir := t.TempDir()
	inst := &recordingInstaller{}
	require.NoError(t, os.WriteFile(filepath.Join(dir, wafReadyMarker), []byte("stale\n"), 0644))

	err := ensureWAF(context.Background(), inst, "rhel", dir)
	require.NoError(t, err)
	assert.Empty(t, inst.packages, "no nginx connector packaging for RHEL yet; phase 2")
	assert.NoFileExists(t, filepath.Join(dir, "modsecurity.conf"))
	assert.NoFileExists(t, filepath.Join(dir, wafReadyMarker),
		"unsupported platforms must not retain a stale readiness signal")
}

func TestEnsureWAFOperatorEdit(t *testing.T) {
	dir := t.TempDir()
	inst := &recordingInstaller{}
	layout := testWAFHostLayout(t)
	require.NoError(t, ensureWAFWithLayout(context.Background(), inst, "debian", dir, layout))

	// An operator edit to an agent-owned file is overwritten back to the
	// canonical content on the next bootstrap (drift correction).
	edited := filepath.Join(dir, "crs.conf")
	require.NoError(t, os.WriteFile(edited, []byte("# operator edit\n"), 0644))
	require.NoError(t, ensureWAFWithLayout(context.Background(), inst, "debian", dir, layout))
	content, err := os.ReadFile(edited)
	require.NoError(t, err)
	assert.Contains(t, string(content), "Include /etc/modsecurity/crs/crs-setup.conf")
}

func TestWAFBootstrapEnabledNormalizesConfig(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "default", value: "", want: true},
		{name: "explicit engine", value: "modsecurity", want: true},
		{name: "normalized engine", value: " ModSecurity ", want: true},
		{name: "disabled", value: "off", want: false},
		{name: "normalized disabled", value: " OFF ", want: false},
		{name: "invalid is not enabled", value: "bogus", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, wafBootstrapEnabled(tt.value))
		})
	}
}

func TestNginxProvisionerEnabledNormalizesConfig(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "enabled", value: "nginx", want: true},
		{name: "normalized", value: " NGINX ", want: true},
		{name: "disabled", value: "", want: false},
		{name: "different provisioner", value: "apache", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, nginxProvisionerEnabled(tt.value))
		})
	}
}

func TestWAFBaseConfigUsesPackagedEngineDefaults(t *testing.T) {
	assert.Contains(t, wafBaseConfig, "Include /etc/nginx/modsecurity.conf\n",
		"the distro base config supplies body processors and parser-error handling")
	assert.NotContains(t, wafBaseConfig, "/usr/share/modsecurity-crs/unicode.mapping",
		"the CRS package does not ship a Unicode map at this path")
}

func TestWAFBaseConfigLimitsSensitiveAuditData(t *testing.T) {
	const prefix = "SecAuditLogParts "
	parts := ""
	for _, line := range strings.Split(wafBaseConfig, "\n") {
		if strings.HasPrefix(line, prefix) {
			parts = strings.TrimPrefix(line, prefix)
			break
		}
	}
	require.Equal(t, "AHZ", parts,
		"CSM needs transaction metadata and rule messages, not raw HTTP data")

	tests := []struct {
		name string
		part string
	}{
		{name: "request headers", part: "B"},
		{name: "request body", part: "C"},
		{name: "response body", part: "E"},
		{name: "response headers", part: "F"},
		{name: "uploaded file metadata", part: "J"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.NotContains(t, parts, tt.part)
		})
	}
}

func TestCSMRulePackUsesNonCRSRuleIDs(t *testing.T) {
	re := regexp.MustCompile(`id:(\d+)`)
	matches := re.FindAllSubmatch(csmRulePack, -1)
	require.NotEmpty(t, matches)

	seen := make(map[int]struct{}, len(matches))
	for _, match := range matches {
		id, err := strconv.Atoi(string(match[1]))
		require.NoError(t, err)
		assert.GreaterOrEqual(t, id, 1_900_000,
			"CSM rules must not use OWASP CRS's reserved 900000-999999 namespace")
		assert.LessOrEqual(t, id, 1_900_999,
			"CSM rules must stay in the agent's documented rule namespace")
		if _, duplicate := seen[id]; duplicate {
			assert.Failf(t, "duplicate rule ID", "rule ID %d appears more than once", id)
		}
		seen[id] = struct{}{}
	}
}

// ModSecurity v3 splits variable lists on "|" even inside a /regex/ selector,
// and the parse error fails every vhost that includes the pack.
func TestCSMRulePackSelectorsParseOnModSecurityV3(t *testing.T) {
	selectors := regexp.MustCompile(`[A-Z_]:/(.*?)/["|\s]`).FindAllStringSubmatch(string(csmRulePack), -1)
	require.NotEmpty(t, selectors)
	for _, selector := range selectors {
		assert.NotContains(t, selector[1], "|", "regex selector %q", selector[1])
	}
}

func TestCSMRulePackPathChecksIgnoreQueryStrings(t *testing.T) {
	tests := []struct {
		name      string
		want      string
		doNotWant string
	}{
		{
			name:      "LEVIATHAN extension",
			want:      `SecRule REQUEST_FILENAME "\.haxor$|\.cgix$"`,
			doNotWant: `SecRule REQUEST_URI "\.haxor$|\.cgix$"`,
		},
		{
			name:      "uploads PHP",
			want:      `SecRule REQUEST_FILENAME "/wp-content/uploads/.*\.php(?:/|$)"`,
			doNotWant: `SecRule REQUEST_URI "/wp-content/uploads/.*\.php"`,
		},
		{
			name:      "languages PHP",
			want:      `SecRule REQUEST_FILENAME "/wp-content/languages/(?:.*/)?[^/]*\.php$"`,
			doNotWant: `SecRule REQUEST_URI "/wp-content/languages/[^/]*\.php$"`,
		},
		{
			name:      "XML-RPC endpoint",
			want:      `SecRule REQUEST_FILENAME "@endsWith /xmlrpc.php"`,
			doNotWant: `SecRule REQUEST_URI "/xmlrpc\.php$"`,
		},
		{
			name:      "webshell filename",
			want:      `SecRule REQUEST_FILENAME "/(?:c99|r57|wso|alfa|b374k|h4x0r|shell|cmd|backdoor|webshell)\.php$"`,
			doNotWant: `SecRule REQUEST_URI "/(?:c99|r57|wso|alfa|b374k|h4x0r|shell|cmd|backdoor|webshell)\.php$"`,
		},
		{
			name:      "HTML form target",
			want:      `SecRule REQUEST_FILENAME "\.html$"`,
			doNotWant: `SecRule REQUEST_URI "\.html$"`,
		},
		{
			name:      "upgrade PHP",
			want:      `SecRule REQUEST_FILENAME "/wp-content/upgrade/.*\.php(?:/|$)"`,
			doNotWant: `SecRule REQUEST_URI "/wp-content/upgrade/.*\.php"`,
		},
		{
			name:      "WordPress login endpoint",
			want:      `SecRule REQUEST_FILENAME "@endsWith /wp-login.php"`,
			doNotWant: `SecRule REQUEST_URI "/wp-login\.php$"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Contains(t, string(csmRulePack), tt.want)
			assert.NotContains(t, string(csmRulePack), tt.doNotWant)
		})
	}

	for _, line := range strings.Split(string(csmRulePack), "\n") {
		if strings.HasPrefix(line, "SecRule REQUEST_URI ") {
			assert.Contains(t, line, "batch/v1",
				"only the REST batch rule should inspect REQUEST_URI because it deliberately matches a query route")
		}
	}
}

func TestCSMRulePackRateLimitsPOSTsPerRemoteAddress(t *testing.T) {
	pack := string(csmRulePack)
	assert.Contains(t, pack,
		`SecAction "id:1900000,phase:1,pass,nolog,t:none,setuid:%{REMOTE_ADDR}"`,
		"a dedicated collection must prevent CRS's IP-and-User-Agent key from weakening per-IP limits")

	tests := []struct {
		name string
		want string
	}{
		{
			name: "XML-RPC counter",
			want: "id:1900006,phase:1,pass,nolog,chain\"\n" +
				`SecRule REQUEST_FILENAME "@endsWith /xmlrpc.php" \` + "\n" +
				`    "t:none,t:urlDecodeUni,t:normalizePath,setvar:user.xmlrpc_count=+1,expirevar:user.xmlrpc_count=600"`,
		},
		{
			name: "XML-RPC enforcement",
			want: "SecRule USER:XMLRPC_COUNT \"@gt 10\" \\\n" +
				"    \"id:1900007,phase:1,deny,status:429,log,msg:'CSM: XML-RPC rate limit exceeded',\\\n" +
				"    chain\"\n" +
				"SecRule REQUEST_METHOD \"@streq POST\" \\\n" +
				"    \"chain\"\n" +
				`SecRule REQUEST_FILENAME "@endsWith /xmlrpc.php"`,
		},
		{
			name: "login counter",
			want: "id:1900113,phase:1,pass,nolog,chain\"\n" +
				`SecRule REQUEST_FILENAME "@endsWith /wp-login.php" \` + "\n" +
				`    "t:none,t:urlDecodeUni,t:normalizePath,setvar:user.wp_login_count=+1,expirevar:user.wp_login_count=300"`,
		},
		{
			name: "login enforcement",
			want: "SecRule USER:WP_LOGIN_COUNT \"@gt 10\" \\\n" +
				"    \"id:1900114,phase:1,deny,status:429,log,msg:'CSM VP: wp-login brute force rate limit',\\\n" +
				"    chain\"\n" +
				"SecRule REQUEST_METHOD \"@streq POST\" \\\n" +
				"    \"chain\"\n" +
				`SecRule REQUEST_FILENAME "@endsWith /wp-login.php"`,
		},
		{
			name: "REST batch counter",
			want: `setvar:user.batch_count=+1,expirevar:user.batch_count=60`,
		},
		{
			name: "REST batch enforcement",
			want: `SecRule USER:BATCH_COUNT "@gt 20"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Contains(t, pack, tt.want)
		})
	}
	assert.NotContains(t, pack, "setvar:ip.")
	assert.NotContains(t, pack, "SecRule IP:")
}

func TestCSMRulePackNormalizesRequestFilenames(t *testing.T) {
	ids := []string{
		"1900001", "1900002", "1900003", "1900004", "1900005", "1900006", "1900007", "1900008", "1900010",
		"1900100", "1900101", "1900102", "1900103", "1900104", "1900105", "1900107",
		"1900111", "1900113", "1900114", "1900115", "1900116",
		"1900120", "1900121", "1900127", "1900900",
		// The user enumeration path check lives in its flag rule; 1900112
		// denies on that flag.
		"1900130",
	}
	pack := string(csmRulePack)
	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			block := csmRuleBlock(t, pack, id)
			assert.Contains(t, block, "REQUEST_FILENAME")
			assert.Contains(t, block, "t:none,t:urlDecodeUni,t:normalizePath",
				"path protections must normalize encoded and dot-segment forms before matching")
		})
	}
}

func TestCSMRulePackAllowsNonceAuthenticatedUserAPI(t *testing.T) {
	block := csmRuleBlock(t, string(csmRulePack), "1900112")
	assert.Contains(t, block, `SecRule &REQUEST_HEADERS:Authorization "@eq 0"`)
	assert.Contains(t, block, `SecRule &REQUEST_HEADERS:X-WP-Nonce "@eq 0"`,
		"WordPress admin REST calls authenticate with a cookie and X-WP-Nonce rather than Authorization")
}

func TestCSMRulePackMatchesBothUserRouteForms(t *testing.T) {
	pack := string(csmRulePack)
	assert.Contains(t, csmRuleBlock(t, pack, "1900131"), "id:1900131,phase:1,pass,nolog,t:none,setvar:tx.csm_wp_user_route=1",
		"rest_route is already decoded by the query parser; decoding it again can forge the users route")
	assert.Contains(t, csmRuleBlock(t, pack, "1900112"), `SecRule TX:csm_wp_user_route "@eq 1"`,
		"one deny ID must cover the path and rest_route forms")
	for _, flag := range []string{"id:1900130,", "id:1900131,", "id:1900901,"} {
		assert.Less(t, strings.Index(pack, flag), strings.Index(pack, "id:1900112,"),
			"route flags must be set before the deny rule reads them")
	}
}

func TestCSMRulePackReadsFormRoutesBeforeDenying(t *testing.T) {
	pack := string(csmRulePack)
	form := csmRuleBlock(t, pack, "1900901")
	assert.Contains(t, form, "phase:2,pass,nolog,t:none,chain")
	assert.Contains(t, form, `SecRule REQUEST_METHOD "@streq POST"`)
	assert.Contains(t, form, `SecRule REQBODY_PROCESSOR "@rx ^(?:URLENCODED|MULTIPART)$"`)
	assert.Contains(t, form, `ARGS_POST:`)
	assert.Contains(t, form, "t:none,setvar:tx.csm_wp_user_route=1")
	assert.NotContains(t, form, "t:urlDecode")
	assert.NotContains(t, form, "t:normalizePath")
	assert.Contains(t, csmRuleBlock(t, pack, "1900112"), "phase:2,deny")
}

func TestCSMRulePackPatchesLiteSpeedRoleSimulation(t *testing.T) {
	pack := string(csmRulePack)
	for _, id := range []string{"1900128", "1900129"} {
		block := csmRuleBlock(t, pack, id)
		assert.Contains(t, block, "CVE-2024-28000")
		assert.Contains(t, block, `SecRule "REQUEST_COOKIES:/^litespeed[._\x20\[]hash$/"`)
	}
	assert.Contains(t, csmRuleBlock(t, pack, "1900128"),
		`SecRule TX:csm_wp_user_route|TX:csm_wp_admin_route "@eq 1"`)
	for _, id := range []string{"1900130", "1900131", "1900900"} {
		assert.Less(t, strings.Index(pack, "id:"+id+","), strings.Index(pack, "id:1900128,"))
	}
}

// CSM reads WAF denies on PHPanel nodes from the audit log, so an audit entry
// is what makes a deny count toward a firewall ban.
func TestCSMRulePackKeepsBrowserUploadProgressDeniesOutOfAuditLog(t *testing.T) {
	pack := string(csmRulePack)
	tool := csmRuleBlock(t, pack, "1900133")
	assert.Contains(t, tool, "deny,status:403,log")
	assert.NotContains(t, tool, "auditEngine")
	assert.NotContains(t, tool, "noauditlog")

	browser := csmRuleBlock(t, pack, "1900134")
	assert.True(t, strings.HasPrefix(browser, "SecRule REQUEST_METHOD"))
	assert.Contains(t, browser, "deny,status:403,log")
	assert.Contains(t, browser, `SecRule &REQUEST_HEADERS:Origin|&REQUEST_HEADERS:Sec-Fetch-Site "@gt 0"`,
		"DetectionOnly keeps evaluating after the tool match, so the browser exemption needs its own header check")
	starter, _, chained := strings.Cut(browser, "chain")
	require.True(t, chained)
	assert.NotContains(t, starter, "auditEngine")
	last := browser[strings.LastIndex(browser, "SecRule "):]
	assert.Contains(t, last, `SecRule ARGS_NAMES "@contains php_session_upload_progress"`)
	assert.Contains(t, last, "ctl:auditEngine=Off",
		"only a complete chain match may stop the audit entry; noauditlog alone still logs a relevant 403")
}

func TestCSMRulePackBlocksHTMLCredentialHarvesting(t *testing.T) {
	block := csmRuleBlock(t, string(csmRulePack), "1900010")
	assert.Contains(t, block, "deny,status:403,log")
	assert.NotContains(t, block, "pass,nolog")
	assert.NotContains(t, block, "setvar:tx.html_post_count",
		"a transient counter with no consumer does not detect or block anything")
}

func TestCSMRulePackTransformationsMatchOperatorCase(t *testing.T) {
	tests := []struct {
		name string
		id   string
		want string
	}{
		{
			name: "GSocket user agent",
			id:   "1900009",
			want: `t:none,t:lowercase`,
		},
		{
			name: "WP-Automatic SQL injection",
			id:   "1900100",
			want: `@rx (?:union\s+select|into\s+outfile|load_file|information_schema)`,
		},
		{
			name: "LayerSlider SQL injection",
			id:   "1900101",
			want: `@rx (?:union|select|insert|update|delete|drop|information_schema)`,
		},
		{
			name: "Ultimate Member SQL injection",
			id:   "1900104",
			want: `@rx (?:union|order\s+by.*,.*,|information_schema)`,
		},
	}

	pack := string(csmRulePack)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Contains(t, csmRuleBlock(t, pack, tt.id), tt.want)
		})
	}
}

func TestCSMRulePackTargetsAdvertisedCVEs(t *testing.T) {
	pack := string(csmRulePack)
	tests := []struct {
		name      string
		id        string
		want      string
		doNotWant string
	}{
		{
			name:      "LiteSpeed path traversal",
			id:        "1900103",
			want:      "CVE-2024-47637",
			doNotWant: "CVE-2024-4345",
		},
		{
			name:      "GiveWP object injection parameter",
			id:        "1900106",
			want:      `SecRule ARGS:give_title "@rx ^O:\d+:\""`,
			doNotWant: "ARGS:action",
		},
		{
			name:      "WP File Manager upload",
			id:        "1900107",
			want:      "CVE-2020-25213",
			doNotWant: "CVE-2024-3400",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			block := csmRuleBlock(t, pack, tt.id)
			assert.Contains(t, block, tt.want)
			assert.NotContains(t, block, tt.doNotWant)
		})
	}
}

func TestCSMRulePackMatchesVulnerableActionsExactly(t *testing.T) {
	tests := []struct {
		name   string
		id     string
		action string
	}{
		{name: "LayerSlider", id: "1900101", action: "ls_get_popup_markup"},
		{name: "Ultimate Member", id: "1900104", action: "um_get_members"},
	}

	pack := string(csmRulePack)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			block := csmRuleBlock(t, pack, tt.id)
			assert.Contains(t, block, `SecRule ARGS:action "@streq `+tt.action+`"`)
			assert.NotContains(t, block, `SecRule ARGS:action "`+tt.action+`"`,
				"literal action names must not be interpreted as regular expressions")
		})
	}
}

func csmRuleBlock(t *testing.T, pack, id string) string {
	t.Helper()
	marker := "id:" + id
	idAt := strings.Index(pack, marker)
	require.NotEqual(t, -1, idAt, "missing rule %s", id)
	start := strings.LastIndex(pack[:idAt], "SecRule ")
	require.NotEqual(t, -1, start, "missing SecRule for %s", id)

	end := len(pack)
	nextID := regexp.MustCompile(`id:\d+`).FindStringIndex(pack[idAt+len(marker):])
	if nextID != nil {
		nextIDAt := idAt + len(marker) + nextID[0]
		if nextRule := strings.LastIndex(pack[:nextIDAt], "SecRule "); nextRule > start {
			end = nextRule
		}
	}
	return pack[start:end]
}

func TestEnsureWAFCorrectsManagedFileMode(t *testing.T) {
	dir := t.TempDir()
	inst := &recordingInstaller{}
	layout := testWAFHostLayout(t)
	require.NoError(t, ensureWAFWithLayout(context.Background(), inst, "debian", dir, layout))

	path := filepath.Join(dir, "modsecurity.conf")
	require.NoError(t, os.Chmod(path, 0600))
	require.NoError(t, ensureWAFWithLayout(context.Background(), inst, "debian", dir, layout))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0644), info.Mode().Perm(),
		"bootstrap must restore nginx-readable permissions even when content is unchanged")
}

func TestEnsureWAFCorrectsManagedDirectoryMode(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))

	err := ensureWAFWithLayout(context.Background(), &recordingInstaller{}, "debian", dir, testWAFHostLayout(t))
	require.NoError(t, err)

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0755), info.Mode().Perm(),
		"bootstrap must restore a traversable mode on an existing managed tree")
}

func TestEnsureWAFRequiresInstalledPackageArtifacts(t *testing.T) {
	tests := []struct {
		name   string
		remove func(wafHostLayout) string
	}{
		{name: "nginx module config", remove: func(layout wafHostLayout) string { return layout.moduleConfig }},
		{name: "nginx module binary", remove: func(layout wafHostLayout) string { return layout.moduleBinary }},
		{name: "vendor base config", remove: func(layout wafHostLayout) string { return layout.vendorConfig }},
		{name: "unicode map", remove: func(layout wafHostLayout) string { return layout.unicodeMap }},
		{name: "CRS setup", remove: func(layout wafHostLayout) string { return layout.crsSetup }},
		{name: "CRS initialization rules", remove: func(layout wafHostLayout) string { return layout.crsInitRule }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			layout := testWAFHostLayout(t)
			missing := tt.remove(layout)
			require.NoError(t, os.Remove(missing))
			modsecDir := t.TempDir()

			err := ensureWAFWithLayout(context.Background(), &recordingInstaller{}, "debian", modsecDir, layout)

			require.ErrorContains(t, err, "WAF package artifact")
			assert.ErrorContains(t, err, missing)
			assert.NoFileExists(t, filepath.Join(modsecDir, wafReadyMarker),
				"an incomplete package install must not publish the readiness marker")
		})
	}
}

func TestEnsureWAFRejectsEmptyPackageArtifact(t *testing.T) {
	layout := testWAFHostLayout(t)
	require.NoError(t, os.WriteFile(layout.vendorConfig, nil, 0644))
	modsecDir := t.TempDir()

	err := ensureWAFWithLayout(context.Background(), &recordingInstaller{}, "debian", modsecDir, layout)

	require.ErrorContains(t, err, "WAF package artifact")
	assert.ErrorContains(t, err, "is empty")
	assert.NoFileExists(t, filepath.Join(modsecDir, wafReadyMarker))
}

func TestInvalidateWAFReadyMarker(t *testing.T) {
	tests := []struct {
		name       string
		withMarker bool
	}{
		{name: "published marker", withMarker: true},
		{name: "already absent"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, wafReadyMarker)
			if tt.withMarker {
				require.NoError(t, os.WriteFile(marker, []byte("ready\n"), 0644))
			}

			require.NoError(t, invalidateWAFReady(dir))
			assert.NoFileExists(t, marker)
		})
	}
}

func TestEnsureWAFInstallFailureInvalidatesExistingReadiness(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, wafReadyMarker)
	require.NoError(t, os.WriteFile(marker, []byte("ready\n"), 0644))
	inst := &recordingInstaller{err: assert.AnError}

	err := ensureWAFWithLayout(context.Background(), inst, "debian", dir, testWAFHostLayout(t))

	require.ErrorContains(t, err, "install WAF packages")
	assert.NoFileExists(t, marker,
		"a failed package transaction must fail closed because it may have changed installed artifacts")
}
