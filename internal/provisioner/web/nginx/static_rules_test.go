package nginx_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

const (
	releaseOne   = "3f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b11"
	releaseTwo   = "9a41c0de-1b2c-4d3e-8f4a-5b6c7d8e9f00"
	releaseThree = "5d2e7f10-3a4b-4c5d-9e6f-7a8b9c0d1e2f"
)

// fakeReleases answers Live from a table and counts the reads per site.
type fakeReleases struct {
	mu     sync.Mutex
	live   map[string]*nginx.LiveRelease
	err    map[string]error
	reads  map[string]int
	wanted []string
	// during runs inside Live, before it answers.
	during func(site string)
}

func newFakeReleases() *fakeReleases {
	return &fakeReleases{live: map[string]*nginx.LiveRelease{}, err: map[string]error{}, reads: map[string]int{}}
}

func (f *fakeReleases) Live(_ context.Context, _ *provisioner.TenantInfo, site, wanted string) (*nginx.LiveRelease, error) {
	f.mu.Lock()
	f.reads[site]++
	f.wanted = append(f.wanted, wanted)
	live, err, during := f.live[site], f.err[site], f.during
	f.mu.Unlock()
	if during != nil {
		during(site)
	}
	return live, err
}

func (f *fakeReleases) set(site string, live *nginx.LiveRelease, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.live[site], f.err[site] = live, err
}

func (f *fakeReleases) count(site string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads[site]
}

// staticNode is one node with a fake nginx: nginx -t fails, as the real one
// does, when a vhost includes a file that does not exist or when any config
// file holds the reject marker.
type staticNode struct {
	t         *testing.T
	root      string
	configDir string
	staticDir string
	acmeDir   string
	home      string
	releases  *fakeReleases
	plat      platform.Platform
	p         *nginx.Provisioner

	mu     sync.Mutex
	reject string
	// anonymous makes a refused rules file's message name no file, as a
	// refusal of the pass as a whole would.
	anonymous bool
	// outside makes nginx refuse the node's config for a reason no pass
	// has a hand in, such as a broken file of an operator in conf.d.
	outside     bool
	failReload  bool
	reloads     int
	validations int
	// missing lists the includes an nginx -t found absent.
	missing []string
	// test and reload, when set, run a real nginx in place of the fake.
	test, reload func() (platform.CmdResult, error)
	// clock is the provisioner's time.
	clock time.Time
	// unguard undoes the node guard of the current provisioner, if set.
	// Only the test's goroutine uses it.
	unguard func()
}

func newStaticNode(t *testing.T) *staticNode {
	t.Helper()
	root := t.TempDir()
	n := &staticNode{
		t:         t,
		root:      root,
		configDir: filepath.Join(root, "nginx", "sites-enabled"),
		staticDir: filepath.Join(root, "static"),
		acmeDir:   filepath.Join(root, "static-acme"),
		home:      filepath.Join(root, "home", "alice"),
		releases:  newFakeReleases(),
		clock:     time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
	}
	for _, dir := range []string{n.configDir, n.acmeDir, n.home, filepath.Join(root, "logrotate")} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
	}
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("getent", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{Stdout: args[len(args)-1] + ":x:1001:"}, nil
	})
	exec.Register("usermod", platform.CmdResult{}, nil)
	exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.validations++
		if n.test != nil {
			return n.test()
		}
		problem := n.checkConfig()
		if n.outside {
			problem = "unknown directive in conf.d/operator.conf"
		}
		if problem != "" {
			return platform.CmdResult{ExitCode: 1, Stderr: "nginx: [emerg] " + problem}, nil
		}
		return platform.CmdResult{}, nil
	})
	exec.RegisterFunc("systemctl", func([]string) (platform.CmdResult, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.failReload {
			return platform.CmdResult{ExitCode: 1, Stderr: "reload failed"}, nil
		}
		n.reloads++
		if n.reload != nil {
			return n.reload()
		}
		return platform.CmdResult{}, nil
	})
	n.plat = platform.NewDebianProvider("debian", "13", exec)
	n.p = n.newProvisioner()
	t.Cleanup(func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		assert.Empty(t, n.missing, "nginx -t must never find a static vhost without its rules file")
	})
	t.Cleanup(func() {
		if n.unguard != nil {
			n.unguard()
		}
	})
	return n
}

func (n *staticNode) now() time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.clock
}

func (n *staticNode) advance(d time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.clock = n.clock.Add(d)
}

// guard makes every nginx -t and reload on the node put back the current
// provisioner's missing rules files, as the agent does.
func (n *staticNode) guard() {
	if n.unguard != nil {
		n.unguard()
	}
	n.unguard = n.p.GuardStaticRules()
}

// restart replaces the provisioner with a new process's, guarded when the
// old one was.
func (n *staticNode) restart() {
	guarded := n.unguard != nil
	if guarded {
		n.unguard()
		n.unguard = nil
	}
	n.p = n.newProvisioner()
	if guarded {
		n.guard()
	}
}

// newProvisioner is the agent after a restart: same files, empty memory.
func (n *staticNode) newProvisioner() *nginx.Provisioner {
	p := newTestProvisioner(n.configDir, "/run/phpanel", filepath.Join(n.root, "certs"), n.plat).
		WithLogrotateDir(filepath.Join(n.root, "logrotate")).
		WithDomlogsDir(filepath.Join(n.root, "domlogs")).
		WithStaticDir(n.staticDir).
		WithStaticReleases(n.releases)
	nginx.SetStaticACMEBase(p, n.acmeDir)
	nginx.SetStaticClock(p, n.now)
	return p
}

// checkConfig is the fake nginx -t. The caller holds n.mu.
func (n *staticNode) checkConfig() string {
	entries, err := os.ReadDir(n.configDir)
	require.NoError(n.t, err)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(n.configDir, entry.Name()))
		require.NoError(n.t, err)
		if n.reject != "" && bytes.Contains(data, []byte(n.reject)) {
			return "rejected " + entry.Name()
		}
		for _, include := range includes(data) {
			if _, err := os.Stat(include); err != nil {
				n.missing = append(n.missing, include)
				return "open() " + include + " failed"
			}
			rules, err := os.ReadFile(include)
			require.NoError(n.t, err)
			if n.reject != "" && bytes.Contains(rules, []byte(n.reject)) {
				if n.anonymous {
					return "rejected an include"
				}
				return "rejected " + include
			}
		}
	}
	return ""
}

func includes(vhost []byte) []string {
	var out []string
	scanner := bufio.NewScanner(bytes.NewReader(vhost))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if path, ok := strings.CutPrefix(line, "include "); ok && strings.Contains(path, "/static/") {
			out = append(out, strings.TrimSuffix(path, ";"))
		}
	}
	return out
}

func (n *staticNode) set(f func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f()
}

func (n *staticNode) counts() (validations, reloads int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.validations, n.reloads
}

func (n *staticNode) tenant(domains ...provisioner.DomainInfo) *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: n.home, UID: 1001, GID: testTenantGID(),
		Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: domains,
	}
}

func (n *staticNode) provision(tenant *provisioner.TenantInfo) *provisioner.Result {
	n.t.Helper()
	result, err := n.p.Provision(context.Background(), tenant)
	require.NoError(n.t, err)
	return result
}

func (n *staticNode) rulesPath(site string) string {
	return filepath.Join(n.staticDir, site+".conf")
}

func (n *staticNode) vhostPath(domain string) string {
	return filepath.Join(n.configDir, domain+".conf")
}

// rules returns site's rules file without the line naming its account.
func (n *staticNode) rules(site string) string {
	n.t.Helper()
	_, rules := n.rulesFile(site)
	return rules
}

// owner returns the account site's rules file names, "" for none.
func (n *staticNode) owner(site string) string {
	n.t.Helper()
	owner, _ := n.rulesFile(site)
	return owner
}

func (n *staticNode) rulesFile(site string) (owner, rules string) {
	n.t.Helper()
	data, err := os.ReadFile(n.rulesPath(site))
	require.NoError(n.t, err)
	first, rest, _ := strings.Cut(string(data), "\n")
	if owner, ok := strings.CutPrefix(first, "# Account: "); ok {
		return owner, rest
	}
	return "", string(data)
}

func (n *staticNode) vhost(domain string) string {
	n.t.Helper()
	data, err := os.ReadFile(n.vhostPath(domain))
	require.NoError(n.t, err)
	return string(data)
}

func (n *staticNode) status(domain string) nginx.StaticStatus {
	return n.p.StaticStatus(domain)
}

func staticSite(name, site, release, mode string) provisioner.DomainInfo {
	return provisioner.DomainInfo{
		Name:         name,
		DocumentRoot: provisioner.StaticDocumentRoot(site),
		StaticSite:   &provisioner.StaticSiteInfo{SPAMode: mode, ReleaseID: release, Site: site},
	}
}

func plainSite(name string) provisioner.DomainInfo {
	return provisioner.DomainInfo{Name: name, DocumentRoot: "public_html"}
}

func parseConfig(t *testing.T, toml string) *siteconfig.Config {
	t.Helper()
	c, err := siteconfig.Parse([]byte(toml))
	require.NoError(t, err)
	return c
}

func renderRules(t *testing.T, e siteconfig.Effective) string {
	t.Helper()
	data, err := nginx.RenderStaticRules(e)
	require.NoError(t, err)
	return string(data)
}

const redirectConfig = `
[[redirects]]
from = "/old"
to = "/new"
`

func TestStaticRulesFirstPassReadsAndWrites(t *testing.T) {
	n := newStaticNode(t)
	cfg := parseConfig(t, redirectConfig)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: cfg, HTMLFiles: 3}, nil)
	// A rules file the agent wrote before it restarted, from another version.
	require.NoError(t, os.MkdirAll(n.staticDir, 0o755))
	require.NoError(t, os.WriteFile(n.rulesPath("site.example"), []byte("# from before\n"), 0o644))
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))

	result := n.provision(tenant)
	assert.Equal(t, 1, n.releases.count("site.example"))
	assert.Equal(t, []string{releaseOne}, n.releases.wanted, "the panel's release is passed on")
	want := siteconfig.Resolve(cfg, siteconfig.ModeAuto, 3)
	assert.Equal(t, renderRules(t, want), n.rules("site.example"))
	assert.Contains(t, n.vhost("site.example"), "include "+n.rulesPath("site.example")+";")
	assert.Contains(t, result.Messages, "static site rules reconciled: site.example")
	assert.Equal(t, nginx.StaticStatus{Configured: true, Loaded: true, Effective: want}, n.status("site.example"))

	_, reloads := n.counts()
	result = n.provision(tenant)
	assert.Equal(t, 1, n.releases.count("site.example"), "a converged pass reads nothing")
	assert.Zero(t, result.Changed)
	_, after := n.counts()
	assert.Equal(t, reloads, after)
}

func TestStaticRulesModeChangeDoesNotReadAgain(t *testing.T) {
	n := newStaticNode(t)
	cfg := parseConfig(t, redirectConfig)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: cfg, HTMLFiles: 3}, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)
	require.NotContains(t, n.rules("site.example"), "try_files /index.html")

	tenant.Domains[0].StaticSite.SPAMode = "on"
	result := n.provision(tenant)
	assert.Equal(t, 1, n.releases.count("site.example"))
	assert.Positive(t, result.Changed)
	want := siteconfig.Resolve(cfg, siteconfig.ModeOn, 3)
	assert.Equal(t, renderRules(t, want), n.rules("site.example"))
	assert.Equal(t, siteconfig.SourcePanel, n.status("site.example").Effective.SPASource)
}

func TestStaticRulesWithoutLiveVersion(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", nil, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", "", "auto"))
	n.provision(tenant)
	want := siteconfig.Resolve(nil, siteconfig.ModeAuto, 0)
	assert.Equal(t, renderRules(t, want), n.rules("site.example"))
	assert.Equal(t, nginx.StaticStatus{Configured: true, Loaded: true, Effective: want}, n.status("site.example"))
}

// A value of 2,000 quotes is valid in the file, but nginx could not read
// the token once every quote is escaped.
func refusedConfig(t *testing.T) *siteconfig.Config {
	t.Helper()
	return parseConfig(t, "[[headers]]\nfor = \"/*\"\nvalues = { X-Q = '"+strings.Repeat(`"`, 2000)+"' }\n")
}

// TestStaticRulesKeptWhenTheLiveVersionCannotBeUsed covers every reason the
// live version's rules cannot be written: the rules on disk stay, or the
// ones without a file are written when there are none, Warning says so and
// the pass succeeds. The next pass reads again and heals.
func TestStaticRulesKeptWhenTheLiveVersionCannotBeUsed(t *testing.T) {
	const injected = "line 3: \"to\"\nSTOLEN=1 \x1b[31m"
	for _, tc := range []struct {
		name    string
		live    func(t *testing.T) (*nginx.LiveRelease, error)
		warning string
		// htmlFiles is what the rules without a file decide on.
		htmlFiles int
		// logged is set when the cause carries customer text into the log.
		logged bool
	}{
		{
			name: "invalid kept file",
			live: func(*testing.T) (*nginx.LiveRelease, error) {
				return &nginx.LiveRelease{ID: releaseTwo, ConfigErr: errors.New(injected), HTMLFiles: 1}, nil
			},
			warning:   "pidgin.toml of the live version is invalid",
			htmlFiles: 1,
			logged:    true,
		},
		{
			name: "refused by the renderer",
			live: func(t *testing.T) (*nginx.LiveRelease, error) {
				return &nginx.LiveRelease{ID: releaseTwo, Config: refusedConfig(t), HTMLFiles: 1}, nil
			},
			warning:   "pidgin.toml of the live version is invalid",
			htmlFiles: 1,
		},
		{
			name: "worker failure",
			live: func(*testing.T) (*nginx.LiveRelease, error) {
				return nil, errors.New("site worker: " + injected)
			},
			warning: "The live version could not be read",
			logged:  true,
		},
		{
			name: "timeout",
			live: func(*testing.T) (*nginx.LiveRelease, error) {
				return nil, context.DeadlineExceeded
			},
			warning: "The live version could not be read",
		},
	} {
		t.Run(tc.name+" keeps the rules on disk", func(t *testing.T) {
			logs := captureLogs(t)
			n := newStaticNode(t)
			cfg := parseConfig(t, redirectConfig)
			n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: cfg}, nil)
			tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
			n.provision(tenant)
			before := n.rules("site.example")

			live, err := tc.live(t)
			n.releases.set("site.example", live, err)
			tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
			n.provision(tenant)
			assert.Equal(t, before, n.rules("site.example"), "the rules in force stay")
			status := n.status("site.example")
			assert.Contains(t, status.Warning, tc.warning)
			assert.Contains(t, status.Warning, "the rules in force stay")
			assert.Equal(t, siteconfig.Resolve(cfg, siteconfig.ModeAuto, 0), status.Effective)
			assert.True(t, status.Loaded)
			if tc.logged {
				logs.assertNoMessageHolds(t, "STOLEN")
			}

			// A pass reads again once the retry is due; once the version
			// can be used, its rules replace the kept ones and the warning
			// goes.
			reads := n.releases.count("site.example")
			fixed := parseConfig(t, "spa = true\n")
			n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: fixed}, nil)
			n.provision(tenant)
			assert.Equal(t, reads, n.releases.count("site.example"), "not before the retry is due")
			n.advance(time.Minute)
			n.provision(tenant)
			assert.Equal(t, reads+1, n.releases.count("site.example"))
			want := siteconfig.Resolve(fixed, siteconfig.ModeAuto, 0)
			assert.Equal(t, renderRules(t, want), n.rules("site.example"))
			assert.Equal(t, nginx.StaticStatus{Configured: true, Loaded: true, Effective: want}, n.status("site.example"))
		})

		t.Run(tc.name+" without rules writes the ones without a file", func(t *testing.T) {
			n := newStaticNode(t)
			live, err := tc.live(t)
			n.releases.set("site.example", live, err)
			tenant := n.tenant(staticSite("site.example", "site.example", releaseTwo, "auto"))
			n.provision(tenant)
			want := siteconfig.Resolve(nil, siteconfig.ModeAuto, tc.htmlFiles)
			assert.Equal(t, renderRules(t, want), n.rules("site.example"))
			status := n.status("site.example")
			assert.Contains(t, status.Warning, tc.warning)
			assert.Contains(t, status.Warning, "the site is served without its rules")
			assert.Equal(t, want, status.Effective)
			assert.True(t, status.Configured)

			// The rules without a file follow a later panel mode change.
			tenant.Domains[0].StaticSite.SPAMode = "on"
			n.provision(tenant)
			assert.Equal(t, renderRules(t, siteconfig.Resolve(nil, siteconfig.ModeOn, tc.htmlFiles)), n.rules("site.example"))
		})
	}

	t.Run("without a reader", func(t *testing.T) {
		n := newStaticNode(t)
		n.p.WithStaticReleases(nil)
		tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "off"))
		n.provision(tenant)
		assert.Equal(t, renderRules(t, siteconfig.Resolve(nil, siteconfig.ModeOff, 0)), n.rules("site.example"))
		assert.Contains(t, n.status("site.example").Warning, "The live version could not be read")
	})
}

type capturedLogs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *capturedLogs) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

// captureLogs routes slog's default logger into a buffer until the test ends.
func captureLogs(t *testing.T) *capturedLogs {
	t.Helper()
	c := &capturedLogs{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(c, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return c
}

// assertNoMessageHolds checks that customer text reached the logs only as
// an attribute value, never in a message.
func (c *capturedLogs) assertNoMessageHolds(t *testing.T, text string) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := false
	for _, line := range strings.Split(strings.TrimSpace(c.buf.String()), "\n") {
		if line == "" {
			continue
		}
		var record map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &record), line)
		msg, _ := record["msg"].(string)
		assert.NotContains(t, msg, text)
		if strings.Contains(line, text) {
			seen = true
		}
	}
	assert.True(t, seen, "the cause is logged as an attribute")
}

// refusedRules is a version whose rules the fake nginx refuses.
func refusedRules(t *testing.T) *siteconfig.Config {
	t.Helper()
	return parseConfig(t, "[[headers]]\nfor = \"/*\"\nvalues = { X-Mark = \"REJECTED-MARKER\" }\n")
}

// TestStaticRulesRefusedByNginxNeverFailAPass proves a version whose rules
// nginx refuses never fails the account's passes, at any interval: each pass
// falls back to the rules in force and applies its other changes, Warning
// says so, and the version is tried again after 1 minute, then twice as
// long each time up to an hour. A new version that nginx accepts ends it.
func TestStaticRulesRefusedByNginxNeverFailAPass(t *testing.T) {
	for _, every := range []time.Duration{time.Minute, 30 * time.Minute} {
		t.Run("one pass every "+every.String(), func(t *testing.T) {
			n := newStaticNode(t)
			n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
			tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
			n.provision(tenant)
			rulesBefore, statusBefore := n.rules("site.example"), n.status("site.example")

			n.set(func() { n.reject = "REJECTED-MARKER" })
			n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
			tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
			reads, backoff, due := n.releases.count("site.example"), time.Duration(0), time.Duration(0)
			for at, pass := time.Duration(0), 0; at <= 6*time.Hour; at, pass = at+every, pass+1 {
				if at >= due {
					reads++
					backoff = min(max(2*backoff, time.Minute), time.Hour)
					due = at + backoff
				}
				// Every pass carries another change of the account.
				alias := fmt.Sprintf("www%d.site.example", pass)
				tenant.Domains[0].Aliases = []string{alias}
				n.provision(tenant)
				require.Equal(t, reads, n.releases.count("site.example"), "reads at %s", at)
				require.Contains(t, n.vhost("site.example"), alias, "the pass's other changes are applied")
				require.Equal(t, rulesBefore, n.rules("site.example"), "the rules in force stay")
				status := n.status("site.example")
				require.Contains(t, status.Warning, "nginx refused the rules of the live version")
				require.Equal(t, statusBefore.Effective, status.Effective)
				require.True(t, status.Loaded)
				n.advance(every)
			}

			// The first pass after a new version that nginx accepts applies it.
			fixed := parseConfig(t, "spa = true\n")
			n.releases.set("site.example", &nginx.LiveRelease{ID: releaseThree, Config: fixed}, nil)
			tenant.Domains[0].StaticSite.ReleaseID = releaseThree
			n.provision(tenant)
			want := siteconfig.Resolve(fixed, siteconfig.ModeAuto, 0)
			assert.Equal(t, renderRules(t, want), n.rules("site.example"))
			assert.Equal(t, nginx.StaticStatus{Configured: true, Loaded: true, Effective: want}, n.status("site.example"))

			// Accepted rules start the wait over: a later refusal retries
			// after a minute again.
			n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
			tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
			n.provision(tenant)
			reads = n.releases.count("site.example")
			n.advance(time.Minute)
			n.provision(tenant)
			assert.Equal(t, reads+1, n.releases.count("site.example"))
		})
	}

	t.Run("a new site falls back to the rules without a file", func(t *testing.T) {
		n := newStaticNode(t)
		n.set(func() { n.reject = "REJECTED-MARKER" })
		n.releases.set("new.example", &nginx.LiveRelease{ID: releaseOne, Config: refusedRules(t)}, nil)
		n.provision(n.tenant(staticSite("new.example", "new.example", releaseOne, "auto")))
		assert.Equal(t, renderRules(t, siteconfig.Resolve(nil, siteconfig.ModeAuto, 0)), n.rules("new.example"))
		status := n.status("new.example")
		assert.Contains(t, status.Warning, "nginx refused the rules of the live version")
		assert.Contains(t, status.Warning, "the site is served without its rules")
		assert.True(t, status.Loaded)
	})
}

// TestStaticRulesRefusedForOneSiteOnly proves a refusal holds back only the
// site whose rules nginx named: a healthy site changed in the same pass gets
// its new rules at once, and one refused only once gets them at its retry,
// within the hour, without anything else changing.
func TestStaticRulesRefusedForOneSiteOnly(t *testing.T) {
	n := newStaticNode(t)
	for _, site := range []string{"a.example", "b.example"} {
		n.releases.set(site, &nginx.LiveRelease{ID: releaseOne}, nil)
	}
	tenant := n.tenant(
		staticSite("a.example", "a.example", releaseOne, "auto"),
		staticSite("b.example", "b.example", releaseOne, "auto"),
	)
	n.provision(tenant)
	keptB := n.rules("b.example")

	healthy := parseConfig(t, redirectConfig)
	n.set(func() { n.reject = "REJECTED-MARKER" })
	n.releases.set("a.example", &nginx.LiveRelease{ID: releaseTwo, Config: healthy}, nil)
	n.releases.set("b.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
	for i := range tenant.Domains {
		tenant.Domains[i].StaticSite.ReleaseID = releaseTwo
	}
	n.provision(tenant)
	assert.Equal(t, renderRules(t, siteconfig.Resolve(healthy, siteconfig.ModeAuto, 0)), n.rules("a.example"))
	assert.Empty(t, n.status("a.example").Warning)
	assert.Equal(t, keptB, n.rules("b.example"))
	assert.Contains(t, n.status("b.example").Warning, "nginx refused")

	// A refusal of a healthy site's rules that does not last: it gets them
	// at its retry, while every pass in between succeeds.
	n.set(func() { n.reject = "spa-once" })
	n.releases.set("a.example", &nginx.LiveRelease{ID: releaseThree, Config: parseConfig(t, "spa = true\n[[headers]]\nfor = \"/*\"\nvalues = { X-Once = \"spa-once\" }\n")}, nil)
	tenant.Domains[0].StaticSite.ReleaseID = releaseThree
	n.provision(tenant)
	assert.Contains(t, n.status("a.example").Warning, "nginx refused")
	n.set(func() { n.reject = "" })
	for i := 0; i < 59 && n.status("a.example").Warning != ""; i++ {
		n.advance(time.Minute)
		n.provision(tenant)
	}
	assert.Contains(t, n.rules("a.example"), "X-Once")
	assert.Empty(t, n.status("a.example").Warning)
}

// refusedTogether provisions sites, the first and the others broken names
// broken and the rest healthy, whose new versions nginx refuses in one pass
// without naming a file: every one of them is held back.
func refusedTogether(t *testing.T, n *staticNode, sites []string, broken ...string) (*provisioner.TenantInfo, *siteconfig.Config) {
	t.Helper()
	var domains []provisioner.DomainInfo
	for _, site := range sites {
		n.releases.set(site, &nginx.LiveRelease{ID: releaseOne}, nil)
		domains = append(domains, staticSite(site, site, releaseOne, "auto"))
	}
	tenant := n.tenant(domains...)
	n.provision(tenant)

	healthy := parseConfig(t, redirectConfig)
	n.set(func() { n.reject, n.anonymous = "REJECTED-MARKER", true })
	for i, site := range sites {
		cfg := healthy
		if i == 0 || slices.Contains(broken, site) {
			cfg = refusedRules(t)
		}
		n.releases.set(site, &nginx.LiveRelease{ID: releaseTwo, Config: cfg}, nil)
		tenant.Domains[i].StaticSite.ReleaseID = releaseTwo
	}
	checks, reloads := n.counts()
	n.provision(tenant)
	for _, site := range sites {
		require.Contains(t, n.status(site).Warning, "nginx refused")
	}
	n.assertPassCost(checks, reloads)
	return tenant, healthy
}

// assertPassCost checks that the pass since checks and reloads ran nginx -t
// at most 9 times, one check and 8 more, and reloaded at most once.
func (n *staticNode) assertPassCost(checks, reloads int) {
	n.t.Helper()
	nowChecks, nowReloads := n.counts()
	assert.LessOrEqual(n.t, nowChecks-checks, 9, "nginx -t runs in one pass")
	assert.LessOrEqual(n.t, nowReloads-reloads, 1, "reloads in one pass")
}

// TestStaticRetriesShareOnePass proves the first pass in which held back
// versions are due tries every one of them, each on its own: healthy sites
// held back together with a broken one all get their rules in that pass,
// with one reload, while the broken one keeps backing off.
func TestStaticRetriesShareOnePass(t *testing.T) {
	for _, every := range []time.Duration{time.Minute, 30 * time.Minute} {
		t.Run("one pass every "+every.String(), func(t *testing.T) {
			n := newStaticNode(t)
			sites := []string{"a.example", "b.example", "c.example", "d.example"}
			tenant, healthy := refusedTogether(t, n, sites)
			keptA := n.rules("a.example")

			n.advance(every)
			checks, reloads := n.counts()
			n.provision(tenant)
			n.assertPassCost(checks, reloads)
			nowChecks, nowReloads := n.counts()
			assert.Equal(t, 1, nowReloads-reloads)
			// One check and its recheck for the broken site, one each for
			// the healthy ones.
			assert.Equal(t, 5, nowChecks-checks)
			for _, site := range sites[1:] {
				assert.Equal(t, renderRules(t, siteconfig.Resolve(healthy, siteconfig.ModeAuto, 0)), n.rules(site), site)
				assert.Empty(t, n.status(site).Warning, site)
				assert.True(t, n.status(site).Loaded, site)
			}
			assert.Equal(t, keptA, n.rules("a.example"))
			assert.Contains(t, n.status("a.example").Warning, "nginx refused")

			// The broken site keeps backing off: over six hours it is
			// tried at most once per retry of 2, 4, ... 60 minutes.
			reads := n.releases.count("a.example")
			for range int(6 * time.Hour / every) {
				n.advance(every)
				checks, reloads := n.counts()
				n.provision(tenant)
				n.assertPassCost(checks, reloads)
			}
			assert.LessOrEqual(t, n.releases.count("a.example")-reads, 12)
			assert.Equal(t, keptA, n.rules("a.example"))
		})
	}
}

// TestStaticRetriesBeyondTheCheckLimit proves a pass stops trying held back
// versions once 8 more nginx -t would be exceeded, and that the next pass
// goes on with the ones left.
func TestStaticRetriesBeyondTheCheckLimit(t *testing.T) {
	n := newStaticNode(t)
	sites := []string{"a.example"}
	for i := range 11 {
		sites = append(sites, fmt.Sprintf("h%02d.example", i))
	}
	tenant, healthy := refusedTogether(t, n, sites)
	want := renderRules(t, siteconfig.Resolve(healthy, siteconfig.ModeAuto, 0))
	done := func() (count int) {
		for _, site := range sites[1:] {
			if n.status(site).Warning == "" {
				require.Equal(t, want, n.rules(site), site)
				count++
			}
		}
		return count
	}

	n.advance(time.Minute)
	checks, reloads := n.counts()
	n.provision(tenant)
	n.assertPassCost(checks, reloads)
	first := done()
	assert.Positive(t, first)
	assert.Less(t, first, len(sites)-1, "more sites than one pass may try")

	// The next pass, before the broken site is due again, goes on.
	checks, reloads = n.counts()
	n.provision(tenant)
	n.assertPassCost(checks, reloads)
	assert.Equal(t, len(sites)-1, done())
	assert.Contains(t, n.status("a.example").Warning, "nginx refused")
}

// TestStaticRefusedRetryWithAnotherFailure proves a pass that fails for a
// reason of its own leaves a held back version as it was: its warning
// stays, it is not tried in that pass and its wait does not change. Once
// the other cause is gone, the retry runs when due.
func TestStaticRefusedRetryWithAnotherFailure(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne}, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"), plainSite("plain.example"))
	n.provision(tenant)
	kept := n.rules("site.example")

	n.set(func() { n.reject = "bad-marker" })
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: parseConfig(t, "[[headers]]\nfor = \"/*\"\nvalues = { X-Mark = \"bad-marker\" }\n")}, nil)
	tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
	n.provision(tenant)
	require.Contains(t, n.status("site.example").Warning, "nginx refused")

	// Due from now on, but every pass fails on an alias.
	tenant.Domains[1].Aliases = []string{"bad-marker.plain.example"}
	for i := range 3 {
		n.advance(30 * time.Minute)
		checks, _ := n.counts()
		_, err := n.p.Provision(context.Background(), tenant)
		require.ErrorIs(t, err, nginx.ErrConfigReverted, "pass %d", i)
		nowChecks, _ := n.counts()
		assert.Equal(t, 2, nowChecks-checks, "pass %d: the check and its recheck, no retry", i)
		assert.Contains(t, n.status("site.example").Warning, "nginx refused", "pass %d", i)
		assert.Equal(t, kept, n.rules("site.example"))
	}

	// The alias goes: the retry runs at once, as it was due, and backs
	// off from where it was.
	tenant.Domains[1].Aliases = nil
	checks, _ := n.counts()
	n.provision(tenant)
	nowChecks, _ := n.counts()
	assert.Equal(t, 2, nowChecks-checks, "nothing else changed: the retry and its recheck")
	assert.Contains(t, n.status("site.example").Warning, "nginx refused")
	checks, _ = n.counts()
	n.advance(time.Minute)
	n.provision(tenant)
	nowChecks, _ = n.counts()
	assert.Equal(t, 0, nowChecks-checks, "the next retry is 2 minutes away")
	n.advance(time.Minute)
	n.set(func() { n.reject = "" })
	n.provision(tenant)
	assert.Contains(t, n.rules("site.example"), "X-Mark")
	assert.Empty(t, n.status("site.example").Warning)
}

// TestStaticRefusalNamesTheWholePath proves a refused rules file is the one
// whose whole path nginx printed, not one whose path begins the same way.
func TestStaticRefusalNamesTheWholePath(t *testing.T) {
	n := newStaticNode(t)
	sites := []string{"a.example", "a.example.conf.x"}
	for _, site := range sites {
		n.releases.set(site, &nginx.LiveRelease{ID: releaseOne}, nil)
	}
	tenant := n.tenant(staticSite(sites[0], sites[0], releaseOne, "auto"), staticSite(sites[1], sites[1], releaseOne, "auto"))
	n.provision(tenant)

	healthy := parseConfig(t, redirectConfig)
	n.set(func() { n.reject = "REJECTED-MARKER" })
	n.releases.set(sites[0], &nginx.LiveRelease{ID: releaseTwo, Config: healthy}, nil)
	n.releases.set(sites[1], &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
	for i := range tenant.Domains {
		tenant.Domains[i].StaticSite.ReleaseID = releaseTwo
	}
	n.provision(tenant)
	assert.Equal(t, renderRules(t, siteconfig.Resolve(healthy, siteconfig.ModeAuto, 0)), n.rules(sites[0]))
	assert.Empty(t, n.status(sites[0]).Warning)
	assert.Contains(t, n.status(sites[1]).Warning, "nginx refused")
}

// TestStaticRefusalLoggedOnceCured proves the log blames a static site only
// when holding its rules back cured the refusal.
func TestStaticRefusalLoggedOnceCured(t *testing.T) {
	const blame = "nginx refused a static site's rules; they stay held back"
	n := newStaticNode(t)
	logs := captureLogs(t)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne}, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)

	// Another cause: no site is blamed.
	n.set(func() { n.reject = "bad-alias" })
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: parseConfig(t, redirectConfig)}, nil)
	tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
	tenant.Domains[0].Aliases = []string{"bad-alias.site.example"}
	_, err := n.p.Provision(context.Background(), tenant)
	require.ErrorIs(t, err, nginx.ErrConfigReverted)
	assert.Zero(t, logs.count(blame))

	// The site's own rules: blamed once.
	tenant.Domains[0].Aliases = nil
	n.set(func() { n.reject = "REJECTED-MARKER" })
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseThree, Config: refusedRules(t)}, nil)
	tenant.Domains[0].StaticSite.ReleaseID = releaseThree
	n.provision(tenant)
	assert.Equal(t, 1, logs.count(blame))
}

func (c *capturedLogs) count(msg string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(c.buf.String()), "\n") {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) == nil && record["msg"] == msg {
			count++
		}
	}
	return count
}

// TestStaticRulesRefusalNotCausedByRules proves a refusal nginx does not
// lay on a rules file of the pass is that pass's error, and leaves no site
// marked: once it is fixed, the next pass applies the version at once.
func TestStaticRulesRefusalNotCausedByRules(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne}, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)

	n.set(func() { n.reject = "bad-alias" })
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: parseConfig(t, redirectConfig)}, nil)
	tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
	tenant.Domains[0].Aliases = []string{"bad-alias.site.example"}
	_, err := n.p.Provision(context.Background(), tenant)
	require.ErrorIs(t, err, nginx.ErrConfigReverted)
	assert.NotContains(t, n.vhost("site.example"), "bad-alias")
	warning := n.status("site.example").Warning
	assert.NotContains(t, warning, "nginx refused")
	assert.Contains(t, warning, "the rules in force stay", "the live version's rules are not in force")

	tenant.Domains[0].Aliases = nil
	n.provision(tenant)
	assert.Contains(t, n.rules("site.example"), "return 301")
	assert.Empty(t, n.status("site.example").Warning)

	// A new static domain whose vhost nginx rejects leaves neither file.
	bob := n.bob(staticSite("new.example", "new.example", releaseOne, "auto"))
	bob.Domains[0].Aliases = []string{"bad-alias.new.example"}
	n.releases.set("new.example", &nginx.LiveRelease{ID: releaseOne}, nil)
	_, err = n.p.Provision(context.Background(), bob)
	require.ErrorIs(t, err, nginx.ErrConfigReverted)
	assert.NoFileExists(t, n.vhostPath("new.example"))
	assert.NoFileExists(t, n.rulesPath("new.example"))
	assert.Equal(t, nginx.StaticStatus{}, n.status("new.example"))
}

// TestStaticRulesFollowTheVHosts covers removal: a parked domain that
// leaves keeps its target's rules, a site loses its rules file once no vhost
// includes it, and every domain that stops being static loses its
// challenge directory. nginx -t never sees a vhost without its rules.
func TestStaticRulesFollowTheVHosts(t *testing.T) {
	for _, restart := range []bool{false, true} {
		name := "same process"
		if restart {
			name = "after a restart"
		}
		t.Run(name, func(t *testing.T) {
			n := newStaticNode(t)
			for _, site := range []string{"a.example", "b.example"} {
				n.releases.set(site, &nginx.LiveRelease{ID: releaseOne}, nil)
			}
			for _, domain := range []string{"a.example", "parked.example", "b.example", "plain.example"} {
				require.NoError(t, os.MkdirAll(filepath.Join(n.acmeDir, domain, ".well-known", "acme-challenge"), 0o755))
			}
			a := staticSite("a.example", "a.example", releaseOne, "auto")
			parked := staticSite("parked.example", "a.example", releaseOne, "auto")
			b := staticSite("b.example", "b.example", releaseOne, "auto")
			tenant := n.tenant(a, parked, b, plainSite("plain.example"))
			n.provision(tenant)
			assert.NoDirExists(t, filepath.Join(n.acmeDir, "plain.example"), "a domain that is not static has no challenge directory")
			restartIf := func() {
				if restart {
					n.restart()
				}
			}

			restartIf()
			tenant = n.tenant(a, b, plainSite("plain.example"))
			tenant.RemovedDomains = []provisioner.DomainInfo{{Name: "parked.example"}}
			n.provision(tenant)
			assert.NoFileExists(t, n.vhostPath("parked.example"))
			assert.FileExists(t, n.rulesPath("a.example"), "the target still includes its rules")
			assert.NoDirExists(t, filepath.Join(n.acmeDir, "parked.example"))
			assert.DirExists(t, filepath.Join(n.acmeDir, "a.example"))
			assert.Equal(t, nginx.StaticStatus{}, n.status("parked.example"))

			restartIf()
			tenant = n.tenant(a, plainSite("b.example"), plainSite("plain.example"))
			n.provision(tenant)
			assert.NotContains(t, n.vhost("b.example"), n.rulesPath("b.example"))
			assert.NoFileExists(t, n.rulesPath("b.example"))
			assert.NoDirExists(t, filepath.Join(n.acmeDir, "b.example"))
			assert.Equal(t, nginx.StaticStatus{}, n.status("b.example"))

			restartIf()
			tenant = n.tenant(plainSite("b.example"), plainSite("plain.example"))
			tenant.RemovedDomains = []provisioner.DomainInfo{{Name: "a.example"}}
			n.provision(tenant)
			assert.NoFileExists(t, n.rulesPath("a.example"))
			assert.NoDirExists(t, filepath.Join(n.acmeDir, "a.example"))
			assert.Equal(t, nginx.StaticStatus{}, n.status("a.example"))
		})
	}
}

func TestStaticRulesReadOncePerSite(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne}, nil)
	tenant := n.tenant(
		staticSite("site.example", "site.example", releaseOne, "auto"),
		staticSite("parked.example", "site.example", releaseOne, "auto"),
		staticSite("other.example", "site.example", releaseOne, "auto"),
	)
	n.provision(tenant)
	assert.Equal(t, 1, n.releases.count("site.example"))
	for _, domain := range []string{"site.example", "parked.example", "other.example"} {
		assert.Contains(t, n.vhost(domain), "include "+n.rulesPath("site.example")+";")
		assert.True(t, n.status(domain).Loaded, domain)
	}
}

// TestStaticStatusLoaded proves Loaded follows the running nginx: only a
// successful reload while the static vhost is on disk sets it, a rejected
// change leaves what nginx kept, and a vhost that stops being static is not
// loaded any more.
func TestStaticStatusLoaded(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne}, nil)
	assert.Equal(t, nginx.StaticStatus{}, n.status("site.example"))

	n.set(func() { n.failReload = true })
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	_, err := n.p.Provision(context.Background(), tenant)
	require.Error(t, err)
	status := n.status("site.example")
	assert.True(t, status.Configured)
	assert.False(t, status.Loaded, "a failed reload did not load the vhost")

	// The SSL provisioner's reload counts as well.
	unlock := nginx.LockConfigMutation()
	n.p.NginxReloaded()
	unlock()
	assert.True(t, n.status("site.example").Loaded)

	n.set(func() { n.failReload = false })
	tenant.Domains = append(tenant.Domains, staticSite("parked.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)
	assert.True(t, n.status("site.example").Loaded)
	assert.True(t, n.status("parked.example").Loaded, "a parked domain has its own status")

	// nginx rejects the parked domain turning plain: it stays loaded.
	n.set(func() { n.reject = "parked-public" })
	tenant.Domains[1] = provisioner.DomainInfo{Name: "parked.example", DocumentRoot: "parked-public"}
	_, err = n.p.Provision(context.Background(), tenant)
	require.ErrorIs(t, err, nginx.ErrConfigReverted)
	assert.Equal(t, nginx.StaticStatus{Configured: true, Loaded: true, Effective: siteconfig.Resolve(nil, siteconfig.ModeAuto, 0)},
		n.status("parked.example"))

	// Accepted but not reloaded: no longer reported as loaded.
	n.set(func() { n.reject, n.failReload = "", true })
	_, err = n.p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Equal(t, nginx.StaticStatus{}, n.status("parked.example"))
	assert.True(t, n.status("site.example").Loaded)

	// Static again: loaded only after a reload that includes it again.
	tenant.Domains[1] = staticSite("parked.example", "site.example", releaseOne, "auto")
	_, err = n.p.Provision(context.Background(), tenant)
	require.Error(t, err)
	status = n.status("parked.example")
	assert.True(t, status.Configured)
	assert.False(t, status.Loaded)
	n.set(func() { n.failReload = false })
	n.provision(tenant)
	assert.True(t, n.status("parked.example").Loaded)
}

// TestStaticRulesRebuiltWhenMissing proves a pass rebuilds a rules file
// that went missing before nginx -t can see the vhost without it, from the
// live version when it can be read, else from what was last written, else
// from the rules without a file.
func TestStaticRulesRebuiltWhenMissing(t *testing.T) {
	n := newStaticNode(t)
	cfg := parseConfig(t, redirectConfig)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: cfg}, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)
	written := n.rules("site.example")

	require.NoError(t, os.Remove(n.rulesPath("site.example")))
	n.provision(tenant)
	assert.Equal(t, 1, n.releases.count("site.example"), "a missing file is no reason to read")
	assert.Equal(t, written, n.rules("site.example"), "it is rebuilt from the live version known")

	// A read that fails, then the file goes: the rules last written come
	// back at once, without waiting for the retry.
	n.releases.set("site.example", nil, errors.New("worker timed out"))
	tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
	n.provision(tenant)
	require.NoError(t, os.Remove(n.rulesPath("site.example")))
	n.provision(tenant)
	assert.Equal(t, 2, n.releases.count("site.example"))
	assert.Equal(t, written, n.rules("site.example"), "the rules last written come back")
	assert.Contains(t, n.status("site.example").Warning, "the rules in force stay")

	// After a restart nothing is remembered: the rules without a file.
	require.NoError(t, os.Remove(n.rulesPath("site.example")))
	n.restart()
	n.provision(tenant)
	assert.Equal(t, renderRules(t, siteconfig.Resolve(nil, siteconfig.ModeAuto, 0)), n.rules("site.example"))
	assert.Contains(t, n.status("site.example").Warning, "the site is served without its rules")
}

// TestStaticRulesAfterRestart proves a new agent process reads the live
// version once, rewrites nothing that is right and reports the vhost loaded
// after its first reload.
func TestStaticRulesAfterRestart(t *testing.T) {
	n := newStaticNode(t)
	cfg := parseConfig(t, redirectConfig)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: cfg}, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)

	n.restart()
	assert.Equal(t, nginx.StaticStatus{}, n.status("site.example"), "nothing is known before the first pass")
	_, reloads := n.counts()
	result := n.provision(tenant)
	assert.Zero(t, result.Changed)
	assert.Equal(t, 2, n.releases.count("site.example"))
	_, after := n.counts()
	assert.Equal(t, reloads+1, after, "the startup reload")
	assert.Equal(t, nginx.StaticStatus{Configured: true, Loaded: true, Effective: siteconfig.Resolve(cfg, siteconfig.ModeAuto, 0)},
		n.status("site.example"))
}

func TestStaticRulesSuspendResumeDeprovision(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
	require.NoError(t, os.MkdirAll(filepath.Join(n.acmeDir, "site.example"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(n.acmeDir, "parked.example"), 0o755))
	tenant := n.tenant(
		staticSite("site.example", "site.example", releaseOne, "auto"),
		staticSite("parked.example", "site.example", releaseOne, "auto"),
	)
	n.provision(tenant)
	ctx := context.Background()

	n.p = n.p.WithSuspendedDir(filepath.Join(n.root, "suspended"))
	_, err := n.p.Suspend(ctx, tenant)
	require.NoError(t, err)
	assert.NotContains(t, n.vhost("site.example"), n.rulesPath("site.example"))
	assert.NoFileExists(t, n.rulesPath("site.example"), "no vhost includes the rules while suspended")
	assert.Equal(t, nginx.StaticStatus{}, n.status("site.example"))

	_, err = n.p.Resume(ctx, tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, n.releases.count("site.example"))
	assert.Contains(t, n.rules("site.example"), "return 301")
	assert.True(t, n.status("parked.example").Loaded)

	_, err = n.p.Deprovision(ctx, tenant)
	require.NoError(t, err)
	assert.NoFileExists(t, n.vhostPath("site.example"))
	assert.NoFileExists(t, n.rulesPath("site.example"))
	assert.NoDirExists(t, filepath.Join(n.acmeDir, "site.example"))
	assert.NoDirExists(t, filepath.Join(n.acmeDir, "parked.example"))
	assert.Equal(t, nginx.StaticStatus{}, n.status("site.example"))
}

// TestStaticRulesBeforeEveryVHostOfAFailedPass proves a pass that fails
// after it wrote some vhosts already wrote their rules files.
func TestStaticRulesBeforeEveryVHostOfAFailedPass(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("a.example", &nginx.LiveRelease{ID: releaseOne}, nil)
	n.releases.set("b.example", &nginx.LiveRelease{ID: releaseOne}, nil)
	// The second vhost cannot be written.
	require.NoError(t, os.Mkdir(n.vhostPath("b.example"), 0o755))
	tenant := n.tenant(
		staticSite("a.example", "a.example", releaseOne, "auto"),
		staticSite("b.example", "b.example", releaseOne, "auto"),
	)
	_, err := n.p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, n.vhost("a.example"), "include "+n.rulesPath("a.example")+";")
	n.set(func() { assert.Empty(t, n.checkConfig(), "the node's config stays valid") })
	assert.False(t, n.status("a.example").Loaded)

	require.NoError(t, os.Remove(n.vhostPath("b.example")))
	n.provision(tenant)
	assert.True(t, n.status("a.example").Loaded)
	assert.True(t, n.status("b.example").Loaded)
	assert.Equal(t, 1, n.releases.count("a.example"), "what was read is kept for the retry")
}

// TestStaticRulesLastSwitchWins proves a pass applies its read only when
// nothing newer is known: a switch recorded while the worker read the old
// version wins over that read, and no worker runs under the config lock.
func TestStaticRulesLastSwitchWins(t *testing.T) {
	n := newStaticNode(t)
	oldConfig := parseConfig(t, redirectConfig)
	newConfig := parseConfig(t, "spa = true\n")
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: oldConfig}, nil)
	switched := &nginx.LiveRelease{ID: releaseTwo, Config: newConfig}
	n.releases.during = func(site string) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			nginx.NoteStaticSwitch(n.p, "alice", site, switched)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Live ran under the config lock")
		}
	}
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)
	want := siteconfig.Resolve(newConfig, siteconfig.ModeAuto, 0)
	assert.Equal(t, renderRules(t, want), n.rules("site.example"), "the switch outranks the read that began before it")
	assert.Equal(t, want, n.status("site.example").Effective)

	// The panel then names the switched version: nothing to read.
	n.releases.during = nil
	tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
	result := n.provision(tenant)
	assert.Equal(t, 1, n.releases.count("site.example"))
	assert.Zero(t, result.Changed)

	// A read that begins after a switch wins over it.
	nginx.NoteStaticSwitch(n.p, "alice", "site.example", &nginx.LiveRelease{ID: releaseOne, Config: oldConfig})
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: newConfig}, nil)
	tenant.Domains[0].StaticSite.ReleaseID = "c0ffee00-0000-4000-8000-000000000000"
	n.provision(tenant)
	assert.Equal(t, renderRules(t, want), n.rules("site.example"))
}

func TestStaticRulesFileMode(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne}, nil)
	n.provision(n.tenant(staticSite("site.example", "site.example", releaseOne, "auto")))
	info, err := os.Lstat(n.rulesPath("site.example"))
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o644), info.Mode().Perm())
	dir, err := os.Lstat(n.staticDir)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o755), dir.Mode().Perm())
}

// TestStaticRulesFollowADomainToAnotherSite proves a site's rules go when
// its last domain moves to another site, as when it leaves.
func TestStaticRulesFollowADomainToAnotherSite(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "same process", true: "after a restart"}[restart], func(t *testing.T) {
			n := newStaticNode(t)
			n.provision(n.tenant(
				staticSite("a.example", "a.example", releaseOne, "auto"),
				staticSite("www.example", "a.example", releaseOne, "auto"),
			))
			require.FileExists(t, n.rulesPath("a.example"))
			if restart {
				n.restart()
			}

			// The site leaves with its own domain; its last parked domain
			// moves to another site.
			tenant := n.tenant(
				staticSite("b.example", "b.example", releaseOne, "auto"),
				staticSite("www.example", "b.example", releaseOne, "auto"),
			)
			tenant.RemovedDomains = []provisioner.DomainInfo{{Name: "a.example"}}
			n.provision(tenant)
			assert.NoFileExists(t, n.rulesPath("a.example"))
			assert.FileExists(t, n.rulesPath("b.example"))
			assert.Contains(t, n.vhost("www.example"), "include "+n.rulesPath("b.example")+";")
		})
	}
}

func TestStaticPlaceholderTransitions(t *testing.T) {
	n := newStaticNode(t)
	n.guard()
	d := staticSite("x.ro", "x.ro", "", "auto")
	d.StaticSite.Placeholder = true
	n.provision(n.tenant(d))
	assert.Zero(t, n.releases.count("x.ro"))
	assert.NoFileExists(t, n.rulesPath("x.ro"))
	assert.False(t, n.status("x.ro").Loaded)

	d.StaticSite.Placeholder = false
	d.StaticSite.ReleaseID = releaseOne
	n.releases.set("x.ro", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
	n.provision(n.tenant(d))
	assert.FileExists(t, n.rulesPath("x.ro"))
	assert.True(t, n.status("x.ro").Loaded)
	d.StaticSite.Placeholder = true
	d.StaticSite.ReleaseID = ""
	n.provision(n.tenant(d))
	assert.NoFileExists(t, n.rulesPath("x.ro"))
	assert.False(t, n.status("x.ro").Loaded)
}

func TestStaticNodeSharesRequestZone(t *testing.T) {
	n := newStaticNode(t)
	n.p.WithSharedRequestZone(true).WithSuspendedDir(filepath.Join(n.root, "suspended"))
	d := staticSite("x.ro", "x.ro", releaseOne, "auto")
	d.Aliases = []string{"www.x.ro"}
	d.CanonicalName = "www.x.ro"
	n.releases.set("x.ro", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, "")}, nil)
	tenant := n.tenant(d)
	n.provision(tenant)
	conf := filepath.Join(n.root, "nginx", "conf.d")
	limits, err := os.ReadFile(filepath.Join(conf, "phpanel-limit-conn.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(limits), `limit_req_zone "$ph_account$binary_remote_addr" zone=phpanel_static:64m rate=60r/s;`)
	assert.NoFileExists(t, filepath.Join(conf, "phpanel-zone-alice.conf"))
	check := func() {
		vhost := n.vhost("x.ro")
		assert.NotContains(t, vhost, "zone=tenant_")
		assert.Equal(t, strings.Count(vhost, "server {"), strings.Count(vhost, "set $ph_account alice;"))
	}
	check()
	assert.Contains(t, n.vhost("x.ro"), "limit_req_status 429;")
	assert.Contains(t, n.vhost("x.ro"), "limit_conn_status 429;")
	assert.Contains(t, n.vhost("x.ro"), "limit_req zone=phpanel_static burst=100 nodelay;")
	d.StaticSite.Placeholder = true
	d.StaticSite.ReleaseID = ""
	n.provision(tenant)
	check()
	_, err = n.p.Suspend(t.Context(), tenant)
	require.NoError(t, err)
	check()
	assert.Contains(t, n.vhost("x.ro"), "server_name x.ro www.x.ro;")
}

func TestLoadedAccount(t *testing.T) {
	n := newStaticNode(t)
	n.p.WithSuspendedDir(filepath.Join(n.root, "suspended"))
	d := staticSite("site.example", "site.example", "", "auto")
	d.StaticSite.Placeholder = true
	tenant := n.tenant(d)
	n.provision(tenant)
	live := map[string]bool{"site.example": false}
	assert.Equal(t, live, n.p.LoadedAccount("t1"))
	assert.Empty(t, n.p.LoadedAccount("other"))
	n.set(func() { n.failReload = true })
	_, err := n.p.Suspend(t.Context(), tenant)
	require.Error(t, err)
	assert.Equal(t, live, n.p.LoadedAccount("t1"))
	n.set(func() { n.failReload = false })
	_, err = n.p.Suspend(t.Context(), tenant)
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{"site.example": true}, n.p.LoadedAccount("t1"))
	_, err = n.p.Deprovision(t.Context(), tenant)
	require.NoError(t, err)
	assert.Empty(t, n.p.LoadedAccount("t1"))
}

func TestStaticRoutingSnapshot(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, HTMLFiles: 1}, nil)
	n.provision(n.tenant(staticSite("site.example", "site.example", releaseOne, "auto")))
	names := []string{"site.example", "unknown.example"}
	require.Equal(t, []nginx.Routing{{Domain: "site.example", Release: releaseOne, Source: "auto"}}, n.p.StaticRouting("t1", "alice", names))
	require.Empty(t, n.p.StaticRouting("t2", "alice", names))
	require.Empty(t, n.p.StaticRouting("t1", "bob", names))
	require.Equal(t, 1, n.releases.count("site.example"))
}

// The assets kept of an earlier version are those nginx looks up in previous.
func TestHashedAssetMatchesNginx(t *testing.T) {
	broad := regexp.MustCompile(nginx.StaticBroadHash)
	for name, want := range map[string]bool{
		"assets/app-3f9a1c2b.js":         true,
		"assets/a/b/app-3f9a1c2b.js":     true,
		"assets/-3f9a1c2b.js":            true,
		"assets/my-settings.js":          true,
		"assets/app-3f9a_-2b.woff2":      true,
		"assets/app-3f9a1c2.js":          false,
		"assets/app-3f9a1c2b":            false,
		"assets/app-3f9a1c2b.min.js":     false,
		"assets/app-3f9a1c2b.js/x":       false,
		"assets/app-3f9a1c2b.js\n":       false,
		"assets/app.js":                  false,
		"Assets/app-3f9a1c2b.js":         false,
		"blog/assets/app-3f9a1c2b.js":    false,
		"_next/static/x":                 true,
		"_next/static/chunks/a b.js":     true,
		"_next/static":                   false,
		"_next/data/x.json":              false,
		"_astro/x.css":                   true,
		"_nuxt/entry.js":                 true,
		"_app/immutable/chunks/index.js": true,
		"_app/version.json":              false,
		"index.html":                     false,
		"":                               false,
	} {
		assert.Equal(t, want, broad.MatchString("/"+name), name)
		assert.Equal(t, want, sitefs.HashedAsset(name), name)
	}
}
