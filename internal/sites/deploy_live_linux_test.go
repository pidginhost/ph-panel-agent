package sites

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// TestMain runs the file worker when the live tests start this binary as
// one, with the arguments and the descriptor the agent gives its own. The
// worker's environment is fixed, so the arguments mark it.
func TestMain(m *testing.M) {
	if len(os.Args) < 2 || os.Args[1] != "--file-op" {
		os.Exit(m.Run())
	}
	flags := flag.NewFlagSet("file-worker-test", flag.ExitOnError)
	op := flags.String("file-op", "", "")
	base := flags.String("file-base-dir", "", "")
	if err := flags.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	err := underOrders(os.Stdin, os.Stdout, func(in io.Reader, out io.Writer) error {
		return files.RunWorker(in, out, *op, *base, "", "", "", 0, "", "", 0, 0, false)
	})
	if err != nil {
		_, _ = io.WriteString(os.Stderr, err.Error()+"\n")
		os.Exit(1)
	}
	os.Exit(0)
}

// liveWorkers is how many worker processes the live nginx has.
const liveWorkers = 2

// liveIDs are the system users and groups the live tests create for the
// accounts. nginx runs as www-data, which the provisioner puts in both groups.
var liveIDs = map[string]int{"alice": 2101, "bob": 2102}

// addAccounts creates the accounts' users as the agent does on a node, and
// removes them when the test ends. It takes over nobody's: use a disposable
// system.
func addAccounts(t *testing.T) {
	t.Helper()
	for name, id := range liveIDs {
		_, err := user.Lookup(name)
		require.ErrorAs(t, err, new(user.UnknownUserError), "this system has a user %s already", name)
		command(t, "useradd", "-U", "-M", "-u", strconv.Itoa(id), name)
		t.Cleanup(func() {
			command(t, "userdel", name)
			// userdel leaves a group with other members, as www-data is.
			if _, err := user.LookupGroup(name); err == nil {
				command(t, "groupdel", name)
			}
		})
	}
}

// runCommand gives the agent a real program of the system.
func runCommand(name string, args ...string) (platform.CmdResult, error) {
	var stdout, stderr strings.Builder
	cmd := exec.Command(name, args...) // #nosec G204 -- called with the provisioner's arguments for the test accounts
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		err = nil
	}
	return platform.CmdResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: cmd.ProcessState.ExitCode()}, err
}

func command(t *testing.T, name string, args ...string) {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 -- the test's own arguments
	require.NoError(t, err, "%s %v: %s", name, args, out)
}

// liveNode is a node with nothing faked between a call of SiteService and a
// visitor: the worker is a process that runs as the account, and nginx a
// real master with its workers.
type liveNode struct {
	*node
	p       *nginx.Provisioner
	log     string // what nginx wrote
	reloads atomic.Int32
}

func newLiveNode(t *testing.T) *liveNode {
	t.Helper()
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	if nginxBin == "" {
		t.Skip("set PHPANEL_TEST_NGINX to an nginx binary to test serving as Linux root")
	}
	require.Zero(t, os.Geteuid(), "root is needed to listen on port 80 and to drop privileges")

	addAccounts(t)
	worker := liveWorker(t)
	n := &liveNode{node: newNode(t)}
	for _, dir := range []string{filepath.Dir(n.root), n.root} {
		require.NoError(t, os.Chmod(dir, 0o755))
	}
	for user, id := range liveIDs {
		// As useradd leaves a home: closed to everyone but the group.
		require.NoError(t, os.Chown(n.home(user), id, id))
		require.NoError(t, os.Chmod(n.home(user), 0o750))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(n.root, "nginx", "sites-enabled"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(n.root, "logrotate"), 0o755))

	run := n.startNginx(nginxBin)
	executor := platform.NewMockExecutor()
	for _, name := range []string{"usermod", "getent"} {
		executor.RegisterFunc(name, func(args []string) (platform.CmdResult, error) { return runCommand(name, args...) })
	}
	executor.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) { return run("-t", "-q") })
	executor.RegisterFunc("systemctl", func([]string) (platform.CmdResult, error) {
		n.reloads.Add(1)
		return run("-s", "reload")
	})
	n.p = nginx.NewProvisioner(filepath.Join(n.root, "nginx", "sites-enabled"), "/run/phpanel", filepath.Join(n.root, "certs"),
		platform.NewDebianProvider("debian", "12", executor)).
		WithLogrotateDir(filepath.Join(n.root, "logrotate")).
		WithDomlogsDir(filepath.Join(n.root, "domlogs")).
		WithStaticDir(filepath.Join(n.root, "static"))
	t.Cleanup(n.p.GuardStaticRules())

	n.nginx, n.process, n.ids = n.p, worker, liveIDs
	n.restart()
	n.p.WithStaticReleases(n.svc.Releases())
	return n
}

// liveWorker is the agent's own client of the file worker. It starts this
// test binary, which the account must be able to reach: go test builds it in
// a folder only root can enter.
func liveWorker(t *testing.T) *files.WorkerClient {
	t.Helper()
	// A binary built with -race sleeps for a second before it exits, and the
	// switches of a group run one after the other.
	t.Setenv("GORACE", strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"))
	executable, err := os.Executable()
	require.NoError(t, err)
	for dir := filepath.Dir(executable); dir != "/"; dir = filepath.Dir(dir) {
		info, err := os.Stat(dir)
		require.NoError(t, err)
		if info.Mode()&0o001 != 0 {
			continue
		}
		require.True(t, strings.HasPrefix(dir, filepath.Join(os.TempDir(), "go-build")), "the account cannot enter %s", dir)
		require.NoError(t, os.Chmod(dir, info.Mode().Perm()|0o011)) // #nosec G302 -- the test's own build folder
	}
	worker, err := files.NewWorkerClient()
	require.NoError(t, err)
	return worker
}

// takePort80 waits for the live tests of other packages, which go test runs
// beside this one: they listen on port 80 as well. The nginx binary, which
// they share, is the lock.
func takePort80(t *testing.T, nginxBin string) {
	t.Helper()
	f, err := os.Open(nginxBin)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, f.Close()) })
	require.NoError(t, syscall.Flock(int(f.Fd()), syscall.LOCK_EX))
}

// startNginx starts a master over the node's config. run calls the binary on
// the same config.
func (n *liveNode) startNginx(nginxBin string) (run func(args ...string) (platform.CmdResult, error)) {
	t := n.t
	t.Helper()
	takePort80(t, nginxBin)
	prefix := filepath.Join(n.root, "nginx")
	conf := filepath.Join(prefix, "nginx.conf")
	require.NoError(t, os.WriteFile(conf, fmt.Appendf(nil, `user www-data;
worker_processes %[2]d;
pid %[1]s/nginx.pid;
error_log stderr notice;
events {}
http {
    access_log off;
    log_format phpanel_usage '$bytes_sent';
    client_body_temp_path %[1]s/client;
    proxy_temp_path %[1]s/proxy;
    fastcgi_temp_path %[1]s/fastcgi;
    uwsgi_temp_path %[1]s/uwsgi;
    scgi_temp_path %[1]s/scgi;
    include %[1]s/conf.d/*.conf;
    include %[1]s/sites-enabled/*.conf;
}
`, prefix, liveWorkers), 0o644))
	command := func(args ...string) *exec.Cmd {
		return exec.CommandContext(context.Background(), nginxBin, append(args, "-e", "stderr", "-p", prefix+"/", "-c", conf)...) // #nosec G204 -- test-only binary from the operator's environment
	}
	run = func(args ...string) (platform.CmdResult, error) {
		out, err := command(args...).CombinedOutput()
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return platform.CmdResult{ExitCode: exitErr.ExitCode(), Stderr: string(out)}, nil
		}
		return platform.CmdResult{Stderr: string(out)}, err
	}

	n.log = filepath.Join(n.root, "nginx-output.log")
	output, err := os.Create(n.log)
	require.NoError(t, err)
	master := command("-g", "daemon off;")
	master.Stdout, master.Stderr = output, output
	require.NoError(t, master.Start())
	t.Cleanup(func() {
		// Not SIGKILL: its workers would live on and keep the port.
		assert.NoError(t, master.Process.Signal(syscall.SIGTERM))
		assert.NoError(t, master.Wait())
		if t.Failed() {
			t.Logf("nginx output: %s", n.nginxLog())
		}
		assert.NoError(t, output.Close())
	})
	require.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(prefix, "nginx.pid"))
		return err == nil
	}, 30*time.Second, 20*time.Millisecond, "nginx must start")
	return run
}

func (n *liveNode) nginxLog() string {
	n.t.Helper()
	data, err := os.ReadFile(n.log)
	require.NoError(n.t, err)
	return string(data)
}

// checkLogs makes sure that nginx and its vhosts logged no trouble, such as
// a file the account's group may not read.
func (n *liveNode) checkLogs() {
	n.t.Helper()
	logs, err := filepath.Glob(filepath.Join(n.root, "domlogs", "*", "*-error.log"))
	require.NoError(n.t, err)
	require.NotEmpty(n.t, logs)
	for _, path := range append(logs, n.log) {
		data, err := os.ReadFile(path)
		require.NoError(n.t, err)
		for line := range strings.Lines(string(data)) {
			for _, level := range []string{"[warn]", "[error]", "[crit]", "[alert]", "[emerg]"} {
				assert.NotContains(n.t, line, level, path)
			}
		}
	}
}

// taken counts the reloads the master itself says it made.
func (n *liveNode) taken() int { return strings.Count(n.nginxLog(), "(SIGHUP) received") }

// settled reports whether every worker older than the last reload has stopped
// accepting. Until then one of them can answer, and it sends the visitor of a
// domain it does not know to the first site.
func (n *liveNode) settled() bool {
	return strings.Count(n.nginxLog(), "gracefully shutting down") >= n.taken()*liveWorkers
}

// serve makes sites, domains of user's account, static on the node and in
// the stored state, as a push of the panel does.
func (n *liveNode) serve(tenantID, user string, sites ...string) {
	n.t.Helper()
	info := &provisioner.TenantInfo{
		ID: tenantID, Username: user, HomeDir: n.home(user), UID: liveIDs[user], GID: liveIDs[user],
		Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
	}
	for _, site := range sites {
		info.Domains = append(info.Domains, provisioner.DomainInfo{
			Name: site, DocumentRoot: provisioner.StaticDocumentRoot(site),
			StaticSite: &provisioner.StaticSiteInfo{Site: site, SPAMode: "auto"},
		})
	}
	_, err := n.p.Provision(context.Background(), info)
	require.NoError(n.t, err)
	n.change(tenantID, func(a *agentv1.Tenant) {
		for _, d := range a.Domains {
			d.StaticSite = &agentv1.StaticSite{Site: d.Name, SpaMode: "auto"}
		}
	})
}

// publish uploads archive and returns the call that deploys it to site.
func (n *liveNode) publish(tenantID, site, releaseID string, archive []byte) func(context.Context) error {
	n.t.Helper()
	slot := n.upload(tenantID, archive)
	for path, mode := range map[string]fs.FileMode{"": 0o700, slot: 0o700, filepath.Join(slot, "archive"): 0o600} {
		info, err := os.Stat(filepath.Join(n.root, "staging", path))
		require.NoError(n.t, err)
		assert.Equal(n.t, mode, info.Mode().Perm(), "staging/%s", path)
		assert.Equal(n.t, [2]int{0, 0}, ownerOf(info), "staging/%s", path)
	}
	req := &agentv1.DeploySiteRequest{
		TenantId: tenantID, Domain: site, ReleaseId: releaseID, StagingId: slot, Sha256: sum(archive),
	}
	return func(ctx context.Context) error {
		resp, err := n.client.Deploy(ctx, req)
		if err != nil {
			return err
		}
		if resp.GetError() != nil {
			return fmt.Errorf("%s: %s", resp.GetError().GetCode(), resp.GetError().GetMessage())
		}
		if !resp.GetRelease().GetLive() {
			return errors.New("the version is not live")
		}
		return nil
	}
}

func releaseID(i int) string { return fmt.Sprintf("%08x-0000-4000-8000-000000000000", i) }

// visitor is one client with an address of its own: a vhost allows 30
// requests a second per address.
type visitor struct{ *http.Client }

func newVisitor(i int, keepAlive bool) visitor {
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(i))}}
	return visitor{&http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{DisableKeepAlives: !keepAlive, DialContext: dialer.DialContext},
	}}
}

func (v visitor) get(site, path string) (status int, body string, header http.Header, err error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1"+path, nil)
	if err != nil {
		return 0, "", nil, err
	}
	req.Host = site
	resp, err := v.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data), resp.Header, err
}

var scriptOf = regexp.MustCompile(`src="(/assets/[^"]+)"`)

// hashedSite is version i of a site: a page that names a script after its
// content, as the common build tools do.
func hashedSite(t *testing.T, i int) []byte {
	script := fmt.Sprintf("version(%d)", i)
	name := fmt.Sprintf("/assets/app-%x.js", sum([]byte(script))[:4])
	return zipOf(t, map[string]string{
		"index.html": fmt.Sprintf(`<script src="%s"></script><p>version(%d)</p>`, name, i), "about.html": "about",
		name[1:]:      script,
		"pidgin.toml": "[[headers]]\nfor = \"/*\"\nvalues = { X-Site = \"1\" }\n",
	})
}

// TestDeployUnderLoadWithLiveNginx has visitors load a page and then the
// script it names while a hundred versions go live. The script of a page
// loaded just before a switch is only in the version before by then.
func TestDeployUnderLoadWithLiveNginx(t *testing.T) {
	const deploys = 100
	n := newLiveNode(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	require.NoError(t, n.publish(alice, "example.com", releaseID(0), hashedSite(t, 0))(ctx))
	n.change(alice, func(a *agentv1.Tenant) { a.Domains = a.Domains[:1] })
	n.serve(alice, "alice", "example.com")
	require.Eventually(t, func() bool {
		status, _, _, err := newVisitor(250, false).get("example.com", "/")
		return err == nil && status == http.StatusOK
	}, 10*time.Second, 50*time.Millisecond, "nginx serves the first version")
	reloads, taken := n.reloads.Load(), n.taken()

	var requests, failures, fromPrevious atomic.Int64
	get := func(v visitor, path string) string {
		requests.Add(1)
		status, body, header, err := v.get("example.com", path)
		if err != nil || status != http.StatusOK || header.Get("X-Site") != "1" {
			failures.Add(1)
			t.Errorf("%s: status %d, body %q, error %v", path, status, body, err)
		}
		return body
	}
	page := func(v visitor) (script, version string) {
		body := get(v, "/")
		if m := scriptOf.FindStringSubmatch(body); m != nil {
			_, version, _ = strings.Cut(body, "<p>")
			return m[1], strings.TrimSuffix(version, "</p>")
		}
		failures.Add(1)
		t.Errorf("the page names no script: %q", body)
		return "/", ""
	}

	// live is the version whose deploy returned last. Each visitor counts
	// its rounds of a page and its script, and the next deploy waits for the
	// round that was under way: no round sees two of them.
	var live atomic.Int64
	var stop atomic.Bool
	var visitors sync.WaitGroup
	rounds := make([]atomic.Int64, 12)
	for i := range rounds {
		visitors.Go(func() {
			v := newVisitor(1+i, i%2 == 0)
			for !stop.Load() {
				script, version := page(v)
				time.Sleep(time.Duration(rand.IntN(80)) * time.Millisecond) // #nosec G404 -- spreads the requests
				old := version != fmt.Sprintf("version(%d)", live.Load())
				if body := get(v, script); body != version {
					failures.Add(1)
					t.Errorf("the script of %s is %q", version, body)
				} else if old {
					fromPrevious.Add(1)
				}
				rounds[i].Add(1)
				time.Sleep(70 * time.Millisecond)
			}
		})
	}
	start := time.Now()
	for i := 1; i <= deploys; i++ {
		deploy := n.publish(alice, "example.com", releaseID(i), hashedSite(t, i))
		// One visitor always has its page from before the switch and asks
		// for the script after it.
		slow := newVisitor(100+i%10, false)
		script, version := page(slow)
		require.Equal(t, fmt.Sprintf("version(%d)", i-1), version)
		require.NoError(t, deploy(ctx), "deploy %d", i)
		live.Store(int64(i))
		require.Equal(t, version, get(slow, script))
		_, version = page(slow)
		require.Equal(t, fmt.Sprintf("version(%d)", i), version, "the new page shows once the call returned")

		var before [12]int64
		for v := range rounds {
			before[v] = rounds[v].Load()
		}
		require.Eventually(t, func() bool {
			for v := range rounds {
				if rounds[v].Load() == before[v] {
					return false
				}
			}
			return true
		}, 30*time.Second, 5*time.Millisecond)
	}
	took := time.Since(start)
	stop.Store(true)
	visitors.Wait()

	assert.Zero(t, failures.Load())
	assert.Equal(t, reloads, n.reloads.Load(), "a deploy with the rules in force needs no reload")
	assert.Equal(t, taken, n.taken())
	t.Logf("%d deploys in %s: %d requests, %d failures, %d reloads; %d visitors' scripts came after a switch, and %d more on purpose",
		deploys, took.Round(time.Millisecond), requests.Load(), failures.Load(), n.reloads.Load()-reloads, fromPrevious.Load(), deploys)
	n.checkLogs()
	n.checkOwnedByAccounts("alice")
	versions, err := filepath.Glob(filepath.Join(n.siteDir(), "releases", "*-*-*-*-????????????"))
	require.NoError(t, err)
	assert.Len(t, versions, 2, "the live version and one rollback")
	left, err := os.ReadDir(filepath.Join(n.root, "staging"))
	require.NoError(t, err)
	assert.Empty(t, left, "uploads that stayed")
}

// ownerOf returns the user and the group a file belongs to.
func ownerOf(info fs.FileInfo) [2]int {
	st := info.Sys().(*syscall.Stat_t)
	return [2]int{int(st.Uid), int(st.Gid)}
}

// checkOwnedByAccounts makes sure that homes stayed closed to others, that
// each site belongs to its own account and none of it to root, and that
// nginx, in the account's group, can read all of it.
func (n *liveNode) checkOwnedByAccounts(users ...string) {
	n.t.Helper()
	for _, user := range users {
		own := [2]int{liveIDs[user], liveIDs[user]}
		info, err := os.Stat(n.home(user))
		require.NoError(n.t, err)
		assert.Equal(n.t, fs.FileMode(0o750), info.Mode().Perm(), n.home(user))
		assert.Equal(n.t, own, ownerOf(info), n.home(user))
		seen := 0
		require.NoError(n.t, filepath.WalkDir(filepath.Join(n.home(user), "sites"), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			seen++
			assert.Equal(n.t, own, ownerOf(info), path)
			switch {
			case d.IsDir():
				assert.Equal(n.t, fs.FileMode(0o755), info.Mode().Perm(), path)
			case d.Type().IsRegular():
				assert.Equal(n.t, fs.FileMode(0o644), info.Mode().Perm(), path)
			}
			assert.NotContains(n.t, d.Name(), ".tmp")
			return nil
		}))
		assert.Greater(n.t, seen, 5, user)
	}
}

// TestNeighbourUndisturbedByRuleChanges has visitors of one account's site
// open a connection for every request while fifty sites of another go live
// with other rules, all at once.
func TestNeighbourUndisturbedByRuleChanges(t *testing.T) {
	const changing = 50
	n := newLiveNode(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	sites := make([]string, changing)
	for i := range sites {
		sites[i] = fmt.Sprintf("s%02d.example", i)
	}
	n.change(alice, func(a *agentv1.Tenant) {
		a.Domains = nil
		for _, site := range sites {
			a.Domains = append(a.Domains, domain(site))
		}
	})
	// Version v of a site shows its number and sends /old to /v<number>.
	version := func(v int) []byte {
		return zipOf(t, map[string]string{
			"index.html": fmt.Sprintf("version(%d)", v), "about.html": "about",
			"pidgin.toml": fmt.Sprintf("[[redirects]]\nfrom = \"/old\"\nto = \"/v%d\"\n", v),
		})
	}
	// all uploads a version to every site, then deploys it everywhere at once
	// and returns how long the deploys took.
	all := func(v int) time.Duration {
		archive := version(v)
		calls := make([]func(context.Context) error, changing)
		for i, site := range sites {
			calls[i] = n.publish(alice, site, releaseID(v), archive)
		}
		var deploys sync.WaitGroup
		start := time.Now()
		for i, deploy := range calls {
			deploys.Go(func() { assert.NoError(t, deploy(ctx), sites[i]) })
		}
		deploys.Wait()
		return time.Since(start)
	}
	all(1)
	require.NoError(t, n.publish(bob, "bob.example", releaseID(1), page(t, "neighbour"))(ctx))
	require.False(t, t.Failed())
	n.serve(alice, "alice", sites...)
	n.serve(bob, "bob", "bob.example")
	rules := func(v visitor, site string) string {
		_, _, header, err := v.get(site, "/old")
		if err != nil {
			return err.Error()
		}
		return strings.TrimPrefix(header.Get("Location"), "http://"+site)
	}
	for i, site := range sites {
		require.Eventually(t, func() bool { return rules(newVisitor(100+i, false), site) == "/v1" }, 10*time.Second, 50*time.Millisecond, site)
	}
	require.Eventually(t, func() bool {
		_, body, _, err := newVisitor(200, false).get("bob.example", "/")
		return err == nil && body == "neighbour"
	}, 10*time.Second, 50*time.Millisecond, "nginx serves the neighbour")
	require.Eventually(t, n.settled, 30*time.Second, 50*time.Millisecond, "the workers that do not know the neighbour leave")
	reloads, taken := n.reloads.Load(), n.taken()

	var requests, failures atomic.Int64
	var stop atomic.Bool
	var visitors sync.WaitGroup
	for i := range 10 {
		visitors.Go(func() {
			v := newVisitor(1+i, false)
			for !stop.Load() {
				status, body, _, err := v.get("bob.example", "/")
				requests.Add(1)
				if err != nil || status != http.StatusOK || body != "neighbour" {
					failures.Add(1)
					t.Errorf("neighbour: status %d, body %q, error %v", status, body, err)
				}
				time.Sleep(40 * time.Millisecond)
			}
		})
	}
	took := all(2)
	for i, site := range sites {
		v := newVisitor(100+i, false)
		_, body, _, err := v.get(site, "/")
		assert.NoError(t, err, site)
		assert.Equal(t, "version(2)", body, site)
		assert.Eventually(t, func() bool { return rules(v, site) == "/v2" }, 10*time.Second, 50*time.Millisecond, site)
	}
	stop.Store(true)
	visitors.Wait()

	assert.Zero(t, failures.Load())
	assert.Greater(t, requests.Load(), int64(100))
	made := n.reloads.Load() - reloads
	assert.LessOrEqual(t, made, int32(3), "the changes share their reloads")
	assert.Equal(t, int(made), n.taken()-taken, "nginx took every reload")
	t.Logf("%d sites changed their rules in %s: %d requests to the neighbour, %d failures, %d reloads",
		changing, took.Round(time.Millisecond), requests.Load(), failures.Load(), made)

	// Going back brings the rules of that version back, with one reload.
	resp, err := n.client.Activate(ctx, &agentv1.ActivateSiteRequest{TenantId: alice, Domain: sites[0], ReleaseId: releaseID(1)})
	require.NoError(t, err)
	require.Nil(t, resp.GetError())
	v := newVisitor(200, false)
	_, body, _, err := v.get(sites[0], "/")
	require.NoError(t, err)
	assert.Equal(t, "version(1)", body)
	assert.Eventually(t, func() bool { return rules(v, sites[0]) == "/v1" }, 10*time.Second, 50*time.Millisecond)
	assert.Equal(t, made+1, n.reloads.Load()-reloads)
	n.checkLogs()
	n.checkOwnedByAccounts("alice", "bob")
}

// TestConcurrentCustomerDeploys uses the same release IDs on two accounts
// so a cache or lock keyed only by release cannot hide a cross-account mixup.
func TestConcurrentCustomerDeploys(t *testing.T) {
	n := newLiveNode(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	customers := []struct{ id, user, host string }{{alice, "alice", "example.com"}, {bob, "bob", "bob.example"}}
	if os.Getenv("PHCTL_TEST_MANAGED") == "1" {
		n.managedRoot = "/test-store"
		for _, c := range customers {
			dir := filepath.Join(n.managedRoot, c.id)
			require.NoError(t, os.Mkdir(dir, 0750))
			require.NoError(t, os.Chown(dir, liveIDs[c.user], liveIDs[c.user]))
			n.change(c.id, func(a *agentv1.Tenant) { a.Limits = &agentv1.ResourceLimits{DiskQuotaBytes: 1 << 20} })
		}
		n.restart()
		n.p.WithStaticReleases(n.svc.Releases())
	}
	n.change(alice, func(a *agentv1.Tenant) { a.Domains = a.Domains[:1] })
	for _, c := range customers {
		require.NoError(t, n.publish(c.id, c.host, releaseID(1), page(t, c.user+"-1"))(ctx))
		n.serve(c.id, c.user, c.host)
	}
	require.Eventually(t, n.settled, 10*time.Second, 30*time.Millisecond)
	var reads, failures atomic.Int64
	var wg sync.WaitGroup
	visit, stop := context.WithCancel(ctx)
	defer func() { stop(); wg.Wait() }()
	for i, c := range customers {
		wg.Go(func() {
			v := newVisitor(i+20, false)
			for visit.Err() == nil {
				code, body, _, err := v.get(c.host, "/")
				if err != nil || code != http.StatusOK || !strings.HasPrefix(body, c.user+"-") {
					failures.Add(1)
					t.Errorf("wrong response for %s: %d %q %v", c.host, code, body, err)
					return
				}
				reads.Add(1)
				time.Sleep(45 * time.Millisecond)
			}
		})
	}
	const rounds = 25
	for v := 2; v <= rounds+1; v++ {
		start := make(chan struct{})
		result := make(chan error, len(customers))
		for _, c := range customers {
			publish := n.publish(c.id, c.host, releaseID(v), page(t, fmt.Sprintf("%s-%d", c.user, v)))
			go func() { <-start; result <- publish(ctx) }()
		}
		close(start)
		for range customers {
			require.NoError(t, <-result)
		}
		for _, c := range customers {
			for link, want := range map[string]int{"current": v, "previous": v - 1} {
				file := filepath.Join(n.home(c.user), "sites", c.host, link, "index.html")
				data, err := os.ReadFile(file)
				require.NoError(t, err)
				require.Equal(t, fmt.Sprintf("%s-%d", c.user, want), string(data))
				info, err := os.Stat(file)
				require.NoError(t, err)
				require.Equal(t, liveIDs[c.user], ownerOf(info)[0])
			}
		}
	}
	stop()
	wg.Wait()
	require.Positive(t, reads.Load())
	require.Zero(t, failures.Load())
	slots, err := os.ReadDir(filepath.Join(n.root, "staging"))
	require.NoError(t, err)
	require.Empty(t, slots)
	t.Logf("%d simultaneous pairs, %d successful HTTP probes, %d failures, no staged uploads", rounds, reads.Load(), failures.Load())
}

func TestTrafficPauseWithLiveNginx(t *testing.T) {
	n := newLiveNode(t)
	n.p.WithSuspendedDir(filepath.Join(n.root, "paused"))
	info := &provisioner.TenantInfo{ID: alice, Username: "alice", UID: liveIDs["alice"], GID: liveIDs["alice"], HomeDir: n.home("alice"), Runtime: provisioner.RuntimeInfo{Runtime: "static"}, Branding: &provisioner.TenantBranding{BrandName: "Acme Hosting", ContactURL: "https://acme.example"}}
	hosts := []string{"example.com", "second.example"}
	for _, host := range hosts {
		require.NoError(t, n.publish(alice, host, releaseID(1), page(t, "live-"+host))(t.Context()))
		info.Domains = append(info.Domains, provisioner.DomainInfo{Name: host, DocumentRoot: provisioner.StaticDocumentRoot(host), StaticSite: &provisioner.StaticSiteInfo{Site: host, SPAMode: "auto", ReleaseID: releaseID(1)}})
	}
	n.serve(alice, "alice", hosts...)
	info.Status, info.TrafficPaused = "suspended", true
	_, err := n.p.Suspend(t.Context(), info)
	require.NoError(t, err)
	require.Eventually(t, n.settled, 10*time.Second, 30*time.Millisecond)
	for _, host := range hosts {
		for lang, title := range map[string]string{"en": "This website is taking a break", "ro": "Acest site ia o pauză"} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/anything", nil)
			require.NoError(t, err)
			req.Host = host
			req.Header.Set("Accept-Language", lang)
			resp, err := newVisitor(10, false).Do(req)
			require.NoError(t, err)
			data, err := io.ReadAll(resp.Body)
			require.NoError(t, resp.Body.Close())
			require.NoError(t, err)
			require.Equal(t, 503, resp.StatusCode)
			require.Contains(t, resp.Header.Get("Cache-Control"), "no-store")
			require.Contains(t, string(data), host)
			require.Contains(t, string(data), title)
			require.Contains(t, string(data), "Acme Hosting")
		}
	}
	info.Status, info.TrafficPaused = "active", false
	_, err = n.p.Resume(t.Context(), info)
	require.NoError(t, err)
	require.Eventually(t, n.settled, 10*time.Second, 30*time.Millisecond)
	for _, host := range hosts {
		code, body, _, err := newVisitor(11, false).get(host, "/")
		require.NoError(t, err)
		require.Equal(t, 200, code)
		require.Equal(t, "live-"+host, body)
	}
}
