package sites

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	_ "unsafe" // for go:linkname

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// settleStep is the variable of sitefs that runs at every named step. The
// agent has no way to set it, so the hook for a kill exists only here.
//
//go:linkname settleStep github.com/pidginhost/ph-panel-agent/internal/sites/sitefs.settleStep
var settleStep func(string) error

// orders tell the workers of a test what to write down and where to die. They
// are in a file beside the test binary, in a folder that only root can write.
type orders struct {
	Steps  string // the file that gets a line for each step
	IO     string // the file that gets a line for each worker, with what it wrote
	KillAt int    // the line of Steps at which the worker kills itself, 0 for none
}

func ordersFile() (string, error) {
	exe, err := os.Executable()
	return exe + ".orders", err
}

// underOrders runs a worker. Under orders it logs each step and may be killed
// at one, also at "answer": then all is done and nobody hears of it.
func underOrders(in io.Reader, out io.Writer, run func(io.Reader, io.Writer) error) error {
	path, err := ordersFile()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return run(in, out)
	}
	if err != nil {
		return err
	}
	var o orders
	if err := json.Unmarshal(data, &o); err != nil {
		return fmt.Errorf("decode the orders: %w", err)
	}
	body, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	var req sitefs.Request
	if err := json.Unmarshal(body, &req); err != nil {
		return fmt.Errorf("decode the request: %w", err)
	}
	seen, err := os.ReadFile(o.Steps)
	if err != nil {
		return err
	}
	// The workers of a call run one after the other, so they count on.
	at := bytes.Count(seen, []byte("\n"))
	settleStep = func(step string) error {
		if err := appendLine(o.Steps, req.Op+": "+step); err != nil {
			return err
		}
		if at++; at == o.KillAt {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
		return nil
	}
	var answer bytes.Buffer
	if err := run(bytes.NewReader(body), &answer); err != nil {
		return err
	}
	if err := settleStep("answer"); err != nil {
		return err
	}
	if o.IO != "" {
		stat, err := os.ReadFile("/proc/self/io")
		if err != nil {
			return err
		}
		for line := range strings.Lines(string(stat)) {
			if n, ok := strings.CutPrefix(line, "write_bytes: "); ok {
				if err := appendLine(o.IO, req.Op+": "+strings.TrimSpace(n)); err != nil {
					return err
				}
			}
		}
	}
	_, err = out.Write(answer.Bytes())
	return err
}

func appendLine(path, line string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(line + "\n")
	return errors.Join(err, f.Close())
}

// give puts orders in force for the workers that start from now on.
func give(t *testing.T, killAt int) {
	t.Helper()
	path, err := ordersFile()
	require.NoError(t, err)
	o := orders{Steps: path + ".steps", IO: path + ".io", KillAt: killAt}
	for _, name := range []string{o.Steps, o.IO} {
		require.NoError(t, os.WriteFile(name, nil, 0o600))
		require.NoError(t, os.Chmod(name, 0o666)) // #nosec G302 -- the worker runs as the account
	}
	data, err := json.Marshal(o)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	require.NoError(t, os.Chmod(path, 0o644)) // #nosec G302 -- as above
}

// noted returns the lines the workers wrote since the last give, steps or io.
func noted(t *testing.T, what string) []string {
	t.Helper()
	path, err := ordersFile()
	require.NoError(t, err)
	data, err := os.ReadFile(path + "." + what)
	require.NoError(t, err)
	return strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' })
}

// written is how many bytes the workers since the last give sent to a disk.
func written(t *testing.T) uint64 {
	t.Helper()
	var sum uint64
	for _, line := range noted(t, "io") {
		_, n, _ := strings.Cut(line, ": ")
		bytes, err := strconv.ParseUint(n, 10, 64)
		require.NoError(t, err)
		sum += bytes
	}
	return sum
}

// workerRun is one worker of the service.
type workerRun struct {
	op   string
	took time.Duration
	err  error
}

// killed says that the worker ended by SIGKILL.
func (r workerRun) killed() bool {
	var exit *exec.ExitError
	if !errors.As(r.err, &exit) {
		return false
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGKILL
}

// watchedWorker is the agent's client of the worker, with a look at each run.
type watchedWorker struct {
	Worker
	mu   sync.Mutex
	runs []workerRun
	// after runs behind run number n, counted from 1. When it returns an
	// error the agent is gone: that run gives no answer and no other starts.
	after func(n int) error
	gone  error
}

func (w *watchedWorker) Site(ctx context.Context, t *files.TenantInfo, req sitefs.Request, archive *os.File) (*sitefs.Response, error) {
	w.mu.Lock()
	gone := w.gone
	w.mu.Unlock()
	if gone != nil {
		return nil, gone
	}
	start := time.Now()
	resp, err := w.Worker.Site(ctx, t, req, archive)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.runs = append(w.runs, workerRun{req.Op, time.Since(start), err})
	if w.after != nil {
		if w.gone = w.after(len(w.runs)); w.gone != nil {
			return nil, w.gone
		}
	}
	return resp, err
}

// watch starts the count anew.
func (w *watchedWorker) watch(after func(n int) error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.runs, w.after, w.gone = nil, after, nil
}

func (w *watchedWorker) seen() []workerRun {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]workerRun(nil), w.runs...)
}

// took sums the runs of the operations.
func (w *watchedWorker) took(ops ...string) time.Duration {
	var sum time.Duration
	for _, r := range w.seen() {
		for _, op := range ops {
			if r.op == op {
				sum += r.took
			}
		}
	}
	return sum
}

// lab is a live node whose homes, and with a release volume that too, are on
// ext4 file systems of their own.
type lab struct {
	*liveNode
	worker *watchedWorker
	homes  *loopDisk
	volume *loopDisk
	quota  *quota.VFSQuota // nil when the kernel has none
	noted  *lockedBuffer   // the agent's log
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// emulated says that the processor is emulated, so times count for nothing.
func emulated() bool { return os.Getenv("PH_TEST_REVISIONS_EMULATED") == "1" }

// checkMachine skips without PH_TEST_REVISIONS=1. With it anything missing is
// a failure, and nothing is touched on a system that is somebody's.
func checkMachine(t *testing.T) {
	t.Helper()
	if os.Getenv("PH_TEST_REVISIONS") != "1" {
		t.Skip("set PH_TEST_REVISIONS=1 to test revisions with real workers, on a disposable machine")
	}
	require.Zero(t, os.Geteuid(), "root is needed")
	for _, dir := range []string{"/etc/phpanel", "/var/lib/phpanel-agent"} {
		require.NoDirExists(t, dir, "this machine runs an agent")
	}
	for name, id := range liveIDs {
		_, err := user.Lookup(name)
		require.ErrorAs(t, err, new(user.UnknownUserError), "this machine has a user %s", name)
		_, err = user.LookupId(strconv.Itoa(id))
		require.ErrorAs(t, err, new(user.UnknownUserIdError), "this machine has a user %d", id)
	}
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", ":80")
	require.NoError(t, err, "something listens on port 80")
	require.NoError(t, l.Close())
	if os.Getenv("PHPANEL_TEST_NGINX") == "" {
		bin, err := exec.LookPath("nginx")
		require.NoError(t, err, "nginx is needed")
		t.Setenv("PHPANEL_TEST_NGINX", bin)
	}
}

// newLab makes the disks of homes and of the release volume, both sparse.
func newLab(t *testing.T, size int64) *lab {
	t.Helper()
	checkMachine(t)
	path, err := ordersFile()
	require.NoError(t, err)
	t.Cleanup(func() {
		for _, name := range []string{path, path + ".steps", path + ".io"} {
			assert.NoError(t, errors.Join(os.RemoveAll(name)))
		}
	})
	l := &lab{liveNode: newLiveNode(t), noted: &lockedBuffer{}}
	l.worker = &watchedWorker{Worker: l.process}
	l.process = l.worker
	l.homes = l.newDisk("homes", size, true)
	l.volume = l.newDisk("volume", size, false)
	l.homeBase = l.homes.dir
	for name, id := range liveIDs {
		require.NoError(t, os.Mkdir(l.home(name), 0o750))
		require.NoError(t, os.Chown(l.home(name), id, id))
	}
	if l.homes.quota == nil {
		l.quota = quota.NewVFSQuota(platform.NewRealExecutor(), l.homeBase)
		l.quotaFree = l.quota.SpareBytes
	}
	l.logs = slog.NewTextHandler(l.noted, nil)
	l.boot()
	return l
}

// needQuota ends a test, or a part of one, that a kernel without quotas cannot
// run. With PH_TEST_REVISIONS_QUOTA=1 that is a failure.
func (l *lab) needQuota(t *testing.T) {
	t.Helper()
	if l.quota != nil {
		return
	}
	if os.Getenv("PH_TEST_REVISIONS_QUOTA") == "1" {
		t.Fatalf("PH_TEST_REVISIONS_QUOTA=1, but ext4 has no user quotas here: %v", l.homes.quota)
	}
	t.Skipf("NOT PROVEN HERE: ext4 has no user quotas on this kernel: %v", l.homes.quota)
}

// boot replaces the agent's process.
func (l *lab) boot() {
	l.t.Helper()
	l.restart()
	l.p.WithStaticReleases(l.svc.Releases())
}

// useVolume gives alice a folder on the release volume, or takes the volume
// away.
func (l *lab) useVolume(use bool) {
	l.t.Helper()
	l.managedRoot = ""
	if use {
		l.managedRoot = l.volume.dir
		dir := filepath.Join(l.managedRoot, alice)
		require.NoError(l.t, os.MkdirAll(dir, 0o750))
		require.NoError(l.t, os.Chown(dir, liveIDs["alice"], liveIDs["alice"]))
	}
	l.boot()
}

// limit is the quota of alice, 0 for none.
func (l *lab) limit(bytes uint64) {
	l.t.Helper()
	_, err := l.quota.SetQuota(l.t.Context(), quota.TenantRef{Username: "alice", UID: liveIDs["alice"], GID: liveIDs["alice"]}, bytes, 0, 0)
	require.NoError(l.t, err)
}

// used is what the quota of alice counts, with all that was written.
func (l *lab) used() uint64 {
	l.t.Helper()
	command(l.t, "sync", "-f", l.homes.dir)
	usage, err := l.quota.Usage(l.t.Context())
	require.NoError(l.t, err)
	require.Contains(l.t, usage, "alice")
	return usage["alice"]
}

// loopDisk is an ext4 file system in a sparse file.
type loopDisk struct {
	t          *testing.T
	image, dir string
	options    string
	quota      error // why it has no quotas, nil when it has
}

var errNoQuota = errors.New("not asked for")

func (l *lab) newDisk(name string, size int64, quotas bool) *loopDisk {
	t := l.t
	t.Helper()
	d := &loopDisk{t: t, image: filepath.Join(l.root, name+".img"), dir: filepath.Join(l.root, name), quota: errNoQuota}
	require.NoError(t, os.Mkdir(d.dir, 0o755))
	f, err := os.Create(d.image)
	require.NoError(t, err)
	require.NoError(t, errors.Join(f.Truncate(size), f.Close()))
	// Nothing is left for the kernel to write later: a test counts sectors.
	format := []string{"-q", "-F", "-E", "lazy_itable_init=0,lazy_journal_init=0", "-N", "400000"}
	d.options = "loop,discard"
	if quotas {
		command(t, "mkfs.ext4", append(format, "-O", "quota", d.image)...)
		out, err := exec.Command("mount", "-o", d.options+",usrquota", d.image, d.dir).CombinedOutput() // #nosec G204 -- the test's own disk
		if err == nil {
			d.options, d.quota = d.options+",usrquota", nil
		} else {
			d.quota = fmt.Errorf("mount with quotas: %w: %s", err, bytes.TrimSpace(out))
		}
	}
	if d.quota != nil {
		command(t, "mkfs.ext4", append(format, d.image)...)
		command(t, "mount", "-o", d.options, d.image, d.dir)
	}
	t.Cleanup(d.unmount)
	d.direct()
	require.NoError(t, os.Chmod(d.dir, 0o755))
	return d
}

func (d *loopDisk) unmount() {
	var out []byte
	assert.Eventually(d.t, func() bool {
		var err error
		out, err = exec.Command("umount", d.dir).CombinedOutput() // #nosec G204 -- the test's own disk
		return err == nil
	}, 20*time.Second, 100*time.Millisecond, "umount %s", d.dir)
	if len(out) > 0 {
		d.t.Logf("umount: %s", out)
	}
}

// device is the name of the loop device, as loop0.
func (d *loopDisk) device() string {
	d.t.Helper()
	info, err := quota.DetectFilesystem(d.dir)
	require.NoError(d.t, err)
	require.Equal(d.t, d.dir, info.Mount)
	return filepath.Base(info.Source)
}

// direct keeps the file behind the disk out of the page cache.
func (d *loopDisk) direct() {
	if out, err := exec.Command("losetup", "--direct-io=on", "/dev/"+d.device()).CombinedOutput(); err != nil { // #nosec G204 -- the test's own device
		d.t.Logf("%s is cached twice, so nothing is read cold: %s", d.dir, bytes.TrimSpace(out))
	}
}

// cool empties the caches of this disk and of no other: the kernel forgets a
// file system that is not mounted.
func (d *loopDisk) cool() {
	d.t.Helper()
	d.unmount()
	command(d.t, "mount", "-o", d.options, d.image, d.dir)
	d.direct()
}

// sectors is how many bytes the disk was given to write, all of it.
func (d *loopDisk) sectors() uint64 {
	d.t.Helper()
	command(d.t, "sync", "-f", d.dir)
	data, err := os.ReadFile("/sys/block/" + d.device() + "/stat")
	require.NoError(d.t, err)
	fields := strings.Fields(string(data))
	require.Greater(d.t, len(fields), 6)
	n, err := strconv.ParseUint(fields[6], 10, 64)
	require.NoError(d.t, err)
	return n * 512
}

// crowd are visitors who load the page and then the script it names, over and
// over. Each answer must be of one version.
type crowd struct {
	t    testing.TB
	host string
	// between is read-locked for each round, so who holds it has no visitor
	// with a page of an earlier version open.
	between            sync.RWMutex
	stop               atomic.Bool
	wg                 sync.WaitGroup
	rounds             [6]atomic.Int64
	requests, failures atomic.Int64
	// undone, if set, is the switch that the agent is about to undo. tolerated
	// counts the scripts that were missing for it.
	undone    atomic.Pointer[undoneSwitch]
	tolerated atomic.Int64
}

// undoneSwitch is the version of a page whose script may be missing once the
// version is not live any more. No page of it is served after that, so each
// visitor can miss one script and no more.
type undoneSwitch struct {
	version string
	live    func() bool
}

func (l *lab) newCrowd(host string) *crowd {
	c := &crowd{t: l.t, host: host}
	for i := range c.rounds {
		c.wg.Go(func() {
			v := newVisitor(1+i, i%2 == 0)
			for !c.stop.Load() {
				c.between.RLock()
				c.round(v)
				c.between.RUnlock()
				c.rounds[i].Add(1)
				// A vhost allows 30 requests a second per address.
				time.Sleep(time.Duration(60+rand.IntN(20)) * time.Millisecond) // #nosec G404 -- spreads the requests
			}
		})
	}
	l.t.Cleanup(c.end)
	return c
}

func (c *crowd) end() {
	c.stop.Store(true)
	c.wg.Wait()
}

func (c *crowd) round(v visitor) {
	body, ok := c.get(v, "/")
	if !ok {
		return
	}
	m := scriptOf.FindStringSubmatch(body)
	_, rest, _ := strings.Cut(body, "<p>")
	version, _, whole := strings.Cut(rest, "</p>")
	if m == nil || !whole {
		c.fail("the page is not whole: %q", body)
		return
	}
	time.Sleep(time.Duration(rand.IntN(30)) * time.Millisecond) // #nosec G404 -- spreads the requests
	c.requests.Add(1)
	a := ask(v, c.host, m[1])
	if undone := c.undone.Load(); undone != nil && undone.version == version && a.missing() && !undone.live() {
		c.tolerated.Add(1)
		return
	}
	if script, ok := c.judge(m[1], a); ok && script != version {
		c.fail("the script of %s is %q", version, script)
	}
}

// answer is what a visitor got.
type answer struct {
	status int
	body   string
	header http.Header
	err    error
}

func ask(v visitor, host, path string) (a answer) {
	a.status, a.body, a.header, a.err = v.get(host, path)
	return a
}

func (a answer) missing() bool { return a.err == nil && a.status == http.StatusNotFound }

// open loads the page and returns the script it names and its version, as a
// visitor does who then waits.
func (c *crowd) open(v visitor) (script, version string) {
	c.t.Helper()
	body, ok := c.get(v, "/")
	m := scriptOf.FindStringSubmatch(body)
	require.True(c.t, ok && m != nil, "the page is not whole: %q", body)
	_, rest, _ := strings.Cut(body, "<p>")
	return m[1], strings.TrimSuffix(rest, "</p>")
}

func (c *crowd) get(v visitor, path string) (string, bool) {
	c.requests.Add(1)
	return c.judge(path, ask(v, c.host, path))
}

// judge counts an answer that is not a file of the site as a failure.
func (c *crowd) judge(path string, a answer) (string, bool) {
	if a.err != nil || a.status != http.StatusOK || a.header.Get("X-Site") != "1" {
		c.fail("%s: status %d, body %.60q, error %v", path, a.status, a.body, a.err)
		return "", false
	}
	return a.body, true
}

func (c *crowd) fail(format string, args ...any) {
	c.failures.Add(1)
	c.t.Errorf("visitor at %s: %s", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, args...))
}

// pause runs do while no visitor has a page open.
func (c *crowd) pause(do func()) {
	c.between.Lock()
	defer c.between.Unlock()
	do()
}

// look waits until every visitor made a whole round from now on.
func (c *crowd) look() {
	c.t.Helper()
	c.pause(func() {})
	var before [len(c.rounds)]int64
	for i := range c.rounds {
		before[i] = c.rounds[i].Load()
	}
	require.Eventually(c.t, func() bool {
		for i := range c.rounds {
			if c.rounds[i].Load() == before[i] {
				return false
			}
		}
		return true
	}, time.Minute, 5*time.Millisecond, "the visitors go on")
}

// digests is every name below dir, links included in dir itself followed, with
// the digest of what it holds.
func digests(t *testing.T, dir string) map[string]string {
	t.Helper()
	real, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	got := map[string]string{}
	require.NoError(t, filepath.WalkDir(real, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(real, p)
		if err != nil || rel == "." {
			return err
		}
		if e.IsDir() {
			got[rel] = "/"
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		got[rel] = hex.EncodeToString(h.Sum(nil))
		return errors.Join(err, f.Close())
	}))
	return got
}

// expected is what digests gives for a version with these files.
func expected(files map[string]string) map[string]string {
	want := map[string]string{}
	for name, body := range files {
		if name == "pidgin.toml" {
			continue // kept beside the version
		}
		want[name] = hex.EncodeToString(sum([]byte(body)))
		for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
			want[dir] = "/"
		}
	}
	return want
}

// bigSite is a site of many or large files. Each has a generation: another one
// is another content. Every second file is a hashed asset, whose name changes
// with it.
type bigSite struct {
	size        int64
	generations []int
	// half makes the second half of each file zeros, so the upload of a site
	// of the largest size stays within the limit of an archive.
	half bool
}

func newBigSite(count int, size int64) *bigSite {
	return &bigSite{size: size, generations: make([]int, count)}
}

// with is the site with count files from first on changed to generation.
func (s *bigSite) with(generation, first, count int) *bigSite {
	next := *s
	next.generations = append([]int(nil), s.generations...)
	for i := range count {
		next.generations[(first+i)%len(next.generations)] = generation
	}
	return &next
}

func (s *bigSite) name(i int) string {
	if i%2 == 1 {
		return fmt.Sprintf("assets/%03d/file%d-%08x.bin", i/500, i, uint32(s.generations[i])*2654435761+uint32(i)) // #nosec G115 -- a name only
	}
	return fmt.Sprintf("data/%03d/file%d.bin", i/500, i)
}

func (s *bigSite) body(i int) io.Reader {
	var seed [32]byte
	binary.LittleEndian.PutUint64(seed[:], uint64(i))                    // #nosec G115 -- a seed only
	binary.LittleEndian.PutUint64(seed[8:], uint64(s.generations[i])+99) // #nosec G115 -- a seed only
	r := rand.NewChaCha8(seed)
	if s.half {
		return io.MultiReader(io.LimitReader(r, s.size-s.size/2), io.LimitReader(zeros{}, s.size/2))
	}
	return io.LimitReader(r, s.size)
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func (s *bigSite) pages() map[string]string {
	return map[string]string{"index.html": fmt.Sprintf("generations %x", sum(fmt.Append(nil, s.generations))), "about.html": "about"}
}

// digests is what the function of that name gives once the site is live.
func (s *bigSite) digests(t *testing.T) map[string]string {
	t.Helper()
	want := expected(s.pages())
	for i := range s.generations {
		h := sha256.New()
		_, err := io.Copy(h, s.body(i))
		require.NoError(t, err)
		name := s.name(i)
		want[name] = hex.EncodeToString(h.Sum(nil))
		for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
			want[dir] = "/"
		}
	}
	return want
}

// archive writes an upload of the site to a file. With base, the live version
// with id baseID, it is an incremental one that only names what base has.
func (s *bigSite) archive(t *testing.T, base *bigSite, baseID string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "archive")
	require.NoError(t, err)
	if base != nil {
		_, err = f.WriteString("PHD1" + baseID)
		require.NoError(t, err)
	}
	z := zip.NewWriter(f)
	z.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.BestSpeed) })
	add := func(name string, method uint16, body io.Reader) {
		w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		require.NoError(t, err)
		_, err = io.Copy(w, body)
		require.NoError(t, err)
	}
	for name, body := range s.pages() {
		add(name, zip.Store, strings.NewReader(body))
	}
	for i := range s.generations {
		name := s.name(i)
		if base == nil || base.name(i) != name || base.generations[i] != s.generations[i] {
			method := zip.Store
			if s.half {
				method = zip.Deflate
			}
			add(name, method, s.body(i))
			continue
		}
		h := sha256.New()
		h.Write([]byte(name + "\x00"))
		_, err := io.Copy(h, s.body(i))
		require.NoError(t, err)
		_, err = z.CreateHeader(&zip.FileHeader{Name: name, Comment: fmt.Sprintf("%x:%d", h.Sum(nil), s.size)})
		require.NoError(t, err)
	}
	require.NoError(t, errors.Join(z.Close(), f.Close()))
	return f.Name()
}

// deployFile uploads the archive in a file, as the panel does in pieces, and
// deploys it. The file is removed: the largest take a gigabyte.
func (l *lab) deployFile(domain, id, archive string) (*agentv1.DeploySiteResponse, error) {
	l.t.Helper()
	f, err := os.Open(archive)
	require.NoError(l.t, err)
	defer f.Close() //nolint:errcheck // read-only
	stream, err := l.client.UploadArchive(l.t.Context())
	require.NoError(l.t, err)
	h := sha256.New()
	chunk := make([]byte, 1<<20)
	for offset := uint64(0); ; {
		n, err := io.ReadFull(f, chunk)
		if n > 0 {
			h.Write(chunk[:n])
			require.NoError(l.t, stream.Send(&agentv1.UploadSiteArchiveRequest{TenantId: alice, Offset: offset, Data: chunk[:n], MaxBytes: maxArchiveBytes}))
			offset += uint64(n) // #nosec G115 -- never negative
		}
		if err != nil {
			break
		}
	}
	slot, err := stream.CloseAndRecv()
	require.NoError(l.t, err)
	require.NoError(l.t, os.Remove(archive))
	return l.client.Deploy(l.t.Context(), &agentv1.DeploySiteRequest{
		TenantId: alice, Domain: domain, ReleaseId: id, StagingId: slot.GetStagingId(), Sha256: h.Sum(nil),
	})
}

// silent is a test in which a visitor's complaint is no failure.
type silent struct{ testing.TB }

func (silent) Errorf(string, ...any) {}

type answers func(*http.Request) (*http.Response, error)

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) { return a(r) }

// After a switch that was undone the first answer for a script may be that it
// is missing, and nothing else is let through.
func TestVisitorsOfAnUndoneSwitch(t *testing.T) {
	const missing = http.StatusNotFound
	for name, c := range map[string]struct {
		undone       string // the version, "" for no such switch
		live         bool
		status       int
		body, header string
		err          error
		tolerated    int64
		failures     int64
	}{
		"missing after the undo":      {undone: "version(4)", status: missing, header: "1", tolerated: 1},
		"found":                       {undone: "version(4)", status: http.StatusOK, header: "1", body: "version(4)"},
		"missing while it is live":    {undone: "version(4)", live: true, status: missing, header: "1", failures: 1},
		"missing of another version":  {undone: "version(3)", status: missing, header: "1", failures: 1},
		"missing without such switch": {status: missing, header: "1", failures: 1},
		"of another version":          {undone: "version(4)", status: http.StatusOK, header: "1", body: "version(3)", failures: 1},
		"without the site's headers":  {undone: "version(4)", status: http.StatusOK, body: "version(4)", failures: 1},
		"an error of the server":      {undone: "version(4)", status: http.StatusBadGateway, header: "1", failures: 1},
		"no answer":                   {undone: "version(4)", err: errors.New("reset"), failures: 1},
	} {
		t.Run(name, func(t *testing.T) {
			asked := 0
			v := visitor{&http.Client{Transport: answers(func(r *http.Request) (*http.Response, error) {
				status, body, header := c.status, c.body, c.header
				if r.URL.Path == "/" {
					status, body, header = http.StatusOK, `<script src="/assets/app-00000000.js"></script><p>version(4)</p>`, "1"
				} else if asked++; c.err != nil {
					return nil, c.err
				}
				return &http.Response{StatusCode: status, Header: http.Header{"X-Site": {header}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})}}
			visitors := &crowd{t: silent{t}, host: "example.com"}
			if c.undone != "" {
				visitors.undone.Store(&undoneSwitch{c.undone, func() bool { return c.live }})
			}
			visitors.round(v)
			assert.Equal(t, 1, asked, "the first answer counts")
			assert.Equal(t, c.tolerated, visitors.tolerated.Load())
			assert.Equal(t, c.failures, visitors.failures.Load())
		})
	}
}
