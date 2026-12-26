package sites

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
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

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

const mib = 1 << 20

// killSteps are the names settleStep is called with.
// TestKillStepsAreAllOfThem compares them with the source.
var killSteps = []string{
	// settle
	"begin", "forget", "history", "manifest", "promote", "move", "assets", "sync", "ready", "aside", "link", "old", "mark", "trim", "expire",
	"promote object", "move file", "assets file", "old assets", "mark revision", "trim revision", "trim objects",
	"expire assets", "expire candidate", "collect object",
	// restore
	"restore clear", "restore build", "restore file", "restore sync", "restore manifest", "restore aside", "restore leftover",
	"restore settings", "restore place",
	// adopt, and taking a stopped one back
	"adopt recover", "adopt begin", "adopt start", "adopt files", "adopt assets", "adopt manifest", "adopt history", "adopt sync",
	"adopt link", "adopt file", "adopt volume", "adopt managed link", "adopt sign", "lead back", "undo assets", "undo sign",
}

// quotaSteps are those that only a full quota leads to.
var quotaSteps = []string{"free assets", "free objects"}

func TestKillStepsAreAllOfThem(t *testing.T) {
	var found []string
	sources, err := filepath.Glob("sitefs/*.go")
	require.NoError(t, err)
	literal := regexp.MustCompile(`settleStep\("([^"]+)"\)`)
	listed := regexp.MustCompile(`(?m)^\t+\{"([a-z]+)", (?:\(\*settling\)|a)\.`)
	for _, name := range sources {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		require.NoError(t, err)
		for _, m := range literal.FindAllStringSubmatch(string(data), -1) {
			found = append(found, m[1])
		}
		for _, m := range listed.FindAllStringSubmatch(string(data), -1) {
			if filepath.Base(name) == "adopt.go" {
				m[1] = "adopt " + m[1]
			}
			found = append(found, m[1])
		}
	}
	assert.ElementsMatch(t, append(slices.Clone(killSteps), quotaSteps...), found)
}

// small is version v of the site of the kill tests. Versions share some files
// at the same path, have one that comes back every second version, two of the
// same content, one of kib KiB of their own and a hashed script. From 70 on
// they lack shared/0.txt.
func small(v, kib int) map[string]string {
	script := fmt.Sprintf("version(%d)", v)
	name := fmt.Sprintf("assets/app-%x.js", sum([]byte(script))[:4])
	files := map[string]string{
		"index.html": fmt.Sprintf(`<script src="/%s"></script><p>%s</p>`, name, script),
		"about.html": "about", name: script,
		"shared/1.txt": "shared", "deep/er/shared.txt": "shared", "turns.txt": fmt.Sprint("turn ", v%2),
		fmt.Sprintf("only/%d.txt", v): script, "twin-a.txt": script + "twin", "twin-b.txt": script + "twin",
		"own.bin":     strings.Repeat(fmt.Sprintf("%08x", v*2654435761), kib*128),
		"pidgin.toml": fmt.Sprintf("# version %d\n[[headers]]\nfor = \"/*\"\nvalues = { X-Site = \"1\" }\n", v),
	}
	if v < 70 {
		files["shared/0.txt"] = "gone from 70 on"
	}
	return files
}

const host = "example.com"

// keeping is a setting of a scenario, nil for a panel that does not know it.
func keeping(n uint32) *uint32 { return &n }

// scenario is one call that is killed at every step of its workers, on a copy
// of the state that build makes.
type scenario struct {
	name   string
	volume bool // the node has a release volume
	full   bool // the quota is full: needs quotas
	// wide is a site with so many files that several wait for their names at a
	// time. It is killed at a sample of the steps.
	wide   bool
	build  func(b *bench)
	keep   *uint32 // the setting at the call
	lived  []int   // the versions that were live, the live one last
	call   func(b *bench) error
	makes  int // the version the call makes live, 0 for none
	delete int // the version the call deletes, 0 for none
	// lossy are the revisions that lose a file the customer deleted.
	lossy []int
	// changed are versions that are kept as the customer changed them.
	changed map[int]func(map[string]string)
	// asIs leaves the assets of open pages out of the check: they are old or
	// have to go for space.
	asIs bool
	// kept is how many revisions the way before the setting keeps.
	kept int
	// prunes is the version that goes when the call's adoption is killed
	// before the site has left the volume, 0 for none.
	prunes int
}

// bench runs scenarios.
type bench struct {
	*lab
	crowd   *crowd
	saved   string // copies of the sites of the scenario
	kib     int    // see small
	wide    int    // see files
	waiting int    // the most files a killed worker left without a name
	allowed uint64 // the quota of a full scenario
	caller  context.Context
	steps   map[string]int // kills by step
	between int
	calls   int
}

// ctx is the context of the calls: that of a caller who may go away, if set.
func (b *bench) ctx() context.Context {
	if b.caller != nil {
		return b.caller
	}
	return b.t.Context()
}

func (b *bench) set(keep *uint32) {
	b.change(alice, func(a *agentv1.Tenant) {
		a.StaticRevisions = nil
		if keep != nil {
			a.StaticRevisions = &agentv1.StaticRevisions{Keep: *keep}
		}
	})
}

func (b *bench) publish(site string, v int) error {
	return b.lab.publish(alice, site, releaseID(v), zipOf(b.t, b.files(v)))(b.ctx())
}

// files is version v of the site of the scenario. A wide one has as many more
// plain files and hashed scripts, none of them as in another version.
func (b *bench) files(v int) map[string]string {
	files := small(v, b.kib)
	for i := range b.wide {
		body := fmt.Sprintf("file %d of version %d", i, v)
		files[fmt.Sprintf("many/%d.txt", i)] = body
		files[fmt.Sprintf("assets/many/%d-%x.js", i, sum([]byte(body))[:4])] = body
	}
	return files
}

func (b *bench) back(v int) error {
	resp, err := b.client.Activate(b.ctx(), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: host, ReleaseId: releaseID(v)})
	if err == nil && resp.GetError() != nil {
		return mistakeOf(resp.GetError())
	}
	return err
}

func (b *bench) apply() error {
	state, err := b.client.ApplyRevisions(b.ctx(), &agentv1.ApplyRevisionsRequest{TenantId: alice})
	if err == nil && !state.GetSettled() {
		return errors.New("not settled")
	}
	return err
}

func (b *bench) remove(v int) error {
	resp, err := b.client.DeleteRelease(b.ctx(), &agentv1.DeleteSiteReleaseRequest{TenantId: alice, Domain: host, ReleaseId: releaseID(v)})
	if err == nil && resp.GetError() != nil {
		return mistakeOf(resp.GetError())
	}
	return err
}

type refusal struct{ *agentv1.SiteError }

func (r refusal) Error() string { return r.GetCode() + ": " + r.GetMessage() }

func mistakeOf(e *agentv1.SiteError) error { return refusal{e} }

func (b *bench) site(name ...string) string { return b.path(host, name...) }

// age makes a file or folder of the site hours older.
func (b *bench) age(hours int, name ...string) {
	b.t.Helper()
	then := time.Now().Add(-time.Duration(hours) * time.Hour)
	require.NoError(b.t, os.Chtimes(b.site(name...), then, then))
}

// agentGone makes call as an agent that dies when a worker did op.
func (b *bench) agentGone(op string, call func() error) {
	b.t.Helper()
	b.worker.watch(func(int) error {
		// The run is in the list already; the lock is held.
		if runs := b.worker.runs; runs[len(runs)-1].op == op {
			return errAgentGone
		}
		return nil
	})
	require.Error(b.t, call())
	b.worker.watch(nil)
	b.boot()
}

var errAgentGone = errors.New("the agent is gone")

func (b *bench) must(errs ...error) {
	b.t.Helper()
	for _, err := range errs {
		require.NoError(b.t, err)
	}
}

func scenarios() []scenario {
	three := func(keep uint32) func(b *bench) {
		return func(b *bench) {
			b.set(&keep)
			b.must(b.publish(host, 1), b.publish(host, 2), b.publish(host, 3))
		}
	}
	onVolume := func(b *bench) {
		b.set(nil)
		b.must(b.publish(host, 1), b.publish(host, 2))
		require.Equal(b.t, "managed/"+releaseID(1), linkAt(b.t, b.site("previous")))
	}
	return []scenario{
		{
			name: "publish past the limit", keep: keeping(2), build: three(2), lived: []int{1, 2, 3},
			call: func(b *bench) error { return b.publish(host, 4) }, makes: 4,
		},
		{
			name: "publish without revisions", keep: keeping(0), build: three(0), lived: []int{3},
			call: func(b *bench) error { return b.publish(host, 4) }, makes: 4,
		},
		{
			name: "publish after files were deleted", keep: keeping(5), lived: []int{1, 2, 3}, lossy: []int{1, 2},
			build: func(b *bench) {
				three(5)(b)
				require.NoError(b.t, os.Remove(b.site("current", "shared", "0.txt")))
			},
			changed: map[int]func(map[string]string){3: func(files map[string]string) { delete(files, "shared/0.txt") }},
			call:    func(b *bench) error { return b.publish(host, 70) }, makes: 70,
		},
		{
			name: "going back", keep: keeping(5), build: three(5), lived: []int{1, 2, 3},
			call: func(b *bench) error { return b.back(1) }, makes: 1,
		},
		{
			// The agent was killed between the restore and the switch.
			name: "going back over a leftover", keep: keeping(5), lived: []int{1, 2, 3},
			build: func(b *bench) {
				three(5)(b)
				b.agentGone(sitefs.OpRestore, func() error { return b.back(1) })
				require.DirExists(b.t, b.site("releases", releaseID(1)))
			},
			call: func(b *bench) error { return b.back(1) }, makes: 1,
		},
		{
			name: "delete", keep: keeping(5), build: three(5), lived: []int{1, 2, 3},
			call: func(b *bench) error { return b.remove(2) }, delete: 2,
		},
		{
			name: "turning revisions off", keep: keeping(0), build: three(5), lived: []int{3},
			call: (*bench).apply,
		},
		{
			name: "what is too old goes", keep: keeping(0), lived: []int{2}, asIs: true,
			build: func(b *bench) {
				b.set(keeping(0))
				b.must(b.publish(host, 1), b.publish(host, 2))
				b.agentGone(sitefs.OpExtract, func() error { return b.publish(host, 3) })
				b.age(3, "releases", releaseID(3))
				b.age(2, "assets", releaseID(1))
			},
			call: (*bench).apply,
		},
		{
			name: "adopt", volume: true, keep: keeping(5), build: onVolume, lived: []int{1, 2},
			call: (*bench).apply,
		},
		{
			name: "adopt with a publish", volume: true, keep: keeping(5), build: onVolume, lived: []int{1, 2},
			call: func(b *bench) error { return b.publish(host, 4) }, makes: 4,
			// The publish goes on although the site could not be moved. On
			// the volume it is pruned as ever, to one version before the
			// live one, so the rollback of until then goes.
			prunes: 1,
		},
		{
			name: "adopt without revisions", volume: true, keep: keeping(0), build: onVolume, lived: []int{2},
			call: (*bench).apply,
		},
		{
			// An adoption was killed and then the setting went, so the way of
			// before takes over and undoes it.
			name: "taking a stopped adoption back", volume: true, lived: []int{1, 2}, kept: 1,
			build: func(b *bench) {
				onVolume(b)
				b.set(keeping(5))
				b.killAt("adopt volume", b.apply)
				b.set(nil)
			},
			call: func(b *bench) error { return b.publish(host, 4) }, makes: 4,
		},
		{
			// An adoption was killed before it was finished and the next one
			// leads previous back first.
			name: "adopt after a stopped adoption", volume: true, keep: keeping(5), lived: []int{1, 2},
			build: func(b *bench) {
				onVolume(b)
				b.set(keeping(5))
				b.killAt("adopt volume", b.apply)
			},
			call: (*bench).apply,
		},
		{
			name: "publish of many files", wide: true, keep: keeping(5), build: three(5), lived: []int{1, 2, 3},
			call: func(b *bench) error { return b.publish(host, 4) }, makes: 4,
		},
		{
			name: "going back in many files", wide: true, keep: keeping(5), build: three(5), lived: []int{1, 2, 3},
			call: func(b *bench) error { return b.back(1) }, makes: 1,
		},
		{
			name: "publish on a full quota", full: true, keep: keeping(5), lived: []int{3}, asIs: true,
			build: func(b *bench) {
				three(5)(b)
				b.must(b.publish(second, 11), b.publish(second, 12), b.publish(second, 13))
			},
			call: func(b *bench) error { return b.publish(host, 4) }, makes: 4,
		},
	}
}

func linkAt(t *testing.T, name string) string {
	t.Helper()
	target, err := os.Readlink(name)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	require.NoError(t, err)
	return target
}

// killAt makes call with its worker killed at the first step of that name.
func (b *bench) killAt(step string, call func() error) {
	b.t.Helper()
	sites := b.home("alice") + "/sites"
	kept := filepath.Join(b.root, "before-kill")
	command(b.t, "cp", "-a", sites, kept)
	volume := filepath.Join(b.managedRoot, alice)
	command(b.t, "cp", "-a", volume, kept+"-volume")
	give(b.t, 0)
	b.must(call())
	at := slices.IndexFunc(noted(b.t, "steps"), func(line string) bool { return strings.HasSuffix(line, ": "+step) }) + 1
	require.Positive(b.t, at, step)
	b.replace(sites, kept)
	b.replace(volume, kept+"-volume")
	give(b.t, at)
	_ = call() // may go on without it
	give(b.t, 0)
	require.NoError(b.t, errors.Join(os.RemoveAll(kept), os.RemoveAll(kept+"-volume")))
	b.boot()
}

// replace makes dir a copy of from, with its links, owners and times.
func (b *bench) replace(dir, from string) {
	b.t.Helper()
	require.NoError(b.t, os.RemoveAll(dir))
	command(b.t, "cp", "-a", from, dir)
}

func (b *bench) save() {
	require.NoError(b.t, os.RemoveAll(b.saved))
	require.NoError(b.t, os.Mkdir(b.saved, 0o700))
	command(b.t, "cp", "-a", b.home("alice")+"/sites", b.saved+"/sites")
	if b.managedRoot != "" {
		command(b.t, "cp", "-a", filepath.Join(b.managedRoot, alice), b.saved+"/volume")
	}
}

// reset puts the state of the scenario back and starts a new agent on it.
func (b *bench) reset(sc *scenario) {
	b.t.Helper()
	b.worker.watch(nil)
	give(b.t, 0)
	if b.quota != nil {
		b.limit(0)
	}
	b.crowd.pause(func() {
		b.replace(b.home("alice")+"/sites", b.saved+"/sites")
		if sc.volume {
			b.replace(filepath.Join(b.managedRoot, alice), b.saved+"/volume")
		}
		b.set(sc.keep)
		b.boot()
	})
	if sc.full {
		b.limit(b.allowed)
	}
}

// versionAt is the version link leads to, 0 without one.
func (b *bench) versionAt(link string) int {
	b.t.Helper()
	target := linkAt(b.t, b.site(link))
	if target == "" {
		return 0
	}
	var v int
	_, err := fmt.Sscanf(filepath.Base(target), "%08x-", &v)
	require.NoError(b.t, err, target)
	return v
}

func (b *bench) content(sc *scenario, v int) map[string]string {
	files := b.files(v)
	if change := sc.changed[v]; change != nil {
		change(files)
	}
	return files
}

// checkLive makes sure that the live version is whole and is served.
func (b *bench) checkLive(sc *scenario) int {
	b.t.Helper()
	live := b.versionAt("current")
	files := b.content(sc, live)
	require.Equal(b.t, expected(files), digests(b.t, b.site("current")), "version %d is live", live)
	// Beside the version, which between two workers can be on the volume.
	folder, err := filepath.EvalSymlinks(b.site("current"))
	require.NoError(b.t, err)
	settings, err := os.ReadFile(folder + ".toml")
	require.NoError(b.t, err)
	require.Equal(b.t, files["pidgin.toml"], string(settings))
	return live
}

// checkSettled is checkSite that knows of a candidate, 0 for none: a version
// built to go live that did not. It may share files with the live one until it
// goes. Any other version beside the live one is one that was replaced and not
// settled: nothing would settle it any more.
func (b *bench) checkSettled(sc *scenario, candidate int) {
	b.t.Helper()
	live := releaseID(b.versionAt("current"))
	if previous := linkAt(b.t, b.site("previous")); previous != "" {
		id, ok := strings.CutPrefix(previous, "assets/")
		assert.True(b.t, ok && id != live, "previous leads to %s, live is %s", previous, live)
		assert.DirExists(b.t, b.site("assets", id), "previous leads nowhere")
	}
	versions, err := os.ReadDir(b.site("releases"))
	require.NoError(b.t, err)
	for _, e := range versions {
		id, _, _ := strings.Cut(e.Name(), ".")
		assert.True(b.t, id == live || candidate != 0 && id == releaseID(candidate),
			"releases/%s stays, live is %s and version %d the candidate", e.Name(), live, candidate)
	}
	names := map[uint64]int{} // of each file, among the versions
	require.NoError(b.t, filepath.WalkDir(b.site("releases"), func(p string, e fs.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return err
		}
		info, err := e.Info()
		names[info.Sys().(*syscall.Stat_t).Ino]++
		return err
	}))
	require.NoError(b.t, filepath.WalkDir(b.site(), func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		assert.NotContains(b.t, e.Name(), ".tmp-", p)
		if e.Type().IsRegular() && strings.HasPrefix(p, b.site("releases", live)+"/") {
			info, err := e.Info()
			if err != nil {
				return err
			}
			st := info.Sys().(*syscall.Stat_t)
			assert.EqualValues(b.t, names[st.Ino], st.Nlink, "%s shares its file", p)
		}
		return nil
	}))
	if sc.keep != nil && *sc.keep == 0 {
		assert.NoDirExists(b.t, b.site("revisions"))
	}
	if sc.volume {
		assert.NoDirExists(b.t, filepath.Join(b.managedRoot, alice, "sites", host), "still on the volume")
		assert.Empty(b.t, linkAt(b.t, b.site("managed")))
	}
}

// livedThen is the versions that were live with v after them, each once.
func livedThen(lived []int, v int) []int {
	return append(slices.DeleteFunc(slices.Clone(lived), func(old int) bool { return old == v }), v)
}

// attempt is one kill: at step number kill, or after worker number run, with
// the caller or the agent gone. Then comes next, and all must be in order.
type attempt struct {
	kill, run int
	agent     bool
	repeat    bool   // next is the same call again, not another publish
	step      string // of the kill, with the operation of its worker
}

// switched says that the worker was killed when both links were moved and only
// its answer was missing.
func (a attempt) switched() bool {
	return a.step == sitefs.OpActivate+": answer" || a.step == sitefs.OpCommit+": answer"
}

// onVolume says that an adoption was killed before the site left the volume.
func (a attempt) onVolume() bool {
	step, ok := strings.CutPrefix(a.step, sitefs.OpAdopt+": ")
	return ok && !slices.Contains([]string{"adopt managed link", "adopt sign", "answer"}, step)
}

// died makes sure that the kill was where the attempt says, as what is allowed
// and counted for it rests on that: the steps are of an earlier call, and this
// one could have gone another way.
func (b *bench) died(a attempt) {
	b.t.Helper()
	runs := b.worker.seen()
	if a.kill == 0 {
		require.GreaterOrEqual(b.t, len(runs), a.run, "there was no worker %d: %v", a.run, runs)
		return
	}
	steps := noted(b.t, "steps")
	require.GreaterOrEqual(b.t, len(steps), a.kill, "no worker came to the step")
	require.Equal(b.t, a.step, steps[a.kill-1], "killed at another step")
	op, _, _ := strings.Cut(a.step, ": ")
	var killed []string
	for _, r := range runs {
		if r.killed() {
			killed = append(killed, r.op)
		}
	}
	require.Equal(b.t, []string{op}, killed, "the workers that were killed, of %v", runs)
}

// countWaiting notes how many files wait for their names in the site.
func (b *bench) countWaiting() {
	waiting := 0
	_ = filepath.WalkDir(b.site(), func(_ string, e fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(e.Name(), ".tmp-copy-") {
			waiting++
		}
		return nil // a worker is at work, so any may be gone
	})
	b.waiting = max(b.waiting, waiting)
}

func (b *bench) try(sc *scenario, a attempt) {
	b.t.Helper()
	b.calls++
	b.reset(sc)
	slow := newVisitor(100+b.calls%100, false)
	script, version := b.crowd.open(slow)
	ctx, cancel := context.WithCancel(b.ctx())
	defer cancel()
	give(b.t, a.kill)
	if sc.wide && a.kill > 0 {
		b.worker.watch(func(int) error {
			b.countWaiting()
			return nil
		})
	}
	if a.run > 0 {
		b.worker.watch(func(n int) error {
			switch {
			case n != a.run:
			case a.agent:
				return errAgentGone
			default:
				cancel()
			}
			return nil
		})
	}
	// It may succeed all the same: what comes after the switch is only logged.
	if a.switched() && sc.makes > 0 {
		// The agent undoes this switch. Who loaded the new page in between
		// finds its script nowhere, as before there were revisions. Only the
		// script of that version may be missing, only in this call.
		b.crowd.undone.Store(&undoneSwitch{
			version: fmt.Sprintf("version(%d)", sc.makes),
			live: func() bool {
				target, err := os.Readlink(b.site("current"))
				return err != nil || filepath.Base(target) == releaseID(sc.makes)
			},
		})
	}
	tolerated := b.crowd.tolerated.Load()
	_ = b.with(ctx, func() error { return sc.call(b) })
	b.died(a)
	if b.crowd.undone.Load() != nil {
		b.crowd.pause(func() { b.crowd.undone.Store(nil) })
		if missing := b.crowd.tolerated.Load() - tolerated; missing > 0 {
			require.NotEqual(b.t, sc.makes, b.versionAt("current"), "a script was missing and the switch was not undone")
			require.LessOrEqual(b.t, missing, int64(len(b.crowd.rounds)), "more scripts were missing than there are visitors")
		}
	}
	if a.agent {
		b.worker.watch(nil)
		b.boot()
	}
	if !sc.asIs {
		body, _ := b.crowd.get(slow, script)
		require.Equal(b.t, version, body, "the script of the page opened before")
	}
	b.worker.watch(nil)
	give(b.t, 0)

	lived := sc.lived
	live := b.checkLive(sc)
	require.Contains(b.t, []int{lived[len(lived)-1], sc.makes}, live)
	lived = livedThen(lived, live)
	b.crowd.look()
	candidate := 0
	if !a.repeat && live != sc.makes {
		candidate = sc.makes
	}

	if a.repeat {
		require.NoError(b.t, sc.call(b), "the same call again")
		if sc.makes > 0 {
			lived = livedThen(lived, sc.makes)
		}
	} else {
		require.NoError(b.t, b.publish(host, 90), "a publish")
		lived = livedThen(lived, 90)
	}
	if sc.keep == nil {
		// Without the setting only so many are kept. Then the panel sends it.
		lived = lived[len(lived)-1-sc.kept:]
		now := *sc
		now.keep = keeping(5)
		sc = &now
		b.set(sc.keep)
		b.crowd.pause(func() {})
		require.NoError(b.t, b.apply())
	}
	if sc.full {
		b.limit(0)
	}
	b.crowd.pause(func() {})
	require.Equal(b.t, lived[len(lived)-1], b.checkLive(sc))
	b.checkSettled(sc, candidate)
	b.checkRevisions(sc, lived, candidate, a)
	b.crowd.look()
}

// with runs call with ctx as the context of its caller.
func (b *bench) with(ctx context.Context, call func() error) error {
	b.caller = ctx
	defer func() { b.caller = nil }()
	return call()
}

// checkRevisions makes sure that no version that was live is lost, and brings
// each back byte for byte.
func (b *bench) checkRevisions(sc *scenario, lived []int, candidate int, a attempt) {
	b.t.Helper()
	listed := map[int]*agentv1.SiteRelease{}
	for _, r := range b.list(host) {
		var v int
		_, err := fmt.Sscanf(r.GetId(), "%08x-", &v)
		require.NoError(b.t, err)
		require.NotContains(b.t, listed, v, "a version is listed twice")
		listed[v] = r
	}
	want := slices.DeleteFunc(slices.Clone(lived[:len(lived)-1]), func(v int) bool { return v == sc.delete })
	if sc.prunes != 0 && a.onVolume() {
		require.NotContains(b.t, listed, sc.prunes, "pruned on the volume")
		want = slices.DeleteFunc(want, func(v int) bool { return v == sc.prunes })
	}
	want = want[max(0, len(want)-int(*sc.keep)):]
	if sc.full {
		// Any may have gone for space, but what is listed is whole.
		want = slices.DeleteFunc([]int{1, 2, 3, 4, 90}, func(v int) bool { return listed[v] == nil || listed[v].GetLive() })
		require.Equal(b.t, expected(b.files(13)), digests(b.t, b.path(second, "current")), "the other site")
	}
	if sc.delete != 0 && a.repeat {
		require.NotContains(b.t, listed, sc.delete, "deleted")
	}
	for _, v := range want {
		r := listed[v]
		require.NotNil(b.t, r, "version %d is lost, there are %v", v, listed)
		lossy := slices.Contains(sc.lossy, v)
		if r.GetIncomplete() {
			require.True(b.t, lossy, "version %d is incomplete", v)
		}
		b.crowd.pause(func() {})
		err := b.back(v)
		var refused refusal
		if lossy && errors.As(err, &refused) && refused.GetCode() == string(sitefs.CodeRevisionIncomplete) {
			continue
		}
		require.NoError(b.t, err, "going back to %d", v)
		require.Equal(b.t, v, b.checkLive(sc))
		if v == candidate {
			candidate = 0 // it went live now
		}
		b.checkSettled(sc, candidate)
	}
}

// TestKilledWorkerLive kills the worker at every step of a publish, going
// back, a removal and an adoption, and the caller or the agent between any two
// workers, while visitors load the page and its hashed script. With -short it
// kills at each step of an operation only the last time it is passed, and
// between two workers only one of the two.
func TestKilledWorkerLive(t *testing.T) {
	l, parent := newLab(t, 2<<30), t
	b := &bench{lab: l, kib: 16, saved: filepath.Join(l.root, "saved"), steps: map[string]int{}}
	l.change(alice, func(a *agentv1.Tenant) { a.Limits = &agentv1.ResourceLimits{DiskQuotaBytes: 1 << 30} })
	b.must(b.publish(host, 1))
	l.serve(alice, "alice", host)
	require.Eventually(t, func() bool {
		status, _, _, err := newVisitor(250, false).get(host, "/")
		return err == nil && status == http.StatusOK
	}, 30*time.Second, 50*time.Millisecond, "nginx serves the first version")
	require.Eventually(t, l.settled, 30*time.Second, 50*time.Millisecond)
	b.crowd = l.newCrowd(host)

	start := time.Now()
	all, ran := scenarios(), 0
	for _, sc := range all {
		t.Run(sc.name, func(t *testing.T) {
			ran++
			l.t = t
			defer func() { l.t = parent }()
			if sc.full {
				l.needQuota(t)
			}
			b.scenario(&sc)
		})
	}
	b.crowd.end()
	// With -run only some of them run, and no scenario reaches every step.
	if ran == len(all) {
		for _, step := range killSteps {
			assert.Positive(t, b.steps[step], "no kill at step %q", step)
		}
		for _, step := range quotaSteps {
			if l.quota != nil {
				assert.Positive(t, b.steps[step], "no kill at step %q", step)
			} else {
				t.Logf("NOT PROVEN HERE: no kill at step %q, which only a full quota leads to", step)
			}
		}
		assert.Greater(t, b.waiting, 1, "no worker was killed while several files waited for their names")
	} else {
		t.Logf("%d of %d scenarios ran, so nothing says that a worker was killed at every step", ran, len(all))
	}
	kills := 0
	for _, step := range slices.Concat(killSteps, quotaSteps, []string{"answer"}) {
		t.Logf("killed %4d times at %s", b.steps[step], step)
		kills += b.steps[step]
	}
	t.Logf("a killed worker left up to %d files waiting for their names", b.waiting)
	t.Logf("%d scripts were missing after an undone switch", b.crowd.tolerated.Load())
	t.Logf("%d kills at a step and %d between workers in %s, %d requests, %d failures",
		kills, b.between, time.Since(start).Round(time.Second), b.crowd.requests.Load(), b.crowd.failures.Load())
	assert.Zero(t, b.crowd.failures.Load())
}

func (b *bench) scenario(sc *scenario) {
	t := b.t
	b.kib, b.wide = 16, 0
	if sc.full {
		b.kib = 256
	}
	if sc.wide {
		b.wide = 80
	}
	b.crowd.pause(func() {
		require.NoError(t, os.RemoveAll(b.home("alice")+"/sites"))
		require.NoError(t, os.RemoveAll(filepath.Join(b.volume.dir, alice)))
		b.useVolume(sc.volume)
		give(t, 0)
		if b.quota != nil {
			b.limit(0)
		}
		b.quotaFree = nil
		sc.build(b)
		b.save()
		if sc.full {
			// The worker finds out by itself, from the kernel.
			b.allowed = b.used() + 64<<10
		}
	})
	b.reset(sc)
	b.must(sc.call(b))
	steps, runs := noted(t, "steps"), len(b.worker.seen())
	require.NotEmpty(t, steps)
	for i, line := range steps {
		// The last time a step is passed is after the switch, if there is one.
		if (testing.Short() || sc.wide && i%23 != 0) && slices.Contains(steps[i+1:], line) {
			continue
		}
		for _, repeat := range []bool{true, false} {
			if testing.Short() && repeat != (i%2 == 0) {
				continue
			}
			b.named(fmt.Sprintf("killed at %d, %s, repeat %t", i+1, line, repeat), func() { b.try(sc, attempt{kill: i + 1, repeat: repeat, step: line}) })
			_, step, _ := strings.Cut(line, ": ")
			b.steps[step]++
		}
	}
	for run := 1; run <= runs; run++ {
		for _, agent := range []bool{false, true} {
			if testing.Short() && agent != (run%2 == 0) {
				continue
			}
			b.named(fmt.Sprintf("after worker %d, agent gone %t", run, agent), func() {
				b.try(sc, attempt{run: run, agent: agent, repeat: run%2 == 0})
			})
			b.between++
		}
	}
	t.Logf("%d steps, %d workers", len(steps), runs)
}

// named runs one attempt as a test of its own: each starts from the saved
// state, so one that fails does not keep the others from being made.
func (b *bench) named(what string, do func()) {
	parent, failures := b.t, b.crowd.failures.Load()
	parent.Run(what, func(t *testing.T) {
		b.t = t
		defer func() {
			b.t = parent
			if n := b.crowd.failures.Load() - failures; n > 0 {
				t.Errorf("%d answers to visitors were wrong", n)
			}
			if !t.Failed() {
				return
			}
			t.Logf("steps: %q", tail(noted(t, "steps"), 6))
			log := strings.Split(strings.TrimSpace(b.noted.String()), "\n")
			t.Logf("the agent's log ends with:\n%s", strings.Join(tail(log, 4), "\n"))
			out, _ := exec.Command("find", b.site(), "-printf", "%n %P %l\n").CombinedOutput() // #nosec G204 -- the test's own site
			t.Logf("%s", out)
		}()
		do()
	})
}

func tail(lines []string, n int) []string { return lines[max(0, len(lines)-n):] }

// TestRevisionCostLive publishes a site of 500 MiB again with 10 MiB changed
// and compares the quota and what was written with what the design allows.
func TestRevisionCostLive(t *testing.T) {
	l := newLab(t, 3<<30)
	l.needQuota(t)
	l.useVolume(false)
	for _, keep := range []uint32{5, 0} {
		t.Run(fmt.Sprint("keep ", keep), func(t *testing.T) {
			require.NoError(t, os.RemoveAll(l.home("alice")+"/sites"))
			l.keep(keep)
			one := newBigSite(500, mib)
			two := one.with(1, 100, 10)
			l.deployed(host, 1, one.archive(t, nil, ""))
			require.NoError(t, l.applied())
			before, disk := l.used(), l.homes.sectors()

			give(t, 0)
			start := time.Now()
			l.deployed(host, 2, two.archive(t, one, releaseID(1)))
			took := time.Since(start)
			workers, sectors := written(t), l.homes.sectors()-disk
			after := l.used()
			t.Logf("keep %d, incremental: the quota went from %s to %s, %s more; the workers wrote %s, the disk %s; archive and deploy took %s%s",
				keep, inMiB(before), inMiB(after), inMiB(after-before), inMiB(workers), inMiB(sectors), took.Round(time.Millisecond), uncounted())
			assert.LessOrEqual(t, workers, uint64(15*mib), "bytes the workers wrote")
			assert.LessOrEqual(t, sectors, uint64(15*mib), "bytes the disk was given")
			assert.Equal(t, two.digests(t), digests(t, l.path(host, "current")))
			if keep == 0 {
				then := time.Now().Add(-2 * time.Hour)
				require.NoError(t, os.Chtimes(l.path(host, "assets", releaseID(1)), then, then))
				require.NoError(t, l.applied())
				after = l.used()
				t.Logf("keep 0, assets expired: %s more than before the publish", inMiB(after-before))
				assert.LessOrEqual(t, after, before+2*mib)
			} else {
				assert.LessOrEqual(t, after, before+12*mib)
			}
			checkSite(t, l.node, host)

			// No limit is set for a full archive: it writes each file and then
			// swaps it for a link.
			three := two.with(2, 300, 10)
			give(t, 0)
			disk = l.homes.sectors()
			l.deployed(host, 3, three.archive(t, nil, ""))
			t.Logf("keep %d, full archive: %s more quota; the workers wrote %s, the disk %s",
				keep, inMiB(l.used()-after), inMiB(written(t)), inMiB(l.homes.sectors()-disk))
			checkSite(t, l.node, host)
			if keep > 0 {
				require.NoError(t, l.wentBack(host, 1))
				assert.Equal(t, one.digests(t), digests(t, l.path(host, "current")))
				checkSite(t, l.node, host)
			}
		})
	}
}

func inMiB(n uint64) string { return fmt.Sprintf("%.2f MiB", float64(int64(n))/mib) } // #nosec G115 -- a difference may be negative

func uncounted() string {
	if emulated() {
		return " (EMULATED: this time does not count)"
	}
	return ""
}

// deployed publishes version v from an archive.
func (l *lab) deployed(site string, v int, archive string) {
	l.t.Helper()
	resp, err := l.deployFile(site, releaseID(v), archive)
	require.NoError(l.t, err)
	require.Nil(l.t, resp.GetError(), "%v", resp.GetError())
	require.True(l.t, resp.GetRelease().GetLive())
}

func (l *lab) applied() error { return (&bench{lab: l}).apply() }

func (l *lab) wentBack(site string, v int) error {
	resp, err := l.client.Activate(l.t.Context(), &agentv1.ActivateSiteRequest{TenantId: alice, Domain: site, ReleaseId: releaseID(v)})
	if err == nil && resp.GetError() != nil {
		return mistakeOf(resp.GetError())
	}
	return err
}

// versions are the versions of a site that can be made live, the live one
// left out, by age.
func (l *lab) versions(site string) []int {
	l.t.Helper()
	resp, err := l.client.ListReleases(l.t.Context(), &agentv1.ListSiteReleasesRequest{TenantId: alice, Domain: site})
	require.NoError(l.t, err)
	var got []int
	for _, r := range resp.GetReleases() {
		var v int
		_, err := fmt.Sscanf(r.GetId(), "%08x-", &v)
		require.NoError(l.t, err)
		if !r.GetLive() {
			assert.False(l.t, r.GetIncomplete(), "version %d", v)
			got = append(got, v)
		}
	}
	slices.Sort(got)
	return got
}

// requireSettled asserts that version v, which the live one replaced, is a
// revision by now. The list shows one that still waits for that all the same.
func (l *lab) requireSettled(site string, v int) {
	l.t.Helper()
	require.NoDirExists(l.t, l.path(site, "releases/"+releaseID(v)), "version %d is not settled", v)
	target, err := os.Readlink(l.path(site, "previous"))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	require.NoError(l.t, err)
	for _, unsettled := range []string{"releases/", "./assets/"} {
		require.False(l.t, strings.HasPrefix(target, unsettled), "previous leads to %s", target)
	}
}

// fills makes sure that alice cannot write size bytes, by trying: the kernel
// has to refuse it for the quota.
func (l *lab) fills(size uint64) {
	l.t.Helper()
	name := filepath.Join(l.home("alice"), "probe")
	cmd := exec.Command("dd", "if=/dev/zero", "of="+name, "bs=64K", fmt.Sprint("count=", size/(64<<10)), "conv=fsync") // #nosec G204 -- the test's own arguments
	cmd.Env = []string{"LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(liveIDs["alice"]), Gid: uint32(liveIDs["alice"])}} // #nosec G115 -- small constants
	out, err := cmd.CombinedOutput()
	require.Error(l.t, err, "%s fit", inMiB(size))
	require.Contains(l.t, string(out), "Disk quota exceeded")
	require.NoError(l.t, os.Remove(name))
}

// TestFullQuotaLive publishes and goes back with the quota full. Without
// QuotaFree the workers learn of it only from the kernel, as EDQUOT.
func TestFullQuotaLive(t *testing.T) {
	l, parent := newLab(t, 1<<30), t
	l.needQuota(t)
	known := l.quotaFree
	const files, size = 64, 128 << 10 // 8 MiB, of which a version changes 1.5

	// history publishes versions 1 to 5 and lets free bytes be left.
	var made map[int]*bigSite
	history := func(site string, free uint64) {
		l.keep(5)
		made = map[int]*bigSite{0: newBigSite(files, size)}
		for v := 1; v <= 5; v++ {
			made[v] = made[v-1].with(v, v*12, 12)
			l.deployed(site, v, made[v].archive(l.t, nil, ""))
		}
		require.Equal(l.t, []int{1, 2, 3, 4}, l.versions(site))
		l.limit(l.used() + free)
	}
	whole := func(site string, v int) {
		l.t.Helper()
		assert.Equal(l.t, made[v].digests(l.t), digests(l.t, l.path(site, "current")), "version %d", v)
		checkSite(l.t, l.node, site)
	}
	part := func(name string, do func()) {
		parent.Run(name, func(t *testing.T) {
			l.t = t
			defer func() { l.t = parent }()
			l.limit(0)
			require.NoError(t, os.RemoveAll(l.home("alice")+"/sites"))
			require.NoError(t, os.RemoveAll(filepath.Join(l.volume.dir, alice)))
			l.quotaFree = nil
			l.useVolume(false)
			do()
		})
	}

	for _, tells := range []bool{false, true} {
		part(fmt.Sprint("a full archive, the node tells the quota: ", tells), func() {
			if tells {
				l.quotaFree = known
				l.boot()
			}
			history(host, 256<<10)
			made[6] = made[5].with(6, 0, 40) // 5 MiB
			l.fills(5 * mib)
			start := time.Now()
			l.deployed(host, 6, made[6].archive(l.t, nil, ""))
			took := time.Since(start)
			left := l.versions(host)
			gone := 5 - len(left)
			assert.GreaterOrEqual(l.t, gone, 2, "steps of freeing")
			assert.Equal(l.t, []int{1, 2, 3, 4, 5}[gone:], left, "the oldest went, and no other")
			assert.Contains(l.t, l.noted.String(), "revisions removed")
			l.t.Logf("a publish that freed %d revisions took %s%s", gone, took.Round(time.Millisecond), uncounted())
			whole(host, 6)
			l.limit(0)
			for _, v := range left {
				require.NoError(l.t, l.wentBack(host, v))
				whole(host, v)
			}
		})
	}
	part("an incremental upload", func() {
		history(host, 256<<10)
		made[6] = made[5].with(6, 0, 20)
		l.fills(5 * mib / 2)
		l.deployed(host, 6, made[6].archive(l.t, made[5], releaseID(5)))
		left := l.versions(host)
		assert.Less(l.t, len(left), 5)
		assert.Equal(l.t, []int{1, 2, 3, 4, 5}[5-len(left):], left)
		whole(host, 6)
	})
	part("one that cannot fit removes nothing", func() {
		l.quotaFree = known
		l.boot()
		history(host, 256<<10)
		made[6] = made[5].with(6, 0, files) // 8 MiB, and history has 6
		l.fills(8 * mib)
		resp, err := l.deployFile(host, releaseID(6), made[6].archive(l.t, made[5], releaseID(5)))
		require.NoError(l.t, err)
		assert.Equal(l.t, string(sitefs.CodeQuotaExceeded), resp.GetError().GetCode())
		assert.Equal(l.t, []int{1, 2, 3, 4}, l.versions(host))
		whole(host, 5)
		l.limit(0)
		require.NoError(l.t, l.wentBack(host, 1))
		whole(host, 1)
	})
	for _, v := range []int{1, 3} {
		part(fmt.Sprint("going back to ", v), func() {
			history(host, 0)
			l.fills(64 << 10)
			require.NoError(l.t, l.wentBack(host, v))
			whole(host, v)
			left := l.versions(host)
			l.t.Logf("going back to %d on a full quota left %v", v, left)
			l.limit(0)
			for _, old := range left {
				require.NoError(l.t, l.wentBack(host, old))
				whole(host, old)
			}
		})
	}
	part("a site on the release volume", func() {
		// The other site has history in the home; this one has its version
		// before on the volume, and no room to move it.
		history(second, 0)
		other := made
		l.limit(0)
		l.useVolume(true)
		l.change(alice, func(a *agentv1.Tenant) {
			a.StaticRevisions = nil
			a.Limits = &agentv1.ResourceLimits{DiskQuotaBytes: 64 * mib}
		})
		made = map[int]*bigSite{1: newBigSite(files, size)}
		made[2] = made[1].with(2, 0, 32) // 4 MiB of version 1 have to move
		l.deployed(host, 1, made[1].archive(l.t, nil, ""))
		l.deployed(host, 2, made[2].archive(l.t, nil, ""))
		before := filepath.Join(l.volume.dir, alice, "sites", host, "releases", releaseID(1))
		require.DirExists(l.t, before)
		l.keep(5)
		l.limit(l.used() + 256<<10)
		l.fills(4 * mib)

		require.EqualError(l.t, l.applied(), "not settled")
		assert.Equal(l.t, made[1].digests(l.t), digests(l.t, before), "the only copy stays")
		assert.Equal(l.t, made[2].digests(l.t), digests(l.t, l.path(host, "current")))
		assert.Contains(l.t, l.noted.String(), "the site stays on the release volume")
		assert.Equal(l.t, []int{1, 2, 3, 4}, l.versions(second), "a move removes no history")

		// The volume takes a publish. The live copies change places in the
		// home, so only a larger version needs room there: this one 2 MiB.
		made[3] = newBigSite(files+16, size)
		free := l.used()
		l.worker.watch(nil)
		l.deployed(host, 3, made[3].archive(l.t, nil, ""))
		l.t.Logf("a publish on the volume: the quota went from %s to %s; the workers: %v", inMiB(free), inMiB(l.used()), l.worker.seen())
		assert.True(l.t, slices.ContainsFunc(l.worker.seen(), func(r workerRun) bool { return r.op == sitefs.OpMakeRoom }), "room was made")
		assert.Equal(l.t, made[3].digests(l.t), digests(l.t, l.path(host, "current")))
		left := l.versions(second)
		assert.Less(l.t, len(left), 4, "history of the other site made room")
		assert.Equal(l.t, []int{1, 2, 3, 4}[4-len(left):], left)

		l.limit(0)
		require.NoError(l.t, l.applied())
		assert.NoDirExists(l.t, filepath.Join(l.volume.dir, alice, "sites", host))
		checkSite(l.t, l.node, host)
		require.Contains(l.t, l.versions(host), 2)
		require.NoError(l.t, l.wentBack(host, 2))
		whole(host, 2)
		made = other
		for _, v := range left {
			require.NoError(l.t, l.wentBack(second, v))
			whole(second, v)
		}
	})
}

// backLimit is how long the panel waits for going back.
const backLimit = 40 * time.Second

// TestGoingBackTimeLive goes back in a site of 2 GiB and in one of 50,000
// files, with nothing of them in the caches.
func TestGoingBackTimeLive(t *testing.T) {
	l, parent := newLab(t, 6<<30), t
	l.useVolume(false)
	l.keep(5)
	entries := sitefs.MaxEntries - 204 // with 202 folders and 2 pages 50,000
	many, large := newBigSite(entries, 4<<10), newBigSite(2047, mib)
	large.half = true
	for _, c := range []struct {
		name     string
		one, two *bigSite
	}{
		{"50,000 files, 500 changed", many, many.with(1, 1000, 500)},
		{"50,000 files, all changed", many, many.with(1, 0, entries)},
		{"2 GiB, 20 MiB changed", large, large.with(1, 100, 20)},
		{"2 GiB, all changed", large, large.with(1, 0, 2047)},
	} {
		t.Run(c.name, func(t *testing.T) {
			l.t = t
			defer func() { l.t = parent }()
			require.NoError(t, os.RemoveAll(l.home("alice")+"/sites"))
			l.boot()
			publish := func(v int, s, base *bigSite, baseID string) {
				archive := s.archive(t, base, baseID)
				l.worker.watch(nil)
				start := time.Now()
				l.deployed(host, v, archive)
				t.Logf("publish %d: %s with the upload; extract %s, switch %s, settle %s%s", v, time.Since(start).Round(time.Millisecond),
					l.phase(sitefs.OpExtract), l.phase(sitefs.OpActivate), l.phase(sitefs.OpSettle), uncounted())
			}
			publish(1, c.one, nil, "")
			publish(2, c.two, c.one, releaseID(1))
			require.Equal(t, []int{1}, l.versions(host), "the publish is settled")
			for _, back := range []struct {
				to   int
				want *bigSite
			}{{1, c.one}, {2, c.two}} {
				l.requireSettled(host, back.to)
				l.homes.cool()
				l.worker.watch(nil)
				start := time.Now()
				err := l.wentBack(host, back.to)
				took := time.Since(start)
				var ops []string
				for _, r := range l.worker.seen() {
					ops = append(ops, fmt.Sprintf("%s %s", r.op, r.took.Round(time.Millisecond)))
				}
				t.Logf("going back to %d, cold: %s; restore %s, switch %s, settle %s (%s)%s", back.to, took.Round(time.Millisecond),
					l.phase(sitefs.OpRestore), l.phase(sitefs.OpActivate), l.phase(sitefs.OpSettle), strings.Join(ops, ", "), uncounted())
				require.NoError(t, err)
				if !emulated() {
					assert.Less(t, took, backLimit)
				}
				assert.Equal(t, back.want.digests(t), digests(t, l.path(host, "current")))
				checkSite(t, l.node, host)
			}
		})
	}
}

func (l *lab) phase(op string) time.Duration { return l.worker.took(op).Round(time.Millisecond) }

// maxRounds is how many hourly rounds a move off the release volume may take
// in the test below.
const maxRounds = 12

// TestAdoptionTimeLive moves a site of 50,000 files, all of which differ from
// the live ones, off the release volume as the hourly round does. That gives
// one call two minutes. Then it gives each only a quarter of what the move
// took, as on a slower disk: every round has to go on from the one before.
func TestAdoptionTimeLive(t *testing.T) {
	l, parent := newLab(t, 4<<30), t
	entries := sitefs.MaxEntries - 204 // see TestGoingBackTimeLive
	one := newBigSite(entries, 4<<10)
	two := one.with(1, 0, entries)
	for _, keep := range []uint32{5, 0} {
		took := time.Duration(0)
		for _, slow := range []bool{false, true} {
			t.Run(fmt.Sprintf("keep %d, slow %t", keep, slow), func(t *testing.T) {
				l.t = t
				defer func() { l.t = parent }()
				limit := idleAdoptTimeout
				if slow {
					if took == 0 {
						t.Skip("the move did not end above")
					}
					limit = took / 4
				}
				require.NoError(t, os.RemoveAll(l.home("alice")+"/sites"))
				require.NoError(t, os.RemoveAll(filepath.Join(l.volume.dir, alice)))
				l.useVolume(true)
				l.change(alice, func(a *agentv1.Tenant) { a.StaticRevisions = nil })
				l.deployed(host, 1, one.archive(t, nil, ""))
				l.deployed(host, 2, two.archive(t, nil, ""))
				require.Equal(t, "managed/"+releaseID(1), linkAt(t, l.path(host, "previous")))
				l.change(alice, func(a *agentv1.Tenant) { a.StaticRevisions = &agentv1.StaticRevisions{Keep: keep} })
				l.homes.cool()
				l.volume.cool()

				start, done := time.Now(), false
				for round := 1; !done && round <= maxRounds; round++ {
					l.worker.watch(nil)
					began := time.Now()
					var err error
					done, err = l.svc.settleSite(t.Context(), alice, host, l.svc.idleWait, limit)
					t.Logf("keep %d, round %d of at most %s: %s, done %t, error %v; adopt %s, settle %s; %d objects, %d assets%s",
						keep, round, limit.Round(time.Millisecond), time.Since(began).Round(time.Millisecond), done, err,
						l.phase(sitefs.OpAdopt), l.phase(sitefs.OpSettle),
						filesIn(t, l.path(host, "revisions", "objects")), filesIn(t, l.path(host, "assets")), uncounted())
				}
				require.True(t, done, "the site is still on the release volume after %d rounds", maxRounds)
				if !slow {
					took = time.Since(start)
				}
				assert.NoDirExists(t, filepath.Join(l.volume.dir, alice, "sites", host))
				assert.Equal(t, two.digests(t), digests(t, l.path(host, "current")))
				checkSite(t, l.node, host)
				if keep > 0 {
					require.Equal(t, []int{1}, l.versions(host))
					require.NoError(t, l.wentBack(host, 1))
					assert.Equal(t, one.digests(t), digests(t, l.path(host, "current")))
					checkSite(t, l.node, host)
				}
			})
		}
	}
}

// filesIn is how many files are below dir, which need not be there.
func filesIn(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() {
			n++
		}
		return err
	})
	if !errors.Is(err, fs.ErrNotExist) {
		require.NoError(t, err)
	}
	return n
}
