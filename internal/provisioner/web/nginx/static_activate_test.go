package nginx_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// rejectMark is what the fake nginx refuses in an activation test.
const rejectMark = "REJECTED-MARKER"

// activationNode is a staticNode whose sites have links: Move switches
// them, and the reader of live versions follows them.
type activationNode struct {
	*staticNode

	mu       sync.Mutex
	current  map[string]string // site -> the version its link names
	versions map[string]*nginx.LiveRelease
	// log holds what happened, in order: "check", "reload", "move <site>"
	// and "undo <site>".
	log []string
	// moveHook and undoHook, when set, run inside Move and undo, before the
	// links change.
	moveHook, undoHook func(site string) error
}

func (n *activationNode) onMove(hook func(site string) error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.moveHook = hook
}

func (n *activationNode) onUndo(hook func(site string) error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.undoHook = hook
}

// hooks returns the current hooks, or ones that do nothing.
func (n *activationNode) hooks() (move, undo func(site string) error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	move, undo = n.moveHook, n.undoHook
	nothing := func(string) error { return nil }
	if move == nil {
		move = nothing
	}
	if undo == nil {
		undo = nothing
	}
	return move, undo
}

func newActivationNode(t *testing.T) *activationNode {
	t.Helper()
	n := &activationNode{staticNode: newStaticNode(t), current: map[string]string{}, versions: map[string]*nginx.LiveRelease{}}
	n.p.WithSuspendedDir(filepath.Join(n.root, "suspended"))
	n.guard()
	n.set(func() {
		n.reject = rejectMark
		n.test = func() (platform.CmdResult, error) {
			n.note("check")
			problem := n.checkConfig()
			if n.outside {
				problem = "unknown directive in conf.d/operator.conf"
			}
			if problem != "" {
				return platform.CmdResult{ExitCode: 1, Stderr: "nginx: [emerg] " + problem}, nil
			}
			return platform.CmdResult{}, nil
		}
		n.reload = func() (platform.CmdResult, error) {
			n.note("reload")
			return platform.CmdResult{}, nil
		}
	})
	return n
}

func (n *activationNode) note(event string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.log = append(n.log, event)
}

// events returns what happened since the last call.
func (n *activationNode) events() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	log := n.log
	n.log = nil
	return log
}

func count(events []string, prefix string) int {
	total := 0
	for _, e := range events {
		if strings.HasPrefix(e, prefix) {
			total++
		}
	}
	return total
}

func (n *activationNode) live(site string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.current[site]
}

// link makes the version id live, as a switch of the links does.
func (n *activationNode) link(site, id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.current[site] = id
	n.releases.set(site, n.versions[site+"/"+id], nil)
}

func (n *activationNode) keep(site string, live nginx.LiveRelease) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.versions[site+"/"+live.ID] = &live
}

// activation activates live for site of tenant, with the panel's choice of
// client-side routing left to the node.
func (n *activationNode) activation(tenant, site string, live nginx.LiveRelease) nginx.StaticActivation {
	n.keep(site, live)
	return nginx.StaticActivation{Tenant: tenant, Site: site, Live: live, Mode: siteconfig.ModeAuto, Move: func(context.Context) (func(context.Context) error, error) {
		n.note("move " + site)
		move, _ := n.hooks()
		if err := move(site); err != nil {
			return nil, err
		}
		before := n.live(site)
		n.link(site, live.ID)
		return func(context.Context) error {
			n.note("undo " + site)
			_, undo := n.hooks()
			if err := undo(site); err != nil {
				return err
			}
			n.link(site, before)
			return nil
		}, nil
	}}
}

// serve provisions sites for alice, each live at releaseOne with its own
// rules, and forgets what that did.
func (n *activationNode) serve(sites ...string) *provisioner.TenantInfo {
	n.t.Helper()
	tenant := n.tenant()
	for _, site := range sites {
		n.keep(site, nginx.LiveRelease{ID: releaseOne, Config: markedRules(n.t, "one of "+site), HTMLFiles: 2})
		n.link(site, releaseOne)
		tenant.Domains = append(tenant.Domains, staticSite(site, site, releaseOne, "auto"))
	}
	n.provision(tenant)
	n.events()
	return tenant
}

// version is a release whose rules hold mark.
func version(t *testing.T, id, mark string) nginx.LiveRelease {
	t.Helper()
	return nginx.LiveRelease{ID: id, Config: markedRules(t, mark), HTMLFiles: 2}
}

// assertAgrees checks that the rules on disk are those of the version each
// site's link names, that nginx accepts them, and that the next pass has
// nothing to write, whatever release the panel still names.
func (n *activationNode) assertAgrees(tenant *provisioner.TenantInfo) {
	n.t.Helper()
	n.assertConfigValid()
	for _, d := range tenant.Domains {
		site := d.StaticSite.Site
		n.mu.Lock()
		live := n.versions[site+"/"+n.current[site]]
		n.mu.Unlock()
		want := siteconfig.Resolve(live.Config, siteconfig.Mode(d.StaticSite.SPAMode), live.HTMLFiles)
		assert.Equal(n.t, renderRules(n.t, want), n.rules(site), site)
		status := n.status(d.Name)
		assert.Equal(n.t, want, status.Effective, site)
		assert.Empty(n.t, status.Warning, site)
		assert.True(n.t, status.Loaded, site)
	}
	before := map[string]string{}
	for _, d := range tenant.Domains {
		before[d.StaticSite.Site] = n.rules(d.StaticSite.Site)
	}
	result := n.provision(tenant)
	assert.Zero(n.t, result.Changed, result.Messages)
	for site, rules := range before {
		assert.Equal(n.t, rules, n.rules(site), site)
		assert.Empty(n.t, n.status(site).Warning, site)
	}
}

// start runs an activation in the background.
func (n *activationNode) start(ctx context.Context, a nginx.StaticActivation) <-chan error {
	done := make(chan error, 1)
	go func() { done <- n.p.ActivateStatic(ctx, a) }()
	return done
}

func pending(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("the activation ended early: %v", err)
	default:
	}
}

// pace makes the next changed activations wait: it activates rules on a
// site of its own.
func (n *activationNode) pace(tenant *provisioner.TenantInfo) {
	n.t.Helper()
	site := tenant.Domains[len(tenant.Domains)-1].StaticSite.Site
	require.NoError(n.t, n.p.ActivateStatic(n.t.Context(), n.activation("alice", site, version(n.t, releaseThree, "pace"))))
	n.events()
}

func TestActivateStaticSameRules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "z.example")
		n.pace(tenant)
		start, reads := time.Now(), n.releases.count("a.example")

		// The file now says what the panel left open, with the same rules.
		live, spa := version(t, releaseTwo, "one of a.example"), false
		live.Config.SPA = &spa
		require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", live)))
		assert.Equal(t, []string{"move a.example"}, n.events())
		assert.Zero(t, time.Since(start), "only the links move, at once")
		assert.Equal(t, siteconfig.SourceFile, n.status("a.example").Effective.SPASource)
		assert.Equal(t, releaseTwo, n.live("a.example"))

		// The panel learns of the version: nothing to read or to load.
		tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
		tenant.Domains[1].StaticSite.ReleaseID = releaseThree
		n.assertAgrees(tenant)
		assert.Empty(t, n.events())
		assert.Equal(t, reads, n.releases.count("a.example"))
	})
}

func TestActivateStaticChangedRules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		old := n.rules("a.example")
		onMove := ""
		n.onMove(func(string) error { onMove = n.rules("a.example"); return nil })
		onCheck := ""
		inner := n.test
		n.set(func() {
			n.test = func() (platform.CmdResult, error) {
				onCheck = n.rules("a.example")
				return inner()
			}
		})

		require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two"))))
		assert.Equal(t, []string{"check", "move a.example", "reload"}, n.events())
		assert.NotEqual(t, old, onCheck, "the rules are written before nginx -t")
		assert.Equal(t, onCheck, onMove)
		assert.Contains(t, n.rules("a.example"), "two")
		tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
		n.assertAgrees(tenant)
		assert.Empty(t, n.events(), "nothing is left to check or load")
	})
}

// TestActivateStaticPace activates changed rules on fifty sites within one
// second: the first goes at once, the rest share one reload five seconds
// later.
func TestActivateStaticPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		sites := make([]string, 50)
		for i := range sites {
			sites[i] = fmt.Sprintf("s%02d.example", i)
		}
		tenant := n.serve(sites...)
		var reloads []time.Time
		n.set(func() {
			n.reload = func() (platform.CmdResult, error) {
				reloads = append(reloads, time.Now())
				return platform.CmdResult{}, nil
			}
		})
		results := make([]<-chan error, len(sites))
		for i, site := range sites {
			results[i] = n.start(t.Context(), n.activation("alice", site, version(t, releaseTwo, "two of "+site)))
			time.Sleep(20 * time.Millisecond)
		}
		for i, done := range results {
			assert.NoError(t, <-done, sites[i])
		}
		require.Len(t, reloads, 2)
		assert.Equal(t, 5*time.Second, reloads[1].Sub(reloads[0]))
		assert.Equal(t, 2, count(n.events(), "check"))
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticOneRefused has one bad member in a group of three.
func TestActivateStaticOneRefused(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		t.Run(fmt.Sprintf("nginx names no file=%t", anonymous), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				n.set(func() { n.anonymous = anonymous })
				tenant := n.serve("a.example", "b.example", "c.example", "z.example")
				n.pace(tenant)
				kept, keptCopy := n.rules("b.example"), n.copyOf("b.example")

				a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
				b := n.start(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, rejectMark)))
				c := n.start(t.Context(), n.activation("alice", "c.example", version(t, releaseTwo, "two")))
				assert.NoError(t, <-a)
				assert.NoError(t, <-c)
				err := <-b
				require.ErrorIs(t, err, nginx.ErrRulesRejected)
				assert.ErrorContains(t, err, "rejected", "nginx's message is kept")

				events := n.events()
				assert.Equal(t, 1, count(events, "reload"))
				assert.Zero(t, count(events, "move b.example"))
				assert.Equal(t, kept, n.rules("b.example"))
				assert.Equal(t, keptCopy, n.copyOf("b.example"))
				assert.Equal(t, releaseOne, n.live("b.example"))
				assert.Equal(t, releaseTwo, n.live("a.example"))
				assert.Equal(t, releaseTwo, n.live("c.example"))
				n.assertAgrees(tenant)
				assert.Empty(t, n.events())
			})
		})
	}
}

// TestActivateStaticFailedReload proves a failed reload takes every member
// of the group back to the version before.
func TestActivateStaticFailedReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "b.example", "z.example")
		n.pace(tenant)
		kept := map[string]string{"a.example": n.rules("a.example"), "b.example": n.rules("b.example")}
		n.set(func() { n.failReload = true })
		start := time.Now()
		a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
		b := n.start(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, "two")))
		for _, done := range []<-chan error{a, b} {
			err := <-done
			require.ErrorContains(t, err, "reload failed")
			require.NotErrorIs(t, err, nginx.ErrRulesRejected)
		}
		assert.ElementsMatch(t, []string{"check", "move a.example", "move b.example", "undo b.example", "undo a.example"}, n.events())
		for site, rules := range kept {
			assert.Equal(t, rules, n.rules(site))
			assert.Equal(t, "# Account: alice\n"+rules, n.copyOf(site))
			assert.Equal(t, releaseOne, n.live(site))
		}

		// The reload may have reached nginx before it failed, so its rules
		// are not known: a version with the rules on disk needs a reload too.
		n.set(func() { n.failReload = false })
		require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseThree, "one of a.example"))))
		assert.Equal(t, []string{"check", "move a.example", "reload"}, n.events())
		assert.Equal(t, 10*time.Second, time.Since(start), "a failed reload counts for the pace")
		n.assertAgrees(tenant)
		assert.Empty(t, n.events())
	})
}

// TestActivateStaticPassAfterFailedReload proves the next pass reloads what
// a failed reload left unsure.
func TestActivateStaticPassAfterFailedReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		n.set(func() { n.failReload = true })
		require.Error(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two"))))
		n.events()
		n.set(func() { n.failReload = false })
		n.assertAgrees(tenant)
		assert.Equal(t, []string{"check", "reload"}, n.events())
		require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseThree, "one of a.example"))))
		assert.Equal(t, []string{"move a.example"}, n.events(), "back to normal")
	})
}

// TestActivateStaticFailedUndo proves links that could not be put back are
// reported, hold up no other member, and are read again by the next pass.
func TestActivateStaticFailedUndo(t *testing.T) {
	for name, fail := range map[string]func() error{
		"an error": func() error { return errors.New("worker failed") },
		"a panic":  func() error { panic("undo") },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				logs := captureLogs(t)
				tenant := n.serve("a.example", "b.example", "z.example")
				n.pace(tenant)
				n.onUndo(func(site string) error {
					if site == "b.example" {
						return fail()
					}
					return nil
				})
				n.set(func() { n.failReload = true })
				a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
				b := n.start(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, "two")))
				err := <-a
				require.ErrorContains(t, err, "reload failed")
				assert.NotContains(t, err.Error(), "links")
				err = <-b
				require.ErrorContains(t, err, "reload failed")
				require.ErrorContains(t, err, "put the links back")
				assert.Equal(t, 1, logs.count("static site: putting the links back failed"))

				assert.Equal(t, releaseOne, n.live("a.example"))
				require.Equal(t, releaseTwo, n.live("b.example"), "the links stayed on the new version")
				n.set(func() { n.failReload = false })
				n.provision(tenant)
				assert.Contains(t, n.rules("b.example"), "two", "the pass reads which version is live")
				reads := n.releases.count("b.example")
				n.provision(tenant)
				assert.Equal(t, reads, n.releases.count("b.example"), "once")
				n.events()
				n.assertAgrees(tenant)
			})
		})
	}
}

// TestActivateStaticFailedMove proves a switch that fails takes only its
// own rules back.
func TestActivateStaticFailedMove(t *testing.T) {
	for name, fail := range map[string]func() error{
		"an error": func() error { return errors.New("worker failed") },
		"a panic":  func() error { panic("move") },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example", "b.example", "z.example")
				n.pace(tenant)
				kept := n.rules("a.example")
				n.onMove(func(site string) error {
					if site == "a.example" {
						return fail()
					}
					return nil
				})
				a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
				b := n.start(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, "two")))
				err := <-a
				require.ErrorContains(t, err, "move the links")
				require.NotErrorIs(t, err, nginx.ErrRulesRejected)
				require.NoError(t, <-b)
				assert.Equal(t, 1, count(n.events(), "reload"))
				assert.Equal(t, kept, n.rules("a.example"))
				assert.Contains(t, n.rules("b.example"), "two")

				// Alone in its group: nothing changed, so nothing reloads.
				err = n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
				require.ErrorContains(t, err, "move the links")
				assert.Equal(t, []string{"check", "move a.example"}, n.events())
				// The rules stay those nginx runs: a version that keeps
				// them moves at once.
				n.onMove(nil)
				n.assertAgrees(tenant)
				assert.Empty(t, n.events())
				require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseThree, "one of a.example"))))
				assert.Equal(t, []string{"move a.example"}, n.events())
			})
		})
	}
}

// TestActivateStaticFailedMoveWithUndo proves a switch that failed half way
// and says how to undo it is undone, also without a reload in sight.
func TestActivateStaticFailedMoveWithUndo(t *testing.T) {
	for name, mark := range map[string]string{"same rules": "one of a.example", "changed rules": "two"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example")
				a := n.activation("alice", "a.example", version(t, releaseTwo, mark))
				move := a.Move
				a.Move = func(ctx context.Context) (func(context.Context) error, error) {
					undo, err := move(ctx)
					require.NoError(t, err)
					return undo, errors.New("the worker's answer was lost")
				}
				require.ErrorContains(t, n.p.ActivateStatic(t.Context(), a), "answer was lost")
				assert.Equal(t, 1, count(n.events(), "undo a.example"))
				assert.Equal(t, releaseOne, n.live("a.example"))
				reads := n.releases.count("a.example")
				n.assertAgrees(tenant)
				assert.Equal(t, reads+1, n.releases.count("a.example"), "the pass makes sure of the live version")

				// A switch that works leaves nothing to make sure of.
				require.Error(t, n.p.ActivateStatic(t.Context(), a))
				require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseThree, "three"))))
				tenant.Domains[0].StaticSite.ReleaseID = releaseThree
				n.assertAgrees(tenant)
				assert.Equal(t, reads+1, n.releases.count("a.example"))
			})
		})
	}
}

// TestActivateStaticCancelledWhileWaiting proves a caller that gives up in
// the wait leaves at once and without a trace, and that the rest of the
// group goes on at the same time as before, also when it led the group.
func TestActivateStaticCancelledWhileWaiting(t *testing.T) {
	for _, first := range []bool{true, false} {
		t.Run(fmt.Sprintf("first=%t", first), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example", "b.example", "c.example", "z.example")
				n.pace(tenant)
				kept, start := n.rules("b.example"), time.Now()
				ctx, cancel := context.WithCancel(t.Context())
				wait := func(ctx context.Context, site string) <-chan error {
					done := n.start(ctx, n.activation("alice", site, version(t, releaseTwo, "two")))
					synctest.Wait()
					return done
				}
				var a, b <-chan error
				if first {
					b = wait(ctx, "b.example")
					a = wait(t.Context(), "a.example")
				} else {
					a = wait(t.Context(), "a.example")
					b = wait(ctx, "b.example")
				}
				c := wait(t.Context(), "c.example")
				time.Sleep(2 * time.Second)
				cancel()
				require.ErrorIs(t, <-b, context.Canceled)
				assert.Equal(t, 2*time.Second, time.Since(start))
				pending(t, a)
				assert.Empty(t, n.events(), "nothing is written while the group waits")
				assert.Equal(t, kept, n.rules("b.example"))

				require.NoError(t, <-a)
				require.NoError(t, <-c)
				assert.Equal(t, 5*time.Second, time.Since(start))
				assert.Equal(t, 1, count(n.events(), "reload"))
				assert.Equal(t, kept, n.rules("b.example"))
				assert.Equal(t, releaseOne, n.live("b.example"))
				n.assertAgrees(tenant)
			})
		})
	}
}

// TestActivateStaticCancelledAtTheLock proves a caller that gives up while
// another change holds the config lock is left out of the group it then
// runs for the others.
func TestActivateStaticCancelledAtTheLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "b.example", "z.example")
		n.pace(tenant)
		ctx, cancel := context.WithCancel(t.Context())
		a := n.start(ctx, n.activation("alice", "a.example", version(t, releaseTwo, "two")))
		synctest.Wait()
		b := n.start(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, "two")))
		synctest.Wait()
		unlock := nginx.LockConfigMutation()
		time.Sleep(5 * time.Second)
		// Its turn came in the same instant: let it reach the lock.
		for range 10000 {
			runtime.Gosched()
		}
		cancel()
		unlock()
		require.ErrorIs(t, <-a, context.Canceled)
		require.NoError(t, <-b)
		assert.Equal(t, []string{"check", "move b.example", "reload"}, n.events())
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticCancelledEveryone proves a group everyone left does
// nothing, and the next activation finds a working queue.
func TestActivateStaticCancelledEveryone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "b.example", "z.example")
		n.pace(tenant)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		a := n.start(ctx, n.activation("alice", "a.example", version(t, releaseTwo, "two")))
		b := n.start(ctx, n.activation("alice", "b.example", version(t, releaseTwo, "two")))
		require.ErrorIs(t, <-a, context.DeadlineExceeded)
		require.ErrorIs(t, <-b, context.DeadlineExceeded)
		require.ErrorIs(t, n.p.ActivateStatic(ctx, n.activation("alice", "a.example", version(t, releaseTwo, "one of a.example"))),
			context.DeadlineExceeded, "nor does a caller that gave up before it called")
		time.Sleep(10 * time.Second)
		assert.Empty(t, n.events())
		require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two"))))
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticCancelledOnceStarted proves a caller that gives up once
// its group writes gets the true result, and neither its switch nor the
// checks are cut short.
func TestActivateStaticCancelledOnceStarted(t *testing.T) {
	for _, fails := range []bool{false, true} {
		t.Run(fmt.Sprintf("reload fails=%t", fails), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example")
				ctx, cancel := context.WithCancel(t.Context())
				inner := n.test
				n.set(func() {
					n.failReload = fails
					n.test = func() (platform.CmdResult, error) { cancel(); return inner() }
				})
				a := n.activation("alice", "a.example", version(t, releaseTwo, "two"))
				move := a.Move
				a.Move = func(ctx context.Context) (func(context.Context) error, error) {
					assert.NoError(t, ctx.Err())
					_, limited := ctx.Deadline()
					assert.True(t, limited, "a switch holds the config lock: it has a deadline")
					undo, err := move(ctx)
					return func(ctx context.Context) error { assert.NoError(t, ctx.Err()); return undo(ctx) }, err
				}
				err := n.p.ActivateStatic(ctx, a)
				if fails {
					require.ErrorContains(t, err, "reload failed")
					assert.Equal(t, releaseOne, n.live("a.example"))
				} else {
					require.NoError(t, err)
					assert.Equal(t, releaseTwo, n.live("a.example"))
				}
				n.set(func() { n.failReload = false })
				n.assertAgrees(tenant)
			})
		})
	}
}

// TestActivateStaticWithoutVHost proves a site no vhost serves yet only gets
// its links, and that the pass that adds the vhost writes the rules of the
// version switched to, also when it read the one before.
func TestActivateStaticWithoutVHost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("z.example")
		n.pace(tenant)
		start := time.Now()
		n.keep("new.example", version(t, releaseOne, "one"))
		n.link("new.example", releaseOne)
		n.releases.during = func(site string) {
			n.releases.during = nil
			done := n.start(t.Context(), n.activation("alice", site, version(t, releaseTwo, "two")))
			assert.NoError(t, <-done)
			assert.Equal(t, []string{"move new.example"}, n.events())
			assert.NoFileExists(t, n.rulesPath(site))
		}
		both := n.tenant(staticSite("z.example", "z.example", releaseThree, "auto"), staticSite("new.example", "new.example", releaseOne, "auto"))
		n.provision(both)
		assert.Zero(t, time.Since(start))
		assert.Contains(t, n.rules("new.example"), "two")
		n.assertAgrees(both)
	})
}

// TestActivateStaticDomainReloads proves a pass and a node reload during the
// wait go at once, and neither moves the group's turn.
func TestActivateStaticDomainReloads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "z.example")
		n.pace(tenant)
		start := time.Now()
		a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
		time.Sleep(3 * time.Second)

		n.provision(n.bob(plainSite("bob.example")))
		assert.Equal(t, 3*time.Second, time.Since(start), "a domain does not wait")
		assert.Equal(t, []string{"check", "reload"}, n.events())
		unlock := nginx.LockConfigMutation()
		err := nginx.ReloadNode(t.Context(), n.plat)
		unlock()
		require.NoError(t, err)
		assert.Equal(t, []string{"reload"}, n.events())
		synctest.Wait()
		pending(t, a)
		assert.NotContains(t, n.rules("a.example"), "two")

		require.NoError(t, <-a)
		assert.Equal(t, 5*time.Second, time.Since(start), "nor does it put off the group")
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticSameSiteTwice proves the later of two calls for a site
// wins, whether both wait or the later one needs no reload.
func TestActivateStaticSameSiteTwice(t *testing.T) {
	for name, mark := range map[string]string{"both wait": "three", "the later keeps the rules": "one of a.example"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example", "b.example", "z.example")
				n.pace(tenant)
				first := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
				synctest.Wait()
				other := n.start(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, "two")))
				synctest.Wait()
				second := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseThree, mark)))
				require.NoError(t, <-second)
				require.ErrorIs(t, <-first, nginx.ErrActivationSuperseded)
				require.NoError(t, <-other, "the group goes on without its first member")
				assert.Equal(t, releaseThree, n.live("a.example"))
				assert.Equal(t, 1, count(n.events(), "move a.example"), "the earlier version never went live")
				n.assertAgrees(tenant)
			})
		})
	}
}

// TestActivateStaticSameSiteTwiceLaterGivesUp proves a later call that left
// or failed to switch does not take the earlier one's place.
func TestActivateStaticSameSiteTwiceLaterGivesUp(t *testing.T) {
	for name, later := range map[string]func(t *testing.T, n *activationNode) error{
		"cancelled": func(t *testing.T, n *activationNode) error {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			return n.p.ActivateStatic(ctx, n.activation("alice", "a.example", version(t, releaseThree, "three")))
		},
		"its switch fails": func(t *testing.T, n *activationNode) error {
			n.onMove(func(string) error { return errors.New("worker failed") })
			defer func() { n.onMove(nil) }()
			return n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseThree, "one of a.example")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example", "z.example")
				n.pace(tenant)
				first := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
				synctest.Wait()
				require.Error(t, later(t, n))
				require.NoError(t, <-first)
				assert.Equal(t, releaseTwo, n.live("a.example"))
				n.assertAgrees(tenant)
			})
		})
	}
}

// TestActivateStaticOtherAccount proves nobody activates a version on a
// site of another account, also when the agent knows the owner only from
// the disk.
func TestActivateStaticOtherAccount(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		t.Run(fmt.Sprintf("restarted=%t", restarted), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example")
				kept := n.rules("a.example")
				if restarted {
					n.restart()
				}
				for _, mark := range []string{"one of a.example", "two"} {
					err := n.p.ActivateStatic(t.Context(), n.activation("bob", "a.example", version(t, releaseTwo, mark)))
					require.ErrorIs(t, err, nginx.ErrSiteOfOtherAccount)
					require.NotErrorIs(t, err, nginx.ErrRulesRejected)
				}
				assert.Empty(t, n.events())
				assert.Equal(t, kept, n.rules("a.example"))
				assert.Equal(t, "alice", n.owner("a.example"))
				n.provision(tenant)
				n.assertAgrees(tenant)
			})
		})
	}
}

// TestActivateStaticSiteChangesHandsWhileWaiting proves the owner is checked
// again when the group starts.
func TestActivateStaticSiteChangesHandsWhileWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "z.example")
		n.pace(tenant)
		a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
		synctest.Wait()
		rest := n.tenant(tenant.Domains[1])
		rest.RemovedDomains = []provisioner.DomainInfo{{Name: "a.example"}}
		n.provision(rest)
		bobs := n.bob(staticSite("a.example", "a.example", releaseOne, "auto"))
		n.provision(bobs)
		require.ErrorIs(t, <-a, nginx.ErrSiteOfOtherAccount)
		assert.Equal(t, releaseOne, n.live("a.example"))
		n.assertAgrees(bobs)
	})
}

// TestActivateStaticNodeInvalid proves a node whose config nginx refuses for
// another reason moves nothing and blames no customer, whenever that
// reason appears; it is worth another try once it is gone.
func TestActivateStaticNodeInvalid(t *testing.T) {
	sites := []string{"a.example", "b.example", "c.example"}
	for name, test := range map[string]struct {
		// marks are the rules the three members bring.
		marks [3]string
		// check runs before the i-th nginx -t of the group, from 1.
		check func(n *activationNode, i int) (platform.CmdResult, bool)
	}{
		"from the start": {
			marks: [3]string{"two", "two", "two"},
			check: func(n *activationNode, _ int) (platform.CmdResult, bool) {
				n.outside = true
				return platform.CmdResult{}, false
			},
		},
		"with a bad member as well": {
			marks: [3]string{"two", rejectMark, "two"},
			check: func(n *activationNode, _ int) (platform.CmdResult, bool) {
				n.outside = true
				return platform.CmdResult{}, false
			},
		},
		"once some members were accepted alone": {
			// 1 and 2 are the group, 3 is a.example alone.
			marks: [3]string{"two", "fine", "REJECTED-MARKER"},
			check: func(n *activationNode, i int) (platform.CmdResult, bool) {
				n.anonymous = true
				n.outside = i > 3
				return platform.CmdResult{}, false
			},
		},
		"nginx cannot run": {
			marks: [3]string{"two", "two", "two"},
			check: func(*activationNode, int) (platform.CmdResult, bool) { return platform.CmdResult{ExitCode: -1}, true },
		},
		"nginx cannot run for the second check": {
			marks: [3]string{"two", rejectMark, "two"},
			check: func(_ *activationNode, i int) (platform.CmdResult, bool) {
				return platform.CmdResult{ExitCode: -1}, i == 2
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve(append(slices.Clone(sites), "z.example")...)
				n.pace(tenant)
				inner, checks := n.test, 0
				n.set(func() {
					n.test = func() (platform.CmdResult, error) {
						checks++
						if res, done := test.check(n, checks); done {
							return res, nil
						}
						return inner()
					}
				})
				results := make([]<-chan error, len(sites))
				for i, site := range sites {
					results[i] = n.start(t.Context(), n.activation("alice", site, version(t, releaseTwo, test.marks[i])))
					synctest.Wait()
				}
				for i, done := range results {
					err := <-done
					require.Error(t, err, sites[i])
					require.NotErrorIs(t, err, nginx.ErrRulesRejected, sites[i])
				}
				events := n.events()
				assert.Zero(t, count(events, "move"))
				assert.Zero(t, count(events, "reload"))
				// The rules in force stay known as such: an ordinary deploy
				// goes on meanwhile.
				require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "b.example", version(t, releaseThree, "one of b.example"))))
				assert.Equal(t, []string{"move b.example"}, n.events())
				n.set(func() { n.outside, n.test = false, inner })
				n.assertAgrees(tenant)
				assert.Empty(t, n.events(), "no reload is left over")
				require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two"))))
			})
		})
	}
}

// TestActivateStaticOrdinaryDeployOnABrokenNode proves a version that keeps
// the rules goes live while nginx refuses the node's config and a pass of
// another account left its reload pending.
func TestActivateStaticOrdinaryDeployOnABrokenNode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		n.set(func() { n.outside = true })
		n.provisionFails(n.bob(plainSite("bob.example")))
		// The account's own pass could not apply a version either.
		n.keep("a.example", version(t, releaseTwo, "two"))
		n.link("a.example", releaseTwo)
		tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
		n.provisionFails(tenant)
		require.Contains(t, n.status("a.example").Warning, "could not apply")
		n.events()
		require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseThree, "one of a.example"))))
		assert.Equal(t, []string{"move a.example"}, n.events())
		assert.Empty(t, n.status("a.example").Warning)
	})
}

// TestActivateStaticRulesNotLoaded proves rules on disk that nginx has not
// loaded yet count as changed: links alone would leave the old ones running.
func TestActivateStaticRulesNotLoaded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		// A pass writes the rules of another mode and cannot reload.
		n.keep("a.example", nginx.LiveRelease{ID: releaseTwo, HTMLFiles: 2})
		n.link("a.example", releaseTwo)
		tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
		n.set(func() { n.failReload = true })
		_, err := n.p.Provision(t.Context(), tenant)
		require.ErrorContains(t, err, "reload failed")
		n.set(func() { n.failReload = false })
		n.events()
		require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", nginx.LiveRelease{ID: releaseThree, HTMLFiles: 2})))
		assert.Equal(t, []string{"check", "move a.example", "reload"}, n.events())
		n.assertAgrees(tenant)
		assert.Empty(t, n.events())
	})
}

// withMode is a with the panel's choice of client-side routing.
func withMode(a nginx.StaticActivation, mode siteconfig.Mode) nginx.StaticActivation {
	a.Mode = mode
	return a
}

// TestActivateStaticAfterRestart proves an activation does not wait for the
// account's first pass, which then finds nothing to do.
func TestActivateStaticAfterRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		tenant.Domains[0].StaticSite.SPAMode = "on"
		n.provision(tenant)
		n.keep("b.example", version(t, releaseOne, "one"))
		n.link("b.example", releaseOne)
		bobs := n.bob(staticSite("b.example", "b.example", releaseOne, "auto"))
		n.provision(bobs)
		n.restart()
		n.events()

		two := version(t, releaseTwo, "two")
		require.NoError(t, n.p.ActivateStatic(t.Context(), withMode(n.activation("alice", "a.example", two), siteconfig.ModeOn)))
		assert.Equal(t, []string{"check", "move a.example", "reload"}, n.events())
		assert.Equal(t, renderRules(t, siteconfig.Resolve(two.Config, siteconfig.ModeOn, 2)), n.rules("a.example"))
		require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("bob", "b.example", version(t, releaseTwo, "two"))),
			"the vhosts of other sites stay without an account")
		n.events()
		n.assertAgrees(tenant)
		n.assertAgrees(bobs)
		assert.Empty(t, n.events())
	})
}

// TestActivateStaticRefusedAfterRestart proves the rules without a file,
// which stand in for ones that went missing, follow the panel's choice
// before the account's first pass too.
func TestActivateStaticRefusedAfterRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		tenant.Domains[0].StaticSite.SPAMode = "on"
		n.provision(tenant)
		n.restart()
		require.NoError(t, os.Remove(n.rulesPath("a.example")))

		a := withMode(n.activation("alice", "a.example", version(t, releaseTwo, rejectMark)), siteconfig.ModeOn)
		require.ErrorIs(t, n.p.ActivateStatic(t.Context(), a), nginx.ErrRulesRejected)
		assert.Equal(t, renderRules(t, siteconfig.Resolve(nil, siteconfig.ModeOn, 0)), n.rules("a.example"))
		n.provision(tenant)
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticMode proves the panel's choice given with an activation
// replaces the last pass's, so the same settings need a reload, and the next
// pass finds nothing to do.
func TestActivateStaticMode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		a := withMode(n.activation("alice", "a.example", version(t, releaseTwo, "one of a.example")), siteconfig.ModeOn)
		require.NoError(t, n.p.ActivateStatic(t.Context(), a))
		assert.Equal(t, []string{"check", "move a.example", "reload"}, n.events())
		assert.Equal(t, siteconfig.SourcePanel, n.status("a.example").Effective.SPASource)
		tenant.Domains[0].StaticSite.SPAMode = "on"
		n.assertAgrees(tenant)
		assert.Empty(t, n.events())
	})
}

// logHook calls do at the first record whose message holds message.
type logHook struct {
	slog.Handler
	message string
	do      func()
	once    sync.Once
}

func (h *logHook) Handle(ctx context.Context, r slog.Record) error {
	if strings.Contains(r.Message, h.message) {
		h.once.Do(h.do)
	}
	return h.Handler.Handle(ctx, r)
}

func onLog(t *testing.T, message string, do func()) {
	t.Helper()
	before := slog.Default()
	slog.SetDefault(slog.New(&logHook{Handler: slog.NewTextHandler(io.Discard, nil), message: message, do: do}))
	t.Cleanup(func() { slog.SetDefault(before) })
}

// TestActivateStaticNewerMode changes the panel's choice after a call for
// a.example began with the older one.
func TestActivateStaticNewerMode(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, n *activationNode, tenant *provisioner.TenantInfo) <-chan error{
		"by a pass while the call waits for its turn": func(t *testing.T, n *activationNode, tenant *provisioner.TenantInfo) <-chan error {
			a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
			time.Sleep(time.Second)
			n.provision(tenant)
			return a
		},
		"by a pass while the call waits for the config lock": func(t *testing.T, n *activationNode, tenant *provisioner.TenantInfo) <-chan error {
			// The call comes when the pass holds the lock and has yet to
			// record the choice: it just met another site's failed read.
			n.releases.set("y.example", nil, errors.New("unreadable"))
			both := *tenant
			both.Domains = append([]provisioner.DomainInfo{staticSite("y.example", "y.example", releaseOne, "auto")}, tenant.Domains...)
			var a <-chan error
			onLog(t, "static site live version unreadable", func() {
				a = n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
				for range 10000 {
					runtime.Gosched()
				}
			})
			n.provision(&both)
			require.NotNil(t, a)
			return a
		},
		"by a later call that gives up": func(t *testing.T, n *activationNode, _ *provisioner.TenantInfo) <-chan error {
			a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
			synctest.Wait()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			later := withMode(n.activation("alice", "a.example", version(t, releaseThree, "three")), siteconfig.ModeOn)
			require.ErrorIs(t, n.p.ActivateStatic(ctx, later), context.DeadlineExceeded)
			return a
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example", "z.example")
				n.pace(tenant)
				tenant.Domains[0].StaticSite.SPAMode = "on"
				require.NoError(t, <-change(t, n, tenant))
				assert.Equal(t, siteconfig.SourcePanel, n.status("a.example").Effective.SPASource)
				assert.Contains(t, n.rules("a.example"), "two")
				n.events()
				n.assertAgrees(tenant)
				assert.Empty(t, n.events())
			})
		})
	}
}

// TestActivateStaticRefusesBeforeAnything lists the calls that never reach
// the site.
func TestActivateStaticRefusesBeforeAnything(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		invalid := errors.New("line 3: unknown key")
		for name, change := range map[string]func(a *nginx.StaticActivation){
			"invalid settings":             func(a *nginx.StaticActivation) { a.Live.ConfigErr = invalid },
			"settings the node refuses":    func(a *nginx.StaticActivation) { a.Live.Config = refusedConfig(t) },
			"no version":                   func(a *nginx.StaticActivation) { a.Live.ID = "" },
			"no switch":                    func(a *nginx.StaticActivation) { a.Move = nil },
			"no account":                   func(a *nginx.StaticActivation) { a.Tenant = "" },
			"an account with a line break": func(a *nginx.StaticActivation) { a.Tenant = "alice\nreturn 200;" },
			"no routing choice":            func(a *nginx.StaticActivation) { a.Mode = "" },
			"an unknown routing choice":    func(a *nginx.StaticActivation) { a.Mode = "On" },
			"a site that is a path":        func(a *nginx.StaticActivation) { a.Site = "../a.example" },
		} {
			a := n.activation("alice", "a.example", version(t, releaseTwo, "two"))
			change(&a)
			err := n.p.ActivateStatic(t.Context(), a)
			require.Error(t, err, name)
			require.NotErrorIs(t, err, nginx.ErrRulesRejected, name)
			if name == "invalid settings" {
				require.ErrorIs(t, err, invalid)
			}
			if name == "settings the node refuses" {
				var settings *siteconfig.Error
				require.ErrorAs(t, err, &settings)
			}
		}
		assert.Empty(t, n.events())
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticAndPasses runs a pass of the same account around an
// activation; the pass always carries what the panel knew before it.
func TestActivateStaticAndPasses(t *testing.T) {
	// rereads makes a pass read a.example: the panel names another release.
	rereads := func(tenant *provisioner.TenantInfo) {
		tenant.Domains[0].StaticSite.ReleaseID = "c0ffee00-0000-4000-8000-000000000000"
	}
	start := func(t *testing.T) (*activationNode, *provisioner.TenantInfo) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "z.example")
		n.pace(tenant)
		tenant.Domains[1].StaticSite.ReleaseID = releaseThree
		return n, tenant
	}
	t.Run("the pass ends while the activation waits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, tenant := start(t)
			a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
			time.Sleep(time.Second)
			rereads(tenant)
			n.provision(tenant)
			assert.Contains(t, n.rules("a.example"), "one of a.example")
			require.NoError(t, <-a)
			assert.Contains(t, n.rules("a.example"), "two")
			n.assertAgrees(tenant)
		})
	})
	for _, fails := range []bool{false, true} {
		t.Run(fmt.Sprintf("the pass read the older version, the reload fails=%t", fails), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, tenant := start(t)
				a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
				time.Sleep(4 * time.Second)
				rereads(tenant)
				n.releases.during = func(site string) {
					n.releases.during = nil
					n.set(func() { n.failReload = fails })
					if err := <-a; fails {
						assert.ErrorContains(t, err, "reload failed")
					} else {
						assert.NoError(t, err)
					}
					n.set(func() { n.failReload = false })
				}
				n.provision(tenant)
				want := map[bool]string{false: "two", true: "one of a.example"}[fails]
				assert.Contains(t, n.rules("a.example"), want)
				n.assertAgrees(tenant)
			})
		})
	}
	t.Run("the pass read the newer version and the reload fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, tenant := start(t)
			rereads(tenant)
			moved, read := make(chan struct{}), make(chan struct{})
			n.onMove(func(string) error {
				n.link("a.example", releaseTwo)
				close(moved)
				<-read
				n.link("a.example", releaseOne)
				return nil
			})
			n.set(func() { n.failReload = true })
			a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
			// The read begins before the group and sees its links.
			slow := &readAfter{fakeReleases: n.releases, wait: moved, read: read}
			n.p.WithStaticReleases(slow)
			pass := make(chan error, 1)
			go func() { _, err := n.p.Provision(context.Background(), tenant); pass <- err }()
			require.Error(t, <-a)
			n.set(func() { n.failReload = false })
			if err := <-pass; err != nil {
				// The pass may have reached its own reload first.
				require.ErrorContains(t, err, "reload failed")
			}
			n.onMove(nil)
			n.p.WithStaticReleases(n.releases)
			assert.Equal(t, releaseOne, n.live("a.example"))
			assert.Contains(t, n.rules("a.example"), "one of a.example")
			n.provision(tenant)
			n.assertAgrees(tenant)
		})
	})
	t.Run("the pass follows with the panel behind", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, tenant := start(t)
			require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two"))))
			n.assertAgrees(tenant)
		})
	})
	t.Run("the pass suspends the account while the activation waits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, tenant := start(t)
			a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
			time.Sleep(time.Second)
			_, err := n.p.Suspend(t.Context(), tenant)
			require.NoError(t, err)
			n.events()
			require.NoError(t, <-a)
			assert.Equal(t, []string{"move a.example"}, n.events())
			assert.NoFileExists(t, n.rulesPath("a.example"))
			n.provision(tenant)
			assert.Contains(t, n.rules("a.example"), "two")
			n.assertAgrees(tenant)
		})
	})
}

// readAfter answers a read with what is live once wait is closed, then
// closes read.
type readAfter struct {
	*fakeReleases
	wait, read chan struct{}
	once       sync.Once
}

func (r *readAfter) Live(ctx context.Context, t *provisioner.TenantInfo, site, wanted string) (*nginx.LiveRelease, error) {
	if site == "a.example" {
		<-r.wait
		defer r.once.Do(func() { close(r.read) })
	}
	return r.fakeReleases.Live(ctx, t, site, wanted)
}

// TestActivateStaticManyRefused proves fifty members of which most are
// refused never hold the config lock for more than a few checks at a time,
// and that each gets a true answer.
func TestActivateStaticManyRefused(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		t.Run(fmt.Sprintf("nginx names no file=%t", anonymous), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				sites := make([]string, map[bool]int{false: 50, true: 20}[anonymous])
				for i := range sites {
					sites[i] = fmt.Sprintf("s%02d.example", i)
				}
				tenant := n.serve(append(slices.Clone(sites), "z.example")...)
				n.pace(tenant)
				n.set(func() { n.anonymous = anonymous })
				// Holds of the lock are told apart by time: the clock stands
				// still within one.
				checks, reloads := map[time.Time]int{}, map[time.Time]int{}
				inner := n.test
				n.set(func() {
					n.test = func() (platform.CmdResult, error) { checks[time.Now()]++; return inner() }
					n.reload = func() (platform.CmdResult, error) { reloads[time.Now()]++; return platform.CmdResult{}, nil }
				})
				good := func(i int) bool { return i%5 == 4 }
				results := make([]<-chan error, len(sites))
				for i, site := range sites {
					mark := rejectMark
					if good(i) {
						mark = "two"
					}
					results[i] = n.start(t.Context(), n.activation("alice", site, version(t, releaseTwo, mark)))
					synctest.Wait()
				}
				for i, done := range results {
					if err := <-done; good(i) {
						assert.NoError(t, err, sites[i])
						assert.Equal(t, releaseTwo, n.live(sites[i]))
					} else {
						assert.ErrorIs(t, err, nginx.ErrRulesRejected, sites[i])
						assert.Equal(t, releaseOne, n.live(sites[i]))
					}
				}
				require.Greater(t, len(checks), 1)
				for at, runs := range checks {
					assert.LessOrEqual(t, runs, 9)
					for other := range checks {
						if other.After(at) {
							assert.GreaterOrEqual(t, other.Sub(at), 5*time.Second)
						}
					}
				}
				for _, runs := range reloads {
					assert.Equal(t, 1, runs)
				}
				n.assertAgrees(tenant)
			})
		})
	}
}

// TestActivateStaticOneRefusedOfMany proves one bad member holds up a large
// group by one more turn at most when nginx names its file.
func TestActivateStaticOneRefusedOfMany(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		sites := make([]string, 20)
		for i := range sites {
			sites[i] = fmt.Sprintf("s%02d.example", i)
		}
		tenant := n.serve(append(slices.Clone(sites), "z.example")...)
		n.pace(tenant)
		start := time.Now()
		results := make([]<-chan error, len(sites))
		for i, site := range sites {
			mark := "two"
			if i == len(sites)-1 {
				mark = rejectMark
			}
			results[i] = n.start(t.Context(), n.activation("alice", site, version(t, releaseTwo, mark)))
			synctest.Wait()
		}
		for _, done := range results[:len(sites)-1] {
			require.NoError(t, <-done)
		}
		require.ErrorIs(t, <-results[len(sites)-1], nginx.ErrRulesRejected)
		assert.Equal(t, 10*time.Second, time.Since(start))
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticSlowSwitches proves slow switches do not add up under
// the config lock, and even less while new files are served with old rules:
// those that no longer fit go with the next group.
func TestActivateStaticSlowSwitches(t *testing.T) {
	for name, mark := range map[string]string{"changed rules": "two", "no vhost any more": ""} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				sites := make([]string, 20)
				for i := range sites {
					sites[i] = fmt.Sprintf("s%02d.example", i)
				}
				tenant := n.serve(append(slices.Clone(sites), "z.example")...)
				n.pace(tenant)
				results := make([]<-chan error, len(sites))
				for i, site := range sites {
					results[i] = n.start(t.Context(), n.activation("alice", site, version(t, releaseTwo, "two")))
					synctest.Wait()
				}
				if mark == "" {
					_, err := n.p.Suspend(t.Context(), tenant)
					require.NoError(t, err)
				}
				n.events()
				// held is how long the moves of one hold of the lock took.
				var held, longest time.Duration
				last := time.Now()
				n.onMove(func(string) error {
					if time.Since(last) > 0 {
						held = 0
					}
					time.Sleep(4 * time.Second)
					last = time.Now()
					held += 4 * time.Second
					longest = max(longest, held)
					return nil
				})
				for i, done := range results {
					require.NoError(t, <-done, sites[i])
				}
				if mark != "" {
					assert.Equal(t, 8*time.Second, longest, "no switch starts after five seconds")
				} else {
					assert.Equal(t, 32*time.Second, longest, "nor, with the same rules, after thirty")
				}
				events := n.events()
				assert.Equal(t, len(sites), count(events, "move"), "each switched once")
				n.onMove(nil)
				if mark != "" {
					assert.Equal(t, 10, count(events, "reload"))
				} else {
					assert.Zero(t, count(events, "reload"))
					n.provision(tenant)
				}
				n.assertAgrees(tenant)
			})
		})
	}
}

// stuck is an activation whose switch and undo end only with their ctx, as
// when a process of the tenant keeps stopping the worker.
func (n *activationNode) stuck(tenant, site string, live nginx.LiveRelease) nginx.StaticActivation {
	a := n.activation(tenant, site, live)
	hang := func(event string) func(context.Context) error {
		return func(ctx context.Context) error {
			n.note(event + " " + site)
			<-ctx.Done()
			return ctx.Err()
		}
	}
	a.Move = func(ctx context.Context) (func(context.Context) error, error) {
		return hang("undo"), hang("move")(ctx)
	}
	return a
}

// TestActivateStaticStuckSwitch: a customer can make its own worker hang,
// and everyone else's domains wait for the config lock meanwhile. So one
// call holds it for seconds only, and the next ones are refused for a while.
func TestActivateStaticStuckSwitch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		nginx.SetStaticClock(n.p, time.Now)
		tenant := n.serve("a.example", "z.example")
		same := version(t, releaseTwo, "one of a.example")
		took := func(a nginx.StaticActivation, want time.Duration, wantErr error) {
			t.Helper()
			start := time.Now()
			err := n.p.ActivateStatic(t.Context(), a)
			require.ErrorIs(t, err, wantErr)
			assert.Equal(t, want, time.Since(start))
		}
		const lock = 6 * time.Second
		hang, good := n.stuck("alice", "a.example", same), n.activation("alice", "a.example", same)

		took(hang, lock, context.DeadlineExceeded)
		assert.Equal(t, []string{"move a.example", "undo a.example"}, n.events())
		took(good, 0, nginx.ErrSwitchesPaused)
		took(n.activation("alice", "z.example", version(t, releaseTwo, "other")), 0, nginx.ErrSwitchesPaused)
		assert.Empty(t, n.events(), "any site of the account, with nothing tried")
		require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("bob", "bob.example", same)), "other accounts go on")

		// The pause doubles, also when switches in between went well.
		time.Sleep(time.Minute)
		took(good, 0, nil)
		took(hang, lock, context.DeadlineExceeded)
		// It began with the switch, three seconds before the undo ended.
		time.Sleep(2*time.Minute - 4*time.Second)
		took(good, 0, nginx.ErrSwitchesPaused)
		time.Sleep(time.Second)
		for range 8 {
			took(hang, lock, context.DeadlineExceeded)
			time.Sleep(time.Hour)
		}
		took(good, 0, nil)

		// An hour without trouble starts it over.
		time.Sleep(time.Hour)
		took(hang, lock, context.DeadlineExceeded)
		time.Sleep(time.Minute)
		took(good, 0, nil)
		n.provision(tenant)
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticStuckSwitchInAGroup: one whose rules change as well gets
// the longer time of a group, and pauses the account all the same, also for
// its calls that wait already.
func TestActivateStaticStuckSwitchInAGroup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "b.example", "z.example")
		n.pace(tenant)
		start := time.Now()
		hang := n.start(t.Context(), n.stuck("alice", "a.example", version(t, releaseTwo, "two")))
		synctest.Wait()
		waits := n.start(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, "two")))
		require.ErrorIs(t, <-hang, context.DeadlineExceeded)
		assert.Equal(t, 25*time.Second, time.Since(start), "five seconds of pace, ten each for the switch and its undo")
		require.ErrorIs(t, <-waits, nginx.ErrSwitchesPaused)
		assert.Equal(t, 1, count(n.events(), "move"))
		n.provision(tenant)
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticPostponedGivesUp has more switches than fit into a
// group, and one caller that gives up at any moment: while it waits, in a
// group's hold before or after its member was postponed, or between two
// groups. It gets a true answer, and the others and later calls go on.
func TestActivateStaticPostponedGivesUp(t *testing.T) {
	// Two switches of four seconds fit into a group: the groups run from 5 to
	// 13 s, 18 to 26 s and 31 to 39 s.
	for position, moments := range map[int][]int{
		2: {1, 5, 7, 11, 13, 15, 18, 20, 24},
		4: {7, 13, 15, 20, 26, 28, 31, 33},
	} {
		for _, moment := range moments {
			after := time.Duration(moment) * time.Second
			t.Run(fmt.Sprintf("number %d after %s", position, after), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					n := newActivationNode(t)
					sites := make([]string, 6)
					for i := range sites {
						sites[i] = fmt.Sprintf("s%02d.example", i)
					}
					tenant := n.serve(append(slices.Clone(sites), "z.example")...)
					n.pace(tenant)
					n.onMove(func(string) error { time.Sleep(4 * time.Second); return nil })
					ctx, cancel := context.WithTimeout(t.Context(), after)
					defer cancel()
					results := make([]<-chan error, len(sites))
					start, answered := time.Now(), make(chan time.Duration, 1)
					for i, site := range sites {
						a := n.activation("alice", site, version(t, releaseTwo, "two"))
						if i != position {
							results[i] = n.start(t.Context(), a)
						} else {
							done := make(chan error, 1)
							results[i] = done
							go func() {
								err := n.p.ActivateStatic(ctx, a)
								answered <- time.Since(start)
								done <- err
							}()
						}
						synctest.Wait()
					}
					for i, done := range results {
						err := <-done
						if i == position && err != nil {
							require.ErrorIs(t, err, context.DeadlineExceeded)
							assert.Equal(t, releaseOne, n.live(sites[i]))
							assert.LessOrEqual(t, <-answered-after, 8*time.Second, "at the latest when its group postpones it")
							continue
						}
						require.NoError(t, err, sites[i])
						assert.Equal(t, releaseTwo, n.live(sites[i]))
					}
					n.onMove(nil)
					require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", sites[position], version(t, releaseThree, "three"))))
					n.assertAgrees(tenant)
				})
			})
		}
	}
}

// TestActivateStaticAnswersAtOnce proves a refused member does not wait for
// the end of its group, whoever came first.
func TestActivateStaticAnswersAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "b.example", "z.example")
		n.pace(tenant)
		start := time.Now()
		a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, rejectMark)))
		synctest.Wait()
		n.onMove(func(string) error { time.Sleep(4 * time.Second); return nil })
		b := n.start(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, "two")))
		require.ErrorIs(t, <-a, nginx.ErrRulesRejected)
		assert.Equal(t, 5*time.Second, time.Since(start))
		require.NoError(t, <-b)
		assert.Equal(t, 9*time.Second, time.Since(start))
		n.onMove(nil)
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticLastOneLeaves proves a call finds its turn whenever it
// comes after the only waiting one left.
func TestActivateStaticLastOneLeaves(t *testing.T) {
	for _, pause := range []time.Duration{0, time.Second, 4 * time.Second, 5 * time.Second, time.Minute} {
		t.Run(pause.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example", "z.example")
				n.pace(tenant)
				paced := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				require.ErrorIs(t, n.p.ActivateStatic(ctx, n.activation("alice", "a.example", version(t, releaseTwo, "two"))), context.DeadlineExceeded)
				time.Sleep(pause)
				called := time.Now()
				require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseThree, "three"))))
				assert.Equal(t, max(5*time.Second, called.Sub(paced)), time.Since(paced), "neither early nor late")
				assert.Equal(t, 1, count(n.events(), "reload"))
				n.assertAgrees(tenant)
			})
		})
	}
}

// TestActivateStaticNothingLeftBehind ends once the pace is over: synctest
// fails a test that leaves a goroutine, so none outlives an empty queue.
func TestActivateStaticNothingLeftBehind(t *testing.T) {
	for _, leaves := range []bool{false, true} {
		t.Run(fmt.Sprintf("the last one leaves=%t", leaves), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				n.pace(n.serve("a.example"))
				if !leaves {
					synctest.Wait()
					return
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				require.ErrorIs(t, n.p.ActivateStatic(ctx, n.activation("alice", "a.example", version(t, releaseTwo, "two"))), context.DeadlineExceeded)
				time.Sleep(4 * time.Second)
				synctest.Wait()
				assert.Empty(t, n.events())
			})
		})
	}
}

// TestActivateStaticOneAfterAnother lets every call arrive right after the
// answer to the one before, when the goroutine that runs the groups ends.
func TestActivateStaticOneAfterAnother(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		for i := range 200 {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			a := n.activation("alice", "a.example", version(t, releaseTwo, fmt.Sprintf("rules %d", i)))
			require.NoError(t, n.p.ActivateStatic(ctx, a), i)
			cancel()
		}
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticRulesCannotBeWritten proves a rules file that cannot be
// written fails its own site only, and that a refused one in the same group
// is still told apart.
func TestActivateStaticRulesCannotBeWritten(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "b.example", "c.example", "z.example")
		n.pace(tenant)
		var full atomic.Bool
		full.Store(true)
		n.failWrites(n.rulesPath("b.example"), full.Load)
		results := map[string]<-chan error{}
		for _, site := range []string{"a.example", "b.example", "c.example"} {
			mark := "two"
			if site == "a.example" {
				mark = rejectMark
			}
			results[site] = n.start(t.Context(), n.activation("alice", site, version(t, releaseTwo, mark)))
			synctest.Wait()
		}
		assert.ErrorIs(t, <-results["a.example"], nginx.ErrRulesRejected)
		assert.NoError(t, <-results["c.example"])
		err := <-results["b.example"]
		require.ErrorContains(t, err, "no space left")
		require.NotErrorIs(t, err, nginx.ErrRulesRejected)
		assert.Equal(t, 1, count(n.events(), "reload"))
		assert.Equal(t, releaseOne, n.live("b.example"))
		full.Store(false)
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticRulesChangedDuringTheCheck proves a rules file someone
// replaces during the group's check does not fail the others.
func TestActivateStaticRulesChangedDuringTheCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example", "b.example", "z.example")
		n.pace(tenant)
		inner := n.test
		n.set(func() {
			n.test = func() (platform.CmdResult, error) {
				if strings.Contains(n.rules("a.example"), "two") {
					require.NoError(t, os.WriteFile(n.rulesPath("a.example"), []byte("# Account: alice\n# something else\n"), 0o644))
				}
				return inner()
			}
		})
		a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
		synctest.Wait()
		b := n.start(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, "two")))
		err := <-a
		require.ErrorContains(t, err, "changed during their check")
		require.NotErrorIs(t, err, nginx.ErrRulesRejected)
		require.NoError(t, <-b)
		n.set(func() { n.test = inner })
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticPutBackFails proves rules that nginx accepted but that
// could not be taken back after a failed switch are reported, and the next
// pass takes them back.
func TestActivateStaticPutBackFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		var full atomic.Bool
		n.failWrites(n.rulesPath("a.example"), full.Load)
		n.onMove(func(string) error { full.Store(true); return errors.New("worker failed") })
		err := n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
		require.ErrorContains(t, err, "worker failed")
		require.ErrorContains(t, err, "no space left")
		require.Contains(t, n.rules("a.example"), "two")
		n.assertConfigValid()
		full.Store(false)
		n.onMove(nil)
		n.provision(tenant)
		assert.Contains(t, n.rules("a.example"), "one of a.example")
		n.assertAgrees(tenant)
	})
}

// TestActivateStaticPanicInCheck proves a panic in nginx -t or the reload
// answers every member, leaves the config lock free and only rules nginx
// accepted behind.
func TestActivateStaticPanicInCheck(t *testing.T) {
	for _, at := range []string{"check", "reload"} {
		t.Run(at, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example", "b.example", "z.example")
				n.pace(tenant)
				innerTest, innerReload := n.test, n.reload
				n.set(func() {
					boom := func() (platform.CmdResult, error) { panic("boom") }
					if at == "check" {
						n.test = boom
					} else {
						n.reload = boom
					}
				})
				logs := captureLogs(t)
				a := n.start(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, "two")))
				synctest.Wait()
				b := n.start(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, "two")))
				require.ErrorContains(t, <-b, "internal error")
				require.ErrorContains(t, <-a, "internal error")
				assert.Equal(t, 1, logs.count("static site activation panicked"))
				assert.Equal(t, releaseOne, n.live("a.example"))
				assert.Equal(t, releaseOne, n.live("b.example"))
				n.set(func() { n.test, n.reload = innerTest, innerReload })
				n.events()
				n.provision(tenant)
				if at == "reload" {
					assert.Equal(t, 1, count(n.events(), "reload"), "nginx may have got the one that panicked")
				}
				n.assertAgrees(tenant)
				require.NoError(t, n.p.ActivateStatic(t.Context(), n.activation("alice", "b.example", version(t, releaseTwo, "two"))))
			})
		})
	}
}

// TestActivateStaticMissingRules proves an activation finds the rules file
// gone and leaves one behind, whether its rules are refused or not.
func TestActivateStaticMissingRules(t *testing.T) {
	for name, mark := range map[string]string{"accepted": "one of a.example", "refused": rejectMark} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newActivationNode(t)
				tenant := n.serve("a.example")
				kept := n.rules("a.example")
				require.NoError(t, os.Remove(n.rulesPath("a.example")))
				err := n.p.ActivateStatic(t.Context(), n.activation("alice", "a.example", version(t, releaseTwo, mark)))
				if mark == rejectMark {
					require.ErrorIs(t, err, nginx.ErrRulesRejected)
				} else {
					require.NoError(t, err)
				}
				assert.Equal(t, kept, n.rules("a.example"))
				n.assertAgrees(tenant)
			})
		})
	}
}

// TestActivateStaticUncheckedRules proves rules whose check could not run,
// and that could not be taken off the disk either, never count as the ones
// in force: the same version again does not go live with its links alone.
func TestActivateStaticUncheckedRules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newActivationNode(t)
		tenant := n.serve("a.example")
		var full atomic.Bool
		n.failWrites(n.rulesPath("a.example"), full.Load)
		inner := n.test
		n.set(func() {
			n.test = func() (platform.CmdResult, error) {
				full.Store(true)
				return platform.CmdResult{ExitCode: -1}, nil
			}
		})
		bad := n.activation("alice", "a.example", version(t, releaseTwo, rejectMark))
		require.ErrorContains(t, n.p.ActivateStatic(t.Context(), bad), "no space left")
		require.Contains(t, n.rules("a.example"), rejectMark, "it could not be put back")
		require.Error(t, n.p.ActivateStatic(t.Context(), bad))
		assert.Equal(t, releaseOne, n.live("a.example"))

		full.Store(false)
		n.set(func() { n.test = inner })
		require.ErrorIs(t, n.p.ActivateStatic(t.Context(), bad), nginx.ErrRulesRejected)
		n.provision(tenant)
		n.assertAgrees(tenant)
	})
}
