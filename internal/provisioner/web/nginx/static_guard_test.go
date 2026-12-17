package nginx_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

func (n *staticNode) bob(domains ...provisioner.DomainInfo) *provisioner.TenantInfo {
	tenant := n.tenant(domains...)
	tenant.ID, tenant.Username = "t2", "bob"
	return tenant
}

// TestStaticRulesGuardEveryNginxCheck proves a missing rules file never
// fails nginx -t on the node: whatever runs it first puts the file back,
// with the rules last written, or after a restart the rules without a file
// until the owner's next pass reads the live version again.
func TestStaticRulesGuardEveryNginxCheck(t *testing.T) {
	paths := map[string]func(t *testing.T, n *staticNode){
		"another account's pass": func(t *testing.T, n *staticNode) {
			n.provision(n.bob(plainSite("bob.example")))
		},
		"node check before a reload, as renewal and host services do": func(t *testing.T, n *staticNode) {
			unlock := nginx.LockConfigMutation()
			defer unlock()
			require.NoError(t, nginx.ValidateNode(context.Background(), n.plat))
			require.NoError(t, nginx.ReloadNode(context.Background(), n.plat))
		},
		"reload alone": func(t *testing.T, n *staticNode) {
			unlock := nginx.LockConfigMutation()
			defer unlock()
			require.NoError(t, nginx.ReloadNode(context.Background(), n.plat))
			n.set(func() { assert.Empty(t, n.checkConfig()) })
		},
	}
	for name, run := range paths {
		for _, restart := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "", true: " after a restart"}[restart], func(t *testing.T) {
				n := newStaticNode(t)
				n.guard()
				cfg := parseConfig(t, redirectConfig)
				n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: cfg}, nil)
				tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
				n.provision(tenant)
				written := n.rules("site.example")
				if restart {
					n.restart()
				}

				require.NoError(t, os.Remove(n.rulesPath("site.example")))
				run(t, n)
				require.FileExists(t, n.rulesPath("site.example"))
				if !restart {
					assert.Equal(t, written, n.rules("site.example"), "the rules last written come back")
					assert.Equal(t, "alice", n.owner("site.example"))
					return
				}
				assert.Equal(t, renderRules(t, siteconfig.Resolve(nil, siteconfig.ModeAuto, 0)), n.rules("site.example"))

				// The owner's next pass reads the live version again.
				reads := n.releases.count("site.example")
				n.provision(tenant)
				assert.Equal(t, reads+1, n.releases.count("site.example"))
				assert.Equal(t, written, n.rules("site.example"))
				assert.Equal(t, "alice", n.owner("site.example"))
				assert.Empty(t, n.status("site.example").Warning)
			})
		}
	}
}

// TestStaticSwitchOutlivesOtherPasses proves the last switch wins even when
// another account's pass ends while a read that began before the switch is
// still running, and that what is remembered stays bounded.
func TestStaticSwitchOutlivesOtherPasses(t *testing.T) {
	n := newStaticNode(t)
	n.provision(n.tenant(plainSite("alice.example")))
	oldConfig := parseConfig(t, redirectConfig)
	newConfig := parseConfig(t, "spa = true\n")
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: oldConfig}, nil)
	n.releases.during = func(site string) {
		n.releases.during = nil
		nginx.NoteStaticSwitch(n.p, "bob", site, &nginx.LiveRelease{ID: releaseTwo, Config: newConfig})
		n.provision(n.tenant(plainSite("alice.example")))
	}
	n.provision(n.bob(staticSite("site.example", "site.example", releaseOne, "auto")))
	want := siteconfig.Resolve(newConfig, siteconfig.ModeAuto, 0)
	assert.Equal(t, renderRules(t, want), n.rules("site.example"), "the switch outranks the read that began before it")

	// A switch for a site without a vhost is not kept once no read needs it.
	nginx.NoteStaticSwitch(n.p, "carol", "gone.example", &nginx.LiveRelease{ID: releaseOne})
	n.provision(n.tenant(plainSite("alice.example")))
	assert.Equal(t, []string{"site.example"}, nginx.StaticSiteRecords(n.p))
}

// TestStaticLoadedAfterAMoveToAnotherSite proves a domain that moves to
// another site is not loaded until a reload puts the new vhost in nginx.
func TestStaticLoadedAfterAMoveToAnotherSite(t *testing.T) {
	n := newStaticNode(t)
	for _, site := range []string{"a.example", "b.example"} {
		n.releases.set(site, &nginx.LiveRelease{ID: releaseOne}, nil)
	}
	tenant := n.tenant(
		staticSite("a.example", "a.example", releaseOne, "auto"),
		staticSite("b.example", "b.example", releaseOne, "auto"),
		staticSite("www.example", "a.example", releaseOne, "auto"),
	)
	n.provision(tenant)
	require.True(t, n.status("www.example").Loaded)

	n.set(func() { n.failReload = true })
	tenant.Domains[2] = staticSite("www.example", "b.example", releaseOne, "auto")
	_, err := n.p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.False(t, n.status("www.example").Loaded)
	assert.True(t, n.status("a.example").Loaded)

	n.set(func() { n.failReload = false })
	n.provision(tenant)
	assert.True(t, n.status("www.example").Loaded)
}

// TestStaticSiteBelongsToOneAccount proves a site is one of the account's
// own static domains, and that a site passing to another account takes
// nothing of the old account's rules, in either order of their passes.
func TestStaticSiteBelongsToOneAccount(t *testing.T) {
	t.Run("a site of another account is an input error", func(t *testing.T) {
		n := newStaticNode(t)
		for _, tenant := range []*provisioner.TenantInfo{
			n.tenant(staticSite("www.example", "other.example", releaseOne, "auto")),
			n.tenant(plainSite("other.example"), staticSite("www.example", "other.example", releaseOne, "auto")),
			n.tenant(
				staticSite("other.example", "site.example", releaseOne, "auto"),
				staticSite("www.example", "other.example", releaseOne, "auto"),
			),
		} {
			_, err := n.p.Provision(context.Background(), tenant)
			require.ErrorContains(t, err, "is not a static site of this account")
			assert.NoFileExists(t, n.vhostPath("www.example"))
			assert.NoFileExists(t, n.rulesPath("other.example"))
			assert.Zero(t, n.releases.count("other.example"))
		}
	})

	for _, aliceFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "old account's pass first", false: "new account's pass first"}[aliceFirst], func(t *testing.T) {
			n := newStaticNode(t)
			n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
			n.provision(n.tenant(staticSite("site.example", "site.example", releaseOne, "auto")))
			require.Contains(t, n.rules("site.example"), "return 301")

			// The site passes to bob, whose live version cannot be read.
			n.releases.set("site.example", nil, errors.New("worker failed"))
			alice := n.tenant(plainSite("alice.example"))
			alice.RemovedDomains = []provisioner.DomainInfo{{Name: "site.example"}}
			bob := n.bob(staticSite("site.example", "site.example", releaseTwo, "auto"))
			if aliceFirst {
				n.provision(alice)
			}
			n.provision(bob)
			fallback := renderRules(t, siteconfig.Resolve(nil, siteconfig.ModeAuto, 0))
			assert.Equal(t, fallback, n.rules("site.example"), "nothing of the old account's rules is kept")
			assert.Equal(t, "bob", n.owner("site.example"))
			status := n.status("site.example")
			assert.Contains(t, status.Warning, "the site is served without its rules")
			assert.Equal(t, siteconfig.Resolve(nil, siteconfig.ModeAuto, 0), status.Effective)
			if !aliceFirst {
				n.provision(alice)
				assert.FileExists(t, n.rulesPath("site.example"), "the old account leaves the new one's rules")
			}
			n.provision(bob)
			assert.Contains(t, n.vhost("site.example"), "include "+n.rulesPath("site.example")+";")
			assert.Equal(t, "bob", n.owner("site.example"))
			assert.True(t, n.status("site.example").Loaded)
		})
	}
}

// TestStaticReadsRetryWithBackoff proves a site whose live version cannot
// be used is read again after one minute, then after twice as long each
// time up to an hour, and at once for a new release, a switch or a
// restart.
func TestStaticReadsRetryWithBackoff(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", nil, errors.New("worker failed"))
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)
	reads := 1
	require.Equal(t, reads, n.releases.count("site.example"))

	waitFor := func(d time.Duration) {
		t.Helper()
		n.advance(d - time.Second)
		n.provision(tenant)
		require.Equal(t, reads, n.releases.count("site.example"), "not before %s", d)
		n.advance(time.Second)
		n.provision(tenant)
		reads++
		require.Equal(t, reads, n.releases.count("site.example"), "after %s", d)
	}
	for _, d := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour} {
		waitFor(d)
	}

	// A missing rules file never waits, and is no reason to read.
	require.NoError(t, os.Remove(n.rulesPath("site.example")))
	n.provision(tenant)
	assert.FileExists(t, n.rulesPath("site.example"))
	assert.Equal(t, reads, n.releases.count("site.example"))

	// A new release is read at once; its failure starts over at a minute.
	tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
	n.provision(tenant)
	reads++
	assert.Equal(t, reads, n.releases.count("site.example"))
	waitFor(time.Minute)

	// A switch clears the wait.
	nginx.NoteStaticSwitch(n.p, "alice", "site.example", &nginx.LiveRelease{ID: releaseTwo})
	n.provision(tenant)
	assert.Equal(t, reads, n.releases.count("site.example"))
	assert.Empty(t, n.status("site.example").Warning)

	// So does a restart.
	n.releases.set("site.example", nil, errors.New("worker failed"))
	tenant.Domains[0].StaticSite.ReleaseID = "c0ffee00-0000-4000-8000-000000000000"
	n.provision(tenant)
	reads++
	n.restart()
	n.provision(tenant)
	reads++
	assert.Equal(t, reads, n.releases.count("site.example"))
}

// blockingReleases answers Live only when its context ends, and records the
// deadline it was given.
type blockingReleases struct{ deadlines []time.Duration }

func (b *blockingReleases) Live(ctx context.Context, _ *provisioner.TenantInfo, _, _ string) (*nginx.LiveRelease, error) {
	if deadline, ok := ctx.Deadline(); ok {
		b.deadlines = append(b.deadlines, time.Until(deadline))
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestStaticReadsAreBounded proves one read and the reads of one pass each
// have a time limit; what was not read keeps its rules, with a warning, and
// is read by the next pass.
func TestStaticReadsAreBounded(t *testing.T) {
	t.Run("each read has a deadline", func(t *testing.T) {
		n := newStaticNode(t)
		blocking := &blockingReleases{}
		n.p.WithStaticReleases(blocking)
		nginx.SetStaticReadLimits(n.p, 50*time.Millisecond, time.Minute)
		n.provision(n.tenant(staticSite("site.example", "site.example", releaseOne, "auto")))
		require.Len(t, blocking.deadlines, 1)
		assert.LessOrEqual(t, blocking.deadlines[0], 50*time.Millisecond)
		assert.Contains(t, n.status("site.example").Warning, "The live version could not be read")
	})

	t.Run("the default deadline is 30 seconds", func(t *testing.T) {
		n := newStaticNode(t)
		var deadline time.Duration
		n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne}, nil)
		n.p.WithStaticReleases(deadlineReleases{inner: n.releases, seen: &deadline})
		n.provision(n.tenant(staticSite("site.example", "site.example", releaseOne, "auto")))
		assert.Greater(t, deadline, 29*time.Second)
		assert.LessOrEqual(t, deadline, 30*time.Second)
	})

	t.Run("a pass stops reading when its time is up", func(t *testing.T) {
		n := newStaticNode(t)
		sites := []string{"a.example", "b.example", "c.example"}
		tenant := n.tenant()
		for _, site := range sites {
			n.releases.set(site, &nginx.LiveRelease{ID: releaseOne}, nil)
			tenant.Domains = append(tenant.Domains, staticSite(site, site, releaseOne, "auto"))
		}
		n.provision(tenant)
		for _, site := range sites {
			n.releases.set(site, &nginx.LiveRelease{ID: releaseTwo, Config: parseConfig(t, redirectConfig)}, nil)
		}
		for i := range tenant.Domains {
			tenant.Domains[i].StaticSite.ReleaseID = releaseTwo
		}
		// Each read takes 90 seconds of the pass's two minutes.
		n.releases.during = func(string) { n.advance(90 * time.Second) }
		n.provision(tenant)
		assert.Equal(t, 2, n.releases.count("a.example"))
		assert.Equal(t, 2, n.releases.count("b.example"))
		assert.Equal(t, 1, n.releases.count("c.example"), "no time was left")
		assert.Contains(t, n.rules("a.example"), "return 301")
		assert.NotContains(t, n.rules("c.example"), "return 301", "its rules stay")
		assert.Contains(t, n.status("c.example").Warning, "the rules in force stay")

		n.releases.during = nil
		n.provision(tenant)
		assert.Equal(t, 2, n.releases.count("c.example"), "the next pass reads it")
		assert.Contains(t, n.rules("c.example"), "return 301")
		assert.Empty(t, n.status("c.example").Warning)
	})
}

type deadlineReleases struct {
	inner nginx.StaticReleases
	seen  *time.Duration
}

func (d deadlineReleases) Live(ctx context.Context, t *provisioner.TenantInfo, site, wanted string) (*nginx.LiveRelease, error) {
	if deadline, ok := ctx.Deadline(); ok {
		*d.seen = time.Until(deadline)
	}
	return d.inner.Live(ctx, t, site, wanted)
}

// TestStaticRestoreKeepsTheKnownOwner proves a missing rules file is put
// back for the account the process knows, when vhosts an earlier process
// left on disk include the same site: the account's rules come back, not
// the rules without a file of an unknown owner. Eight unknown vhosts face
// one known in every check, so an owner picked in map order would be wrong
// almost every time and the loop makes sure it is caught.
func TestStaticRestoreKeepsTheKnownOwner(t *testing.T) {
	n := newStaticNode(t)
	n.guard()
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)
	written := n.rules("site.example")

	n.restart()
	vhost := n.vhost("site.example")
	for i := range 8 {
		require.NoError(t, os.WriteFile(n.vhostPath(fmt.Sprintf("p%d.example", i)), []byte(vhost), 0o644))
	}
	n.provision(tenant)

	for i := range 40 {
		require.NoError(t, os.Remove(n.rulesPath("site.example")))
		func() {
			unlock := nginx.LockConfigMutation()
			defer unlock()
			require.NoError(t, nginx.ValidateNode(context.Background(), n.plat))
		}()
		require.Equal(t, "alice", n.owner("site.example"), "check %d", i)
		require.Equal(t, written, n.rules("site.example"), "check %d", i)
		require.Empty(t, n.status("site.example").Warning, "check %d", i)
	}
}

// TestStaticSiteInUse proves the answer comes from the vhosts on disk: the
// site's files go when it is no, and the memory of a restarted agent is
// empty.
func TestStaticSiteInUse(t *testing.T) {
	setup := func(t *testing.T) (*staticNode, func() bool) {
		n := newStaticNode(t)
		n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne}, nil)
		n.provision(n.tenant(
			staticSite("site.example", "site.example", releaseOne, "auto"),
			staticSite("parked.example", "site.example", releaseOne, "auto"),
		))
		return n, func() bool {
			t.Helper()
			used, err := n.p.StaticSiteInUse("site.example")
			require.NoError(t, err)
			return used
		}
	}
	plain := func(n *staticNode) *provisioner.TenantInfo {
		return n.tenant(provisioner.DomainInfo{Name: "site.example", DocumentRoot: "public_html"})
	}

	t.Run("until a pass leaves no vhost with it", func(t *testing.T) {
		n, used := setup(t)
		assert.True(t, used())
		n.restart()
		assert.True(t, used(), "after a restart")
		require.NoError(t, os.Remove(n.vhostPath("site.example")))
		n.restart()
		assert.True(t, used(), "a parked domain's vhost")
		other, err := n.p.StaticSiteInUse("parked.example")
		require.ErrorIs(t, err, nginx.ErrSiteUseUnknown, "not a site of any vhost on disk")
		assert.False(t, other)
		require.NoError(t, os.Remove(n.vhostPath("parked.example")))
		n.restart()
		n.provision(plain(n))
		assert.False(t, used())
	})

	// The new vhost stays on disk, and nginx was not reloaded.
	t.Run("after a pass nginx refused", func(t *testing.T) {
		n, used := setup(t)
		require.NoError(t, os.Remove(n.vhostPath("parked.example")))
		n.restart()
		n.guard()
		n.set(func() { n.outside = true })
		_, err := n.p.Provision(context.Background(), plain(n))
		require.Error(t, err)
		require.NotContains(t, n.vhost("site.example"), n.rulesPath("site.example"))
		assert.True(t, used(), "nginx still runs the vhost as it was")
		n.set(func() { n.outside = false })
		n.provision(plain(n))
		assert.False(t, used())
	})

	// Each refused pass moves the vhost on disk further from the one nginx
	// runs: every site on the way counts until a pass succeeds.
	t.Run("after two refused moves", func(t *testing.T) {
		n := newStaticNode(t)
		for _, site := range []string{"a.example", "b.example", "c.example"} {
			n.releases.set(site, &nginx.LiveRelease{ID: releaseOne}, nil)
		}
		following := func(site string) *provisioner.TenantInfo {
			return n.tenant(
				staticSite("a.example", site, releaseOne, "auto"),
				staticSite("b.example", "b.example", releaseOne, "auto"),
				staticSite("c.example", "c.example", releaseOne, "auto"),
			)
		}
		used := func() bool {
			t.Helper()
			used, err := n.p.StaticSiteInUse("a.example")
			require.NoError(t, err)
			return used
		}
		n.provision(following("a.example"))
		n.guard()
		n.set(func() { n.outside = true })
		for _, site := range []string{"b.example", "c.example"} {
			_, err := n.p.Provision(context.Background(), following(site))
			require.Error(t, err)
			require.Contains(t, n.vhost("a.example"), n.rulesPath(site))
			assert.True(t, used(), "nginx still runs the first vhost, with %s on disk", site)
		}
		n.set(func() { n.outside = false })
		n.provision(following("c.example"))
		assert.False(t, used())
		assert.NoFileExists(t, n.rulesPath("a.example"))
	})

	// The vhosts an earlier process left unapplied are known to nobody after a
	// restart, until nginx runs what is on disk.
	t.Run("after a restart that follows a pass nginx refused", func(t *testing.T) {
		n, _ := setup(t)
		require.NoError(t, os.Remove(n.vhostPath("parked.example")))
		n.restart()
		n.guard()
		n.set(func() { n.outside = true })
		_, err := n.p.Provision(context.Background(), plain(n))
		require.Error(t, err)
		require.NotContains(t, n.vhost("site.example"), n.rulesPath("site.example"))
		n.restart()
		_, err = n.p.StaticSiteInUse("site.example")
		require.ErrorIs(t, err, nginx.ErrSiteUseUnknown)
		_, err = n.p.Provision(context.Background(), plain(n))
		require.Error(t, err)
		_, err = n.p.StaticSiteInUse("site.example")
		require.ErrorIs(t, err, nginx.ErrSiteUseUnknown, "a pass that failed tells nothing")
		n.set(func() { n.outside = false })
		n.provision(plain(n))
		used, err := n.p.StaticSiteInUse("site.example")
		require.NoError(t, err)
		assert.False(t, used)
	})

	// Any reload will do: a node without a static site gets out of it too.
	for name, reload := range map[string]func(t *testing.T, n *staticNode) error{
		"a pass without static sites": func(_ *testing.T, n *staticNode) error {
			_, err := n.p.Provision(context.Background(), plain(n))
			return err
		},
		"a pass of an account without domains": func(_ *testing.T, n *staticNode) error {
			_, err := n.p.Provision(context.Background(), n.tenant())
			return err
		},
		"a suspension": func(_ *testing.T, n *staticNode) error {
			_, err := n.p.Suspend(context.Background(), n.tenant())
			return err
		},
		"a reload for the node's own certificate": func(_ *testing.T, n *staticNode) error {
			unlock := nginx.LockConfigMutation()
			defer unlock()
			if err := nginx.ValidateNode(context.Background(), n.plat); err != nil {
				return err
			}
			return nginx.ReloadNode(context.Background(), n.plat)
		},
	} {
		t.Run("known after "+name, func(t *testing.T) {
			n := newStaticNode(t)
			n.guard()
			_, err := n.p.StaticSiteInUse("site.example")
			require.ErrorIs(t, err, nginx.ErrSiteUseUnknown)
			require.NoError(t, reload(t, n))
			used, err := n.p.StaticSiteInUse("site.example")
			require.NoError(t, err)
			assert.False(t, used)
		})
	}

	// An operator's file in the folder names no domain, so it is no vhost
	// of the agent's, and one the agent cannot read stops no removal.
	t.Run("beside a file that is no vhost", func(t *testing.T) {
		n, _ := setup(t)
		odd := filepath.Join(filepath.Dir(n.vhostPath("site.example")), "_map.conf")
		require.NoError(t, os.WriteFile(odd, []byte("# "+strings.Repeat("x", 2<<20)+"\ninclude "+n.rulesPath("other.example")+";\n"), 0o644))
		used, err := n.p.StaticSiteInUse("other.example")
		require.NoError(t, err)
		assert.False(t, used)
	})

	t.Run("after a pass that stopped before its check", func(t *testing.T) {
		n, used := setup(t)
		require.NoError(t, os.Remove(n.vhostPath("parked.example")))
		n.restart()
		require.NoError(t, os.Mkdir(n.vhostPath("broken.example"), 0o755))
		tenant := plain(n)
		tenant.Domains = append(tenant.Domains, provisioner.DomainInfo{Name: "broken.example", DocumentRoot: "broken"})
		_, err := n.p.Provision(context.Background(), tenant)
		require.Error(t, err)
		require.NotContains(t, n.vhost("site.example"), n.rulesPath("site.example"))
		assert.True(t, used())
	})

	t.Run("unknown when the vhosts cannot be read", func(t *testing.T) {
		n, _ := setup(t)
		n.restart()
		require.NoError(t, os.Rename(n.configDir, n.configDir+".away"))
		_, err := n.p.StaticSiteInUse("site.example")
		require.Error(t, err)
		require.NoError(t, os.Rename(n.configDir+".away", n.configDir))
	})
}
