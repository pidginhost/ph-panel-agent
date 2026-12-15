package nginx_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// copyPath is where the agent keeps the rules of site nginx last accepted.
func (n *staticNode) copyPath(site string) string {
	return strings.TrimSuffix(n.rulesPath(site), ".conf") + ".accepted"
}

func (n *staticNode) copyOf(site string) string {
	n.t.Helper()
	data, err := os.ReadFile(n.copyPath(site))
	require.NoError(n.t, err)
	return string(data)
}

// breakCopy puts a directory where the copy of site's rules belongs: it can
// neither be read nor replaced.
func (n *staticNode) breakCopy(site string) {
	n.t.Helper()
	require.NoError(n.t, os.RemoveAll(n.copyPath(site)))
	require.NoError(n.t, os.Mkdir(n.copyPath(site), 0o755))
}

// checkNode runs the node check and the reload of renewals and host
// services.
func (n *staticNode) checkNode() error {
	unlock := nginx.LockConfigMutation()
	defer unlock()
	if err := nginx.ValidateNode(context.Background(), n.plat); err != nil {
		return err
	}
	return nginx.ReloadNode(context.Background(), n.plat)
}

// leaveUnchecked writes, as an agent killed in its check leaves them, rules
// nginx refuses.
func (n *staticNode) leaveUnchecked(site, owner string) {
	n.t.Helper()
	require.NoError(n.t, os.WriteFile(n.rulesPath(site), []byte("# Account: "+owner+"\n# REJECTED-MARKER left\n"), 0o644))
}

// TestStaticRecoveryNeverMeetsATrial proves the recovery of one site, which
// fails again and again, does not get between another site's new rules and
// their check: rules nginx refuses are never recorded as accepted, and
// neither a reload nor a restart brings them to disk.
func TestStaticRecoveryNeverMeetsATrial(t *testing.T) {
	for _, sameAccount := range []bool{false, true} {
		for _, after := range []string{"reload", "restart"} {
			t.Run(map[bool]string{false: "a site of another account", true: "a second site of the account"}[sameAccount]+", then a "+after, func(t *testing.T) {
				n := newStaticNode(t)
				n.guard()
				served := &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}
				n.releases.set("site.example", served, nil)
				n.releases.set("other.example", served, nil)
				site, other := staticSite("site.example", "site.example", releaseOne, "auto"), staticSite("other.example", "other.example", releaseOne, "auto")
				tenant := n.tenant(site)
				if sameAccount {
					tenant = n.tenant(site, other)
				} else {
					n.provision(n.bob(other))
				}
				n.provision(tenant)
				kept, keptCopy := n.rules("site.example"), n.copyOf("site.example")

				n.breakCopy("other.example")
				n.restart()
				n.set(func() { n.reject = "REJECTED-MARKER" })
				n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
				tenant.Domains[0].StaticSite = &provisioner.StaticSiteInfo{SPAMode: "auto", ReleaseID: releaseTwo, Site: "site.example"}
				n.provision(tenant)
				check := func() {
					t.Helper()
					assert.Equal(t, kept, n.rules("site.example"))
					assert.Equal(t, keptCopy, n.copyOf("site.example"), "only accepted rules are recorded")
				}
				check()
				assert.Contains(t, n.status("site.example").Warning, refusedWarning)

				if after == "restart" {
					n.restart()
				}
				require.NoError(t, n.checkNode())
				check()
				n.provision(n.bob(plainSite("bob.example")))
				n.provision(tenant)
				check()
				assert.Contains(t, n.status("site.example").Warning, refusedWarning)
				if sameAccount {
					assert.Equal(t, kept, n.rules("other.example"), "its own pass brings its rules back")
					assert.Empty(t, n.status("other.example").Warning)
				}
			})
		}
	}
}

// TestStaticRecoveryGoesOn proves a site whose copy cannot be read does not
// stop the recovery of the others, holds no unchecked rules meanwhile, and
// gets its accepted ones back once the copy can be read.
func TestStaticRecoveryGoesOn(t *testing.T) {
	n := newStaticNode(t)
	n.guard()
	served := &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}
	n.releases.set("a.example", served, nil)
	n.releases.set("b.example", served, nil)
	n.provision(n.tenant(staticSite("a.example", "a.example", releaseOne, "auto")))
	n.provision(n.bob(staticSite("b.example", "b.example", releaseOne, "auto")))
	kept, aCopy := n.rules("a.example"), n.copyOf("a.example")

	n.set(func() { n.reject = "REJECTED-MARKER" })
	n.leaveUnchecked("a.example", "alice")
	n.leaveUnchecked("b.example", "bob")
	n.breakCopy("a.example")
	logs := captureLogs(t)
	n.restart()
	require.NoError(t, n.checkNode())
	assert.Equal(t, kept, n.rules("b.example"), "the others are recovered")
	assert.Equal(t, rulesWithoutFile(t), n.rules("a.example"))
	assert.Equal(t, "alice", n.owner("a.example"))
	assert.Positive(t, logs.count("static site rules: replacing unchecked ones failed"))

	require.NoError(t, os.Remove(n.copyPath("a.example")))
	require.NoError(t, os.WriteFile(n.copyPath("a.example"), []byte(aCopy), 0o644))
	require.NoError(t, n.checkNode())
	assert.Equal(t, kept, n.rules("a.example"), "tried again")
	assert.Equal(t, "alice", n.owner("a.example"))
}

// failWrites makes the provisioner's writes of path fail while fail says so.
func (n *staticNode) failWrites(path string, fail func() bool) {
	nginx.WrapStaticWrites(n.p, func(p string) error {
		if p == path && fail() {
			return errors.New("no space left on device")
		}
		return nil
	})
}

// TestStaticUnprovenRulesAreNeverInForce proves rules a killed agent left
// and the recovery could not replace are never taken as accepted: not when
// the live version renders the very same bytes, not when it cannot be read,
// and not when the check fails for another reason.
func TestStaticUnprovenRulesAreNeverInForce(t *testing.T) {
	start := func(t *testing.T) (*staticNode, *provisioner.TenantInfo) {
		t.Helper()
		n := newStaticNode(t)
		n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
		tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
		n.provision(tenant)
		n.set(func() { n.reject = "REJECTED-MARKER" })
		n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
		tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
		n.killedInCheck(tenant)
		require.Contains(t, n.rules("site.example"), "REJECTED-MARKER")
		// The recovery at the start of the pass fails; later writes work.
		first := true
		n.failWrites(n.rulesPath("site.example"), func() bool {
			fail := first
			first = false
			return fail
		})
		return n, tenant
	}

	t.Run("the live version renders them", func(t *testing.T) {
		n, tenant := start(t)
		n.provision(tenant)
		assert.NotContains(t, n.rules("site.example"), "REJECTED-MARKER")
		assert.NotContains(t, n.copyOf("site.example"), "REJECTED-MARKER")
		assert.Contains(t, n.status("site.example").Warning, refusedWarning)
	})
	t.Run("the live version cannot be read", func(t *testing.T) {
		n, tenant := start(t)
		n.releases.set("site.example", nil, errors.New("worker failed"))
		n.provision(tenant)
		assert.Equal(t, rulesWithoutFile(t), n.rules("site.example"))
		assert.Contains(t, n.status("site.example").Warning, "the site is served without its rules")
	})
	t.Run("the node is invalid for another reason", func(t *testing.T) {
		n, tenant := start(t)
		n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: markedRules(t, "REJECTED-MARKER too")}, nil)
		n.set(func() { n.outside = true })
		n.provisionFails(tenant)
		assert.Equal(t, rulesWithoutFile(t), n.rules("site.example"))
		n.set(func() { n.outside = false })
		n.assertConfigValid()
		n.provision(tenant)
		assert.Contains(t, n.status("site.example").Warning, refusedWarning)
	})
}

// TestStaticPutBackThatFails proves rules on trial that could not be taken
// off the disk are replaced at the next check of anyone.
func TestStaticPutBackThatFails(t *testing.T) {
	n := newStaticNode(t)
	n.guard()
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)
	kept, keptCopy := n.rules("site.example"), n.copyOf("site.example")

	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
	tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
	var full atomic.Bool
	n.failWrites(n.rulesPath("site.example"), full.Load)
	n.set(func() {
		n.reject = "REJECTED-MARKER"
		n.test = func() (platform.CmdResult, error) {
			full.Store(true)
			return platform.CmdResult{ExitCode: -1}, nil
		}
	})
	n.provisionFails(tenant)
	require.Contains(t, n.rules("site.example"), "REJECTED-MARKER", "it could not be put back")

	full.Store(false)
	n.set(func() { n.test = nil })
	require.NoError(t, n.checkNode())
	assert.Equal(t, kept, n.rules("site.example"))
	assert.Equal(t, keptCopy, n.copyOf("site.example"))
	assert.Equal(t, siteconfig.Resolve(parseConfig(t, redirectConfig), siteconfig.ModeAuto, 0), n.status("site.example").Effective)
	n.provision(tenant)
	assert.Contains(t, n.status("site.example").Warning, refusedWarning)
}

// TestStaticCheckThatPanics proves rules on trial are unproven when their
// check ends in a panic the process survives, in a pass's own check and in
// a retry.
func TestStaticCheckThatPanics(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(map[bool]string{false: "the pass's check", true: "a retry"}[retry], func(t *testing.T) {
			n := newStaticNode(t)
			n.guard()
			tenant, kept := refusedSite(t, n)
			if retry {
				n.advance(time.Minute)
			} else {
				tenant.Domains[0].StaticSite.ReleaseID = releaseThree
				n.releases.set("site.example", &nginx.LiveRelease{ID: releaseThree, Config: refusedRules(t)}, nil)
			}
			n.set(func() { n.test = func() (platform.CmdResult, error) { panic("check") } })
			assert.Panics(t, func() { _, _ = n.p.Provision(context.Background(), tenant) })
			n.set(func() { n.test = nil })
			require.NoError(t, n.checkNode())
			assert.Equal(t, kept, n.rules("site.example"))
		})
	}
}

// TestStaticRulesChangedDuringTheirCheck proves a check that passed counts
// only for the rules that were on disk.
func TestStaticRulesChangedDuringTheirCheck(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)
	kept, keptCopy := n.rules("site.example"), n.copyOf("site.example")

	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: markedRules(t, "fine")}, nil)
	tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
	n.set(func() {
		n.test = func() (platform.CmdResult, error) {
			require.NoError(t, os.WriteFile(n.rulesPath("site.example"), []byte("# Account: alice\n# something else\n"), 0o644))
			return platform.CmdResult{}, nil
		}
	})
	n.provisionFails(tenant)
	assert.Equal(t, kept, n.rules("site.example"))
	assert.Equal(t, keptCopy, n.copyOf("site.example"))

	n.set(func() { n.test = nil })
	n.provision(tenant)
	assert.Contains(t, n.rules("site.example"), "fine")
	assert.Empty(t, n.status("site.example").Warning)
}

// TestStaticCopyThatCannotBeWritten proves a pass whose check passed
// succeeds though the copy of the accepted rules could not be written, and
// that any later pass writes it. A restart before that brings the rules
// accepted earlier back until the owner's pass.
func TestStaticCopyThatCannotBeWritten(t *testing.T) {
	start := func(t *testing.T) (n *staticNode, tenant *provisioner.TenantInfo, older, newer string, full *atomic.Bool) {
		t.Helper()
		n = newStaticNode(t)
		n.guard()
		n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
		tenant = n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
		n.provision(tenant)
		older = n.rules("site.example")
		olderCopy := n.copyOf("site.example")
		full = &atomic.Bool{}
		full.Store(true)
		n.failWrites(n.copyPath("site.example"), full.Load)
		version := markedRules(t, "fine")
		n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: version}, nil)
		tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
		n.provision(tenant)
		newer = renderRules(t, siteconfig.Resolve(version, siteconfig.ModeAuto, 0))
		require.Equal(t, newer, n.rules("site.example"))
		require.Empty(t, n.status("site.example").Warning)
		require.True(t, n.status("site.example").Loaded)
		require.Equal(t, olderCopy, n.copyOf("site.example"))
		return n, tenant, older, newer, full
	}

	for _, who := range []string{"the owner's", "another account's"} {
		t.Run(who+" pass writes it", func(t *testing.T) {
			n, tenant, _, newer, full := start(t)
			// Still full: the rules in force stay.
			n.provision(n.bob(plainSite("bob.example")))
			require.Equal(t, newer, n.rules("site.example"))

			full.Store(false)
			if who == "the owner's" {
				assert.Zero(t, n.provision(tenant).Changed)
			} else {
				n.provision(n.bob(plainSite("bob.example")))
			}
			assert.Contains(t, n.copyOf("site.example"), newer)
			n.restart()
			require.NoError(t, n.checkNode())
			assert.Equal(t, newer, n.rules("site.example"))
		})
	}

	t.Run("a restart before that", func(t *testing.T) {
		n, tenant, older, newer, _ := start(t)
		n.restart()
		require.NoError(t, n.checkNode())
		assert.Equal(t, older, n.rules("site.example"), "the rules accepted before come back")
		n.provision(tenant)
		assert.Equal(t, newer, n.rules("site.example"))
		assert.Contains(t, n.copyOf("site.example"), newer)
		assert.Empty(t, n.status("site.example").Warning)
	})

	t.Run("a site that leaves", func(t *testing.T) {
		n, _, _, _, _ := start(t)
		n.breakCopy("site.example")
		gone := n.tenant()
		gone.RemovedDomains = []provisioner.DomainInfo{{Name: "site.example"}}
		n.provision(gone)
		assert.NoFileExists(t, n.vhostPath("site.example"))
		assert.NoFileExists(t, n.rulesPath("site.example"), "a copy that cannot be removed does not keep the rules")
		n.advance(time.Minute)
		n.provision(gone)
	})
}
