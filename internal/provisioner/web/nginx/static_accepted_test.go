package nginx_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

const refusedWarning = "nginx refused the rules of the live version"

// markedRules is a version whose rules hold mark.
func markedRules(t *testing.T, mark string) *siteconfig.Config {
	t.Helper()
	return parseConfig(t, fmt.Sprintf("[[headers]]\nfor = \"/*\"\nvalues = { X-Mark = %q }\n", mark))
}

// rulesWithoutFile are the rules of a site served without its settings.
func rulesWithoutFile(t *testing.T) string {
	t.Helper()
	return renderRules(t, siteconfig.Resolve(nil, siteconfig.ModeAuto, 0))
}

// provisionFails runs a pass that must fail, and not as a reverted change.
func (n *staticNode) provisionFails(tenant *provisioner.TenantInfo) {
	n.t.Helper()
	_, err := n.p.Provision(context.Background(), tenant)
	require.Error(n.t, err)
	require.NotErrorIs(n.t, err, nginx.ErrConfigReverted)
}

// assertConfigValid checks the files on disk without counting a check.
func (n *staticNode) assertConfigValid(msg ...any) {
	n.t.Helper()
	n.set(func() { assert.Empty(n.t, n.checkConfig(), msg...) })
}

// refusedSite provisions site.example with rules nginx accepts, then with
// a version whose rules it refuses, which is held back.
func refusedSite(t *testing.T, n *staticNode) (tenant *provisioner.TenantInfo, kept string) {
	t.Helper()
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
	tenant = n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)
	kept = n.rules("site.example")
	n.set(func() { n.reject = "REJECTED-MARKER" })
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
	tenant.Domains[0].StaticSite.ReleaseID = releaseTwo
	n.provision(tenant)
	require.Equal(t, kept, n.rules("site.example"))
	require.Contains(t, n.status("site.example").Warning, refusedWarning)
	return tenant, kept
}

// TestStaticRetryWhileTheNodeIsInvalid proves a retry that runs while nginx
// refuses the node's config for another reason leaves nothing of the
// refused version on disk: once that reason is gone, every account's pass
// works again and the version goes on being retried.
func TestStaticRetryWhileTheNodeIsInvalid(t *testing.T) {
	for _, tc := range []struct {
		name string
		// during is set when the other cause appears inside the pass,
		// between its own check and the retry.
		during bool
	}{{"before the pass", false}, {"within the pass", true}} {
		t.Run(tc.name, func(t *testing.T) {
			n := newStaticNode(t)
			tenant, kept := refusedSite(t, n)
			inForce := n.status("site.example").Effective

			n.advance(time.Minute)
			if tc.during {
				tenant.Domains[0].Aliases = []string{"www.site.example"}
				n.set(func() {
					n.test = func() (platform.CmdResult, error) {
						if n.outside {
							return platform.CmdResult{ExitCode: 1, Stderr: "nginx: [emerg] unknown directive"}, nil
						}
						n.outside = true
						return platform.CmdResult{}, nil
					}
				})
			} else {
				n.set(func() { n.outside = true })
			}
			n.provisionFails(tenant)
			n.set(func() { n.test = nil })
			assert.Equal(t, kept, n.rules("site.example"), "a failed check leaves the rules in force")
			status := n.status("site.example")
			assert.Contains(t, status.Warning, refusedWarning)
			assert.Equal(t, inForce, status.Effective)

			// More passes and retries while the cause lasts.
			for range 5 {
				n.advance(30 * time.Minute)
				// It fails only when a retry was due and ran a check.
				if _, err := n.p.Provision(context.Background(), tenant); err != nil {
					require.NotErrorIs(t, err, nginx.ErrConfigReverted)
				}
				require.Equal(t, kept, n.rules("site.example"))
				require.Contains(t, n.status("site.example").Warning, refusedWarning)
			}

			// The cause goes: every pass works, whoever comes first.
			n.set(func() { n.outside = false })
			n.assertConfigValid()
			n.provision(n.bob(plainSite("bob.example")))
			for i := range 4 {
				tenant.Domains[0].Aliases = []string{fmt.Sprintf("www%d.site.example", i)}
				n.provision(tenant)
				assert.Contains(t, n.vhost("site.example"), tenant.Domains[0].Aliases[0])
				assert.Equal(t, kept, n.rules("site.example"))
				assert.Contains(t, n.status("site.example").Warning, refusedWarning)
				n.advance(time.Hour)
			}
			n.set(func() { n.reject = "" })
			n.provision(tenant)
			assert.Contains(t, n.rules("site.example"), "REJECTED-MARKER", "the version is still retried")
			assert.Empty(t, n.status("site.example").Warning)
		})
	}
}

// TestStaticRetryFailureKeepsTheWait proves a retry whose check fails for
// another reason counts as a try: the warning stays, the wait doubles and no
// pass before it checks anything.
func TestStaticRetryFailureKeepsTheWait(t *testing.T) {
	n := newStaticNode(t)
	tenant, _ := refusedSite(t, n)
	n.set(func() { n.outside = true })
	n.advance(time.Minute)
	n.provisionFails(tenant)
	assert.Contains(t, n.status("site.example").Warning, refusedWarning)

	checks, _ := n.counts()
	n.advance(2*time.Minute - time.Second)
	n.provision(tenant)
	after, _ := n.counts()
	assert.Equal(t, checks, after, "the next try is two minutes away, and nothing else changed")
	n.advance(time.Second)
	n.provisionFails(tenant)
	n.advance(4*time.Minute - time.Second)
	n.provision(tenant)
	n.advance(time.Second)
	n.provisionFails(tenant)
}

// TestStaticRetryFindsTheRulesInForce proves a held back version whose
// rules are by now the accepted ones on disk, as when the customer undid the
// change in the live version, is not held back any more: the retry clears
// the warning and the wait without an nginx -t or a reload.
func TestStaticRetryFindsTheRulesInForce(t *testing.T) {
	n := newStaticNode(t)
	tenant, kept := refusedSite(t, n)
	n.advance(time.Minute)
	n.provision(tenant)
	require.Contains(t, n.status("site.example").Warning, refusedWarning, "refused again: the wait is two minutes")

	undone := parseConfig(t, redirectConfig)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: undone}, nil)
	n.advance(2 * time.Minute)
	checks, reloads := n.counts()
	n.provision(tenant)
	checksAfter, reloadsAfter := n.counts()
	assert.Equal(t, checks, checksAfter)
	assert.Equal(t, reloads, reloadsAfter)
	assert.Equal(t, kept, n.rules("site.example"))
	assert.Equal(t, nginx.StaticStatus{Configured: true, Loaded: true, Effective: siteconfig.Resolve(undone, siteconfig.ModeAuto, 0)},
		n.status("site.example"))

	// Nothing is left to retry.
	reads := n.releases.count("site.example")
	n.advance(6 * time.Hour)
	n.provision(tenant)
	assert.Equal(t, reads, n.releases.count("site.example"))

	// A later refusal of the same version starts again at one minute.
	n.set(func() { n.reject = "try_files /index.html" })
	tenant.Domains[0].StaticSite.SPAMode = "on"
	n.provision(tenant)
	require.Contains(t, n.status("site.example").Warning, refusedWarning)
	checks, _ = n.counts()
	n.advance(time.Minute)
	n.provision(tenant)
	checksAfter, _ = n.counts()
	assert.Equal(t, 2, checksAfter-checks, "the retry and its recheck")
}

// TestStaticRetryWithTheRulesWithoutAFileInForce proves a held back version
// is served by its own rules when those are the ones without a file, which
// stand in for it, and only then.
func TestStaticRetryWithTheRulesWithoutAFileInForce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		now    func(t *testing.T) *nginx.LiveRelease
		warned bool
	}{
		{"the version has no settings any more", func(*testing.T) *nginx.LiveRelease {
			return &nginx.LiveRelease{ID: releaseTwo}
		}, false},
		{"the version still has the refused rules", func(t *testing.T) *nginx.LiveRelease {
			return &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}
		}, true},
		{"the version has other rules, refused too", func(t *testing.T) *nginx.LiveRelease {
			return &nginx.LiveRelease{ID: releaseTwo, Config: markedRules(t, "REJECTED-MARKER again")}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newStaticNode(t)
			n.set(func() { n.reject = "REJECTED-MARKER" })
			n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
			tenant := n.tenant(staticSite("site.example", "site.example", releaseTwo, "auto"))
			n.provision(tenant)
			require.Equal(t, rulesWithoutFile(t), n.rules("site.example"))
			require.Contains(t, n.status("site.example").Warning, refusedWarning)

			n.releases.set("site.example", tc.now(t), nil)
			n.advance(time.Minute)
			n.provision(tenant)
			assert.Equal(t, rulesWithoutFile(t), n.rules("site.example"))
			status := n.status("site.example")
			if tc.warned {
				assert.Contains(t, status.Warning, refusedWarning)
				assert.Contains(t, status.Warning, "the site is served without its rules")
			} else {
				assert.Empty(t, status.Warning)
			}
		})
	}
}

// TestStaticRetryWithoutRulesKeepsTheWait proves a retry that finds no
// rules to try, as when the settings file became invalid, keeps the warning
// and the growing wait.
func TestStaticRetryWithoutRulesKeepsTheWait(t *testing.T) {
	n := newStaticNode(t)
	tenant, kept := refusedSite(t, n)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, ConfigErr: errors.New("line 1")}, nil)

	wait := time.Minute
	n.advance(wait)
	for range 4 {
		reads := n.releases.count("site.example")
		n.provision(tenant)
		assert.Equal(t, reads+1, n.releases.count("site.example"), "due after %s", wait)
		assert.Contains(t, n.status("site.example").Warning, refusedWarning)
		assert.Equal(t, kept, n.rules("site.example"))
		wait *= 2
		n.advance(wait - time.Second)
		n.provision(tenant)
		assert.Equal(t, reads+1, n.releases.count("site.example"), "not due before %s", wait)
		assert.Contains(t, n.status("site.example").Warning, refusedWarning)
		n.advance(time.Second)
	}
}

// TestStaticRetriesWithoutACheckOfThePass proves a pass that had nothing of
// its own to check runs nginx -t at most 8 times for its retries.
func TestStaticRetriesWithoutACheckOfThePass(t *testing.T) {
	n := newStaticNode(t)
	sites := []string{"a.example"}
	for i := range 11 {
		sites = append(sites, fmt.Sprintf("h%02d.example", i))
	}
	// Two checks for the first broken site, five for the healthy ones
	// after it, then another broken one.
	tenant, _ := refusedTogether(t, n, sites, sites[6])

	n.advance(time.Minute)
	checks, reloads := n.counts()
	n.provision(tenant)
	after, reloadsAfter := n.counts()
	assert.LessOrEqual(t, after-checks, 8, "nginx -t runs beyond the pass's own check")
	assert.Equal(t, 1, reloadsAfter-reloads)
	// The ones left follow in the next passes.
	for range 3 {
		n.provision(tenant)
	}
	for i, site := range sites {
		if i == 0 || i == 6 {
			assert.Contains(t, n.status(site).Warning, refusedWarning, site)
		} else {
			assert.Empty(t, n.status(site).Warning, site)
		}
	}
}

// TestStaticHeldBackSitePutsItsRulesBack proves the pass of a site whose
// live version is held back replaces a rules file that is not the one in
// force any more, however it got there.
func TestStaticHeldBackSitePutsItsRulesBack(t *testing.T) {
	n := newStaticNode(t)
	tenant, kept := refusedSite(t, n)
	require.NoError(t, os.WriteFile(n.rulesPath("site.example"), []byte("# Account: alice\n# REJECTED-MARKER\n"), 0o644))
	tenant.Domains[0].Aliases = []string{"www.site.example"}
	n.provision(tenant)
	assert.Contains(t, n.vhost("site.example"), "www.site.example")
	assert.Equal(t, kept, n.rules("site.example"))
	assert.Contains(t, n.status("site.example").Warning, refusedWarning)
}

// newVersionCase is a first check of rules: of a site already served, or of
// a domain that becomes static with it.
type newVersionCase struct {
	name string
	// prepare puts the node in the state before the version comes, and
	// returns the tenant as the panel wants it then.
	prepare func(t *testing.T, n *staticNode) *provisioner.TenantInfo
	// kept is what the site must be served with when the rules of the
	// version may not stay; "" for the rules without a file.
	kept string
}

func newVersionCases(t *testing.T) []newVersionCase {
	t.Helper()
	served := parseConfig(t, redirectConfig)
	return []newVersionCase{
		{
			name: "a site already served",
			prepare: func(_ *testing.T, n *staticNode) *provisioner.TenantInfo {
				n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: served}, nil)
				n.provision(n.tenant(staticSite("site.example", "site.example", releaseOne, "auto")))
				return n.tenant(staticSite("site.example", "site.example", releaseTwo, "auto"))
			},
			kept: renderRules(t, siteconfig.Resolve(served, siteconfig.ModeAuto, 0)),
		},
		{
			name: "a domain that becomes static",
			prepare: func(_ *testing.T, n *staticNode) *provisioner.TenantInfo {
				n.provision(n.tenant(plainSite("site.example")))
				return n.tenant(staticSite("site.example", "site.example", releaseTwo, "auto"))
			},
			kept: rulesWithoutFile(t),
		},
	}
}

// TestStaticNewVersionWhileTheNodeIsInvalid proves rules whose first check
// fails for another reason do not stay on disk, though the pass's vhosts
// do, and that the node recovers by itself once that reason is gone:
// another account's pass first, also after a restart, then the owner's,
// which applies the version or holds it back.
func TestStaticNewVersionWhileTheNodeIsInvalid(t *testing.T) {
	for _, tc := range newVersionCases(t) {
		for _, refused := range []bool{false, true} {
			for _, restart := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, refused=%t, restart=%t", tc.name, refused, restart), func(t *testing.T) {
					n := newStaticNode(t)
					tenant := tc.prepare(t, n)
					n.set(func() { n.reject, n.outside = "REJECTED-MARKER", true })
					mark := "fine"
					if refused {
						mark = "REJECTED-MARKER"
					}
					version := markedRules(t, mark)
					n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: version}, nil)
					tenant.Domains[0].Aliases = []string{"www.site.example"}

					for range 3 {
						n.provisionFails(tenant)
						require.Equal(t, tc.kept, n.rules("site.example"), "rules nginx did not accept never stay")
						require.Equal(t, "alice", n.owner("site.example"))
						require.Contains(t, n.vhost("site.example"), "www.site.example", "the vhost stays, as for every account")
						status := n.status("site.example")
						require.Contains(t, status.Warning, "could not apply the rules of the live version")
						require.Equal(t, tc.kept, renderRules(t, status.Effective))
						n.advance(time.Minute)
					}

					if restart {
						n.restart()
					}
					n.set(func() { n.outside = false })
					n.assertConfigValid("nothing the agent wrote keeps the node invalid")
					n.provision(n.bob(plainSite("bob.example")))
					n.provision(tenant)
					status := n.status("site.example")
					assert.True(t, status.Loaded)
					if refused {
						assert.Equal(t, tc.kept, n.rules("site.example"))
						assert.Contains(t, status.Warning, refusedWarning)
					} else {
						assert.Equal(t, renderRules(t, siteconfig.Resolve(version, siteconfig.ModeAuto, 0)), n.rules("site.example"))
						assert.Empty(t, status.Warning)
					}
				})
			}
		}
	}
}

// TestStaticRulesOfAnUnfinishedCheck proves rules do not stay on disk when
// nginx -t could not run over them, or when the pass that wrote them failed
// before its check.
func TestStaticRulesOfAnUnfinishedCheck(t *testing.T) {
	for _, tc := range newVersionCases(t) {
		for name, fail := range map[string]func(t *testing.T, n *staticNode) (heal func()){
			"nginx could not start": func(_ *testing.T, n *staticNode) func() {
				n.set(func() {
					n.test = func() (platform.CmdResult, error) { return platform.CmdResult{}, os.ErrNotExist }
				})
				return func() { n.set(func() { n.test = nil }) }
			},
			"the check was interrupted": func(_ *testing.T, n *staticNode) func() {
				n.set(func() {
					n.test = func() (platform.CmdResult, error) { return platform.CmdResult{ExitCode: -1}, nil }
				})
				return func() { n.set(func() { n.test = nil }) }
			},
			"a vhost could not be written": func(t *testing.T, n *staticNode) func() {
				require.NoError(t, os.Mkdir(n.vhostPath("last.example"), 0o755))
				return func() { require.NoError(t, os.Remove(n.vhostPath("last.example"))) }
			},
		} {
			t.Run(tc.name+", "+name, func(t *testing.T) {
				n := newStaticNode(t)
				tenant := tc.prepare(t, n)
				tenant.Domains = append(tenant.Domains, plainSite("last.example"))
				n.set(func() { n.reject = "REJECTED-MARKER" })
				n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)

				heal := fail(t, n)
				n.provisionFails(tenant)
				assert.Equal(t, tc.kept, n.rules("site.example"))
				assert.Contains(t, n.status("site.example").Warning, "could not apply the rules of the live version")
				heal()
				n.assertConfigValid()
				n.provision(n.bob(plainSite("bob.example")))
				n.provision(tenant)
				assert.Equal(t, tc.kept, n.rules("site.example"))
				assert.Contains(t, n.status("site.example").Warning, refusedWarning)
			})
		}
	}
}

// copyFiles returns the regular files of dirs, and a function that makes
// dirs hold exactly them again.
func copyFiles(t *testing.T, dirs ...string) (restore func()) {
	t.Helper()
	files := map[string][]byte{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, entry := range entries {
			path := filepath.Join(dir, entry.Name())
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			files[path] = data
		}
	}
	return func() {
		for _, dir := range dirs {
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			for _, entry := range entries {
				require.NoError(t, os.Remove(filepath.Join(dir, entry.Name())))
			}
		}
		for path, data := range files {
			require.NoError(t, os.WriteFile(path, data, 0o644))
		}
	}
}

// killedInCheck runs a pass of tenant as an agent that is killed while its
// first nginx -t runs: the files stay as they were at that moment and a new
// process starts with an empty memory.
func (n *staticNode) killedInCheck(tenant *provisioner.TenantInfo) {
	n.t.Helper()
	var restore func()
	n.set(func() {
		n.test = func() (platform.CmdResult, error) {
			if restore == nil {
				restore = copyFiles(n.t, n.configDir, n.staticDir)
			}
			return platform.CmdResult{ExitCode: -1}, nil
		}
	})
	_, err := n.p.Provision(context.Background(), tenant)
	require.Error(n.t, err)
	require.NotNil(n.t, restore)
	restore()
	n.set(func() { n.test = nil })
	n.restart()
}

// TestStaticRulesOfAKilledAgent proves an agent killed between writing
// rules and the end of their check blocks nothing: whatever runs first
// after the restart, nginx -t finds only rules it accepted before, or the
// ones without a file.
func TestStaticRulesOfAKilledAgent(t *testing.T) {
	for _, tc := range newVersionCases(t) {
		killed := func(t *testing.T, guard bool) (*staticNode, *provisioner.TenantInfo) {
			t.Helper()
			n := newStaticNode(t)
			if guard {
				n.guard()
			}
			tenant := tc.prepare(t, n)
			n.set(func() { n.reject = "REJECTED-MARKER" })
			n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
			n.killedInCheck(tenant)
			require.Contains(t, n.rules("site.example"), "REJECTED-MARKER", "what the killed agent left")
			require.Contains(t, n.vhost("site.example"), n.rulesPath("site.example"))
			return n, tenant
		}
		ownerRecovers := func(t *testing.T, n *staticNode, tenant *provisioner.TenantInfo) {
			t.Helper()
			n.provision(tenant)
			assert.Equal(t, tc.kept, n.rules("site.example"))
			status := n.status("site.example")
			assert.Contains(t, status.Warning, refusedWarning)
			assert.True(t, status.Loaded)
		}

		t.Run(tc.name+", the owner's pass first", func(t *testing.T) {
			n, tenant := killed(t, false)
			ownerRecovers(t, n, tenant)
			if tc.kept == rulesWithoutFile(t) {
				assert.Contains(t, n.status("site.example").Warning, "the site is served without its rules")
			} else {
				assert.Contains(t, n.status("site.example").Warning, "the rules in force stay")
			}
		})
		t.Run(tc.name+", another account's pass first", func(t *testing.T) {
			n, tenant := killed(t, false)
			n.provision(n.bob(plainSite("bob.example")))
			assert.Equal(t, tc.kept, n.rules("site.example"))
			ownerRecovers(t, n, tenant)
		})
		t.Run(tc.name+", a node check first", func(t *testing.T) {
			n, tenant := killed(t, true)
			unlock := nginx.LockConfigMutation()
			err := nginx.ValidateNode(context.Background(), n.plat)
			unlock()
			require.NoError(t, err)
			assert.Equal(t, tc.kept, n.rules("site.example"))
			ownerRecovers(t, n, tenant)
		})
		t.Run(tc.name+", the live version unreadable", func(t *testing.T) {
			n, tenant := killed(t, false)
			n.releases.set("site.example", nil, errors.New("worker failed"))
			n.provision(tenant)
			assert.Equal(t, tc.kept, n.rules("site.example"))
			assert.Contains(t, n.status("site.example").Warning, "The live version could not be read")
		})
		t.Run(tc.name+", the node invalid for another reason", func(t *testing.T) {
			n, tenant := killed(t, false)
			n.set(func() { n.outside = true })
			n.provisionFails(tenant)
			assert.Equal(t, tc.kept, n.rules("site.example"))
			n.set(func() { n.outside = false })
			n.assertConfigValid()
			ownerRecovers(t, n, tenant)
		})
	}

	t.Run("rules accepted before a restart stay", func(t *testing.T) {
		n := newStaticNode(t)
		n.guard()
		n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
		n.provision(n.tenant(staticSite("site.example", "site.example", releaseOne, "auto")))
		written := n.rules("site.example")
		n.restart()
		n.set(func() { n.outside = true })
		n.provisionFails(n.bob(plainSite("bob.example")))
		assert.Equal(t, written, n.rules("site.example"))
	})

	t.Run("nothing is left once the site is gone", func(t *testing.T) {
		n := newStaticNode(t)
		n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne}, nil)
		n.provision(n.tenant(staticSite("site.example", "site.example", releaseOne, "auto")))
		gone := n.tenant()
		gone.RemovedDomains = []provisioner.DomainInfo{{Name: "site.example"}}
		n.provision(gone)
		entries, err := os.ReadDir(n.staticDir)
		require.NoError(t, err)
		assert.Empty(t, entries)
	})
}

// TestStaticSitePassesWhileTheNodeIsInvalid proves the new account of a site
// is never left with the old account's rules, nor with its own unchecked
// ones, when the check that moves it fails for another reason.
func TestStaticSitePassesWhileTheNodeIsInvalid(t *testing.T) {
	n := newStaticNode(t)
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
	n.provision(n.tenant(staticSite("site.example", "site.example", releaseOne, "auto")))
	n.set(func() { n.reject, n.outside = "REJECTED-MARKER", true })
	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseTwo, Config: refusedRules(t)}, nil)
	bob := n.bob(staticSite("site.example", "site.example", releaseTwo, "auto"))
	n.provisionFails(bob)
	assert.Equal(t, rulesWithoutFile(t), n.rules("site.example"))
	assert.Equal(t, "bob", n.owner("site.example"))
	n.set(func() { n.outside = false })
	n.provision(bob)
	assert.Equal(t, rulesWithoutFile(t), n.rules("site.example"))
	assert.Equal(t, "bob", n.owner("site.example"))
	assert.Contains(t, n.status("site.example").Warning, "the site is served without its rules")
}
