package nginx

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// What may be on disk as a site's rules file, whenever the config lock is
// free: rules nginx -t passed with, or the rules without a file, which hold
// nothing of the customer's. One bad rules file fails nginx -t for every
// account, and nothing but its own site's pass would ever replace it.
//
// New rules go in through tryStaticRules only, on trial in a ConfigChange.
// They stay if nginx -t passes with them, and any other end of the change
// puts the accepted ones back: a refusal, a node whose config is invalid
// for another reason, a check that could not run, or a pass that failed
// before its check. Next to each rules file is a copy of what was last
// accepted, written after the check.
//
// A file is unproven when the above cannot be said of it: every file an
// earlier process left, as that one may have been killed in its check, and
// one that could not be put back. Unproven rules are never taken as
// accepted. recoverStaticRules replaces them, or proves them by their copy,
// between changes and never inside one; what it cannot handle stays
// unproven for the next time, or until new rules of the site are accepted.

// errRulesChanged fails a check that passed with other rules on disk than
// the ones on trial.
var errRulesChanged = errors.New("static rules changed during their check")

// acceptedSuffix names the copies. No vhost includes them.
const acceptedSuffix = ".accepted"

func (p *Provisioner) acceptedRulesPath(site string) string {
	return filepath.Join(p.staticDir, site+acceptedSuffix)
}

// newChange starts a change of this provisioner, guarded or not, after the
// recovery of its rules files.
func (p *Provisioner) newChange() *ConfigChange {
	change := NewConfigChange()
	if _, guarded := guardedStatic[p]; !guarded {
		p.recoverStaticRules()
	}
	return change
}

// staticRulesProven reports whether site's rules file on disk, if any, is
// known to hold accepted rules.
func (p *Provisioner) staticRulesProven(site string) bool {
	return p.static.listed && !p.static.unproven[site]
}

// tryStaticRules writes rules as site's rules file in change, on trial, and
// records them as the rules in force; the record follows the file when the
// rules do not stay. It reports whether the rules need a check: they are
// new, or the same as unproven ones on disk.
func (p *Provisioner) tryStaticRules(change *ConfigChange, st *staticSite, site string, rules staticRules) (bool, error) {
	if err := p.makeStaticDir(); err != nil {
		return false, err
	}
	path, before, proven := p.staticRulesPath(site), st.inForce, p.staticRulesProven(site)
	unloaded := p.static.unloaded[site]
	accepted, acceptedFile, err := p.acceptedRules(st, site)
	if err != nil {
		return false, err
	}
	restore, err := snapshotEntry(path)
	if err != nil {
		return false, err
	}
	file := staticRulesFile(st.owner, rules.content)
	changed, err := p.static.writeFile(path, file, 0o644)
	trial := changed || !proven
	if trial {
		// settled follows the last step that ran: unless it left accepted
		// rules on disk, the file is unproven once the change ends.
		settled := false
		settle := func(step func() error) func() error {
			return func() error {
				err := step()
				settled = err == nil
				return err
			}
		}
		withdraw := settle(func() error {
			st.inForce = accepted
			err := p.putAcceptedRules(site, acceptedFile)
			if proven {
				p.static.setUnloaded(site, unloaded)
			}
			return err
		})
		undo := withdraw
		if proven {
			undo = settle(func() error { st.inForce = before; return restore() })
		}
		p.static.trials++
		change.recordTrial(undo, withdraw,
			settle(func() error {
				if err := p.acceptStaticRules(site, file); err != nil {
					return err
				}
				if changed {
					p.static.setUnloaded(site, true)
				}
				return nil
			}),
			func() {
				p.static.trials--
				if settled {
					delete(p.static.unproven, site)
				} else {
					// Also after a panic: the record must not keep what
					// nginx has not accepted.
					st.inForce = accepted
					p.static.unproven[site] = true
				}
			},
		)
	}
	if err != nil {
		return trial, fmt.Errorf("write static rules %s: %w", path, err)
	}
	// Unchanged bytes describe the same rules; this records what an
	// earlier process wrote.
	st.inForce = rules
	return trial, nil
}

// acceptStaticRules records, after nginx -t passed, that it accepted file
// as site's rules file. The check says nothing of a file that is not the
// one on disk.
func (p *Provisioner) acceptStaticRules(site string, file []byte) error {
	path := p.staticRulesPath(site)
	present, err := regularFile(path)
	if err != nil {
		return err
	}
	var onDisk []byte
	if present {
		if onDisk, err = os.ReadFile(path); err != nil { // #nosec G304 -- agent-owned rules file under the static dir
			return fmt.Errorf("read %s: %w", path, err)
		}
	}
	if !present || !bytes.Equal(onDisk, file) {
		return fmt.Errorf("%w: %s", errRulesChanged, path)
	}
	p.noteAcceptedRules(site, file)
	return nil
}

// acceptedRules returns what site's rules file must hold if new rules do
// not stay: the rules in force, or the rules without a file when the account
// has none. It runs before new rules are written.
func (p *Provisioner) acceptedRules(st *staticSite, site string) (staticRules, []byte, error) {
	if st.inForce.content != nil {
		return st.inForce, staticRulesFile(st.owner, st.inForce.content), nil
	}
	path := p.staticRulesPath(site)
	present, err := regularFile(path)
	if err != nil {
		return staticRules{}, nil, err
	}
	if present && p.staticRulesProven(site) {
		file, err := os.ReadFile(path) // #nosec G304 -- agent-owned rules file under the static dir
		if err != nil {
			return staticRules{}, nil, fmt.Errorf("read %s: %w", path, err)
		}
		if staticOwnerOf(file) == st.owner {
			return staticRules{}, file, nil
		}
	}
	htmlFiles := 0
	if st.read && st.live != nil {
		htmlFiles = st.live.HTMLFiles
	}
	rules, err := fallbackRules(st.mode, htmlFiles)
	if err != nil {
		return staticRules{}, nil, err
	}
	return rules, staticRulesFile(st.owner, rules.content), nil
}

// putAcceptedRules installs file, whose rules need no trial, as site's
// rules file and as the copy of it.
func (p *Provisioner) putAcceptedRules(site string, file []byte) error {
	if err := p.installStaticRules(site, file); err != nil {
		return err
	}
	p.noteAcceptedRules(site, file)
	return nil
}

func (p *Provisioner) installStaticRules(site string, file []byte) error {
	if err := p.makeStaticDir(); err != nil {
		return err
	}
	path := p.staticRulesPath(site)
	changed, err := p.static.writeFile(path, file, 0o644)
	if err != nil {
		return fmt.Errorf("write static rules %s: %w", path, err)
	}
	if changed {
		p.static.setUnloaded(site, true)
	}
	return nil
}

// noteAcceptedRules keeps the copy a restarted agent compares site's rules
// file with. A failure does not fail the pass, whose rules are in force: the
// next recoverStaticRules writes the copy. An agent that restarts before
// that puts the rules of the older copy back, until the owner's next pass.
func (p *Provisioner) noteAcceptedRules(site string, file []byte) {
	if _, err := p.static.writeFile(p.acceptedRulesPath(site), file, 0o644); err != nil {
		p.static.uncopied[site] = file
		slog.Warn("static site rules: keeping a copy of the accepted ones failed", "site", site, "error", err)
		return
	}
	delete(p.static.uncopied, site)
}

func (p *Provisioner) makeStaticDir() error {
	if err := os.MkdirAll(p.staticDir, 0o755); err != nil { // #nosec G301 -- nginx's master reads the rules files; they hold no secret
		return fmt.Errorf("create static rules dir: %w", err)
	}
	return nil
}

// recoverStaticRules writes the copies that are due and replaces unproven
// rules files, each on its own: one that fails stays for the next call. It
// does nothing while rules are on trial, as it would take them for ones a
// killed agent left. The caller holds LockConfigMutation.
func (p *Provisioner) recoverStaticRules() {
	if p.static.trials > 0 {
		return
	}
	for site, file := range p.static.uncopied {
		if present, err := regularFile(p.staticRulesPath(site)); err == nil && !present {
			delete(p.static.uncopied, site)
			continue
		}
		p.noteAcceptedRules(site, file)
	}
	if !p.static.listed {
		if err := p.listStaticRules(); err != nil {
			slog.Warn("static site rules: reading the files on disk failed", "error", err)
			return
		}
		p.static.listed = true
	}
	sites := make([]string, 0, len(p.static.unproven))
	for site := range p.static.unproven {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	for _, site := range sites {
		if err := p.recoverSiteRules(site); err != nil {
			slog.Warn("static site rules: replacing unchecked ones failed", "site", site, "error", err)
			continue
		}
		delete(p.static.unproven, site)
	}
}

// listStaticRules notes the rules files on disk as unproven, except those
// this process saw accepted and has no copy of yet.
func (p *Provisioner) listStaticRules() error {
	entries, err := os.ReadDir(p.staticDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read %s: %w", p.staticDir, err)
	}
	for _, entry := range entries {
		site, ok := strings.CutSuffix(entry.Name(), ".conf")
		if !ok || !entry.Type().IsRegular() || !validDomainName(site) || p.static.uncopied[site] != nil {
			continue
		}
		p.static.unproven[site] = true
	}
	return nil
}

// recoverSiteRules makes site's unproven rules file hold accepted rules: the
// ones this process knows, or those of the copy when it is the same
// account's, or else the rules without a file. Those stand in as well while
// the copy cannot be read, but the site then stays unproven, so that its
// accepted rules come back once it can.
func (p *Provisioner) recoverSiteRules(site string) error {
	present, err := regularFile(p.staticRulesPath(site))
	if err != nil || !present {
		return err
	}
	file, err := os.ReadFile(p.staticRulesPath(site)) // #nosec G304 -- agent-owned rules file under the static dir, name checked when it was listed
	if err != nil {
		return fmt.Errorf("read static rules: %w", err)
	}
	owner, st := staticOwnerOf(file), p.static.sites[site]
	if st != nil && st.owner != owner {
		st = nil
	}
	if st != nil && st.inForce.content != nil && !st.inForce.fallback {
		return p.putAcceptedRules(site, staticRulesFile(owner, st.inForce.content))
	}

	accepted, copyErr := os.ReadFile(p.acceptedRulesPath(site)) // #nosec G304 -- agent-owned copy next to it
	if copyErr == nil && bytes.Equal(accepted, file) {
		return nil
	}
	if copyErr == nil && staticOwnerOf(accepted) == owner {
		if err := p.installStaticRules(site, accepted); err != nil {
			return err
		}
		if st != nil {
			st.inForce = staticRules{}
		}
		slog.Warn("static site rules were left unchecked; put back the ones nginx accepted", "site", site)
		return nil
	}

	mode := siteconfig.ModeAuto
	if st != nil {
		mode = st.mode
	}
	rules, err := fallbackRules(mode, 0)
	if err != nil {
		return err
	}
	fallback := staticRulesFile(owner, rules.content)
	if err := p.installStaticRules(site, fallback); err != nil {
		return err
	}
	// The owner's next pass must know that no rules of the site are in
	// force.
	if st == nil && p.static.sites[site] == nil {
		st = &staticSite{owner: owner, mode: mode}
		p.static.sites[site] = st
	}
	if st != nil {
		st.inForce = rules
	}
	if copyErr != nil && !errors.Is(copyErr, fs.ErrNotExist) {
		return fmt.Errorf("read accepted static rules: %w", copyErr)
	}
	p.noteAcceptedRules(site, fallback)
	slog.Warn("static site rules were left unchecked; the site is served without rules", "site", site)
	return nil
}
