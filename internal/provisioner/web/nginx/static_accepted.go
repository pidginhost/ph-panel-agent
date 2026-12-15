package nginx

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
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
// accepted, written after the check. A rules file that differs from its copy
// when the agent starts is one a killed agent did not get to check, and
// recoverStaticRules replaces it before anything else runs nginx -t.

// acceptedSuffix names the copies. No vhost includes them.
const acceptedSuffix = ".accepted"

func (p *Provisioner) acceptedRulesPath(site string) string {
	return filepath.Join(p.staticDir, site+acceptedSuffix)
}

// newChange starts a change of this provisioner over rules files that nginx
// accepted.
func (p *Provisioner) newChange() *ConfigChange {
	p.recoverStaticRules()
	return NewConfigChange()
}

// tryStaticRules writes rules as site's rules file in change, on trial, and
// records them as the rules in force; the record follows the file when the
// rules do not stay.
func (p *Provisioner) tryStaticRules(change *ConfigChange, st *staticSite, site string, rules staticRules) (bool, error) {
	if err := p.makeStaticDir(); err != nil {
		return false, err
	}
	path, before := p.staticRulesPath(site), st.inForce
	accepted, acceptedFile, err := p.acceptedRules(st, path)
	if err != nil {
		return false, err
	}
	restore, err := snapshotEntry(path)
	if err != nil {
		return false, err
	}
	file := staticRulesFile(st.owner, rules.content)
	changed, err := provisioner.WriteFileIfChanged(path, file, 0o644)
	if changed {
		change.recordTrial(
			func() error { st.inForce = before; return restore() },
			func() error { st.inForce = accepted; return p.putAcceptedRules(site, acceptedFile) },
			func() { p.noteAcceptedRules(site, file) },
		)
	}
	if err != nil {
		return changed, fmt.Errorf("write static rules %s: %w", path, err)
	}
	// Unchanged bytes describe the same rules; this records what an
	// earlier process wrote.
	st.inForce = rules
	return changed, nil
}

// acceptedRules returns what site's rules file at path must hold if new
// rules do not stay: the rules in force, or the rules without a file when
// the account has none. It runs before new rules are written.
func (p *Provisioner) acceptedRules(st *staticSite, path string) (staticRules, []byte, error) {
	if st.inForce.content != nil {
		return st.inForce, staticRulesFile(st.owner, st.inForce.content), nil
	}
	present, err := regularFile(path)
	if err != nil {
		return staticRules{}, nil, err
	}
	if present {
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
	if _, err := provisioner.WriteFileIfChanged(path, file, 0o644); err != nil {
		return fmt.Errorf("write static rules %s: %w", path, err)
	}
	return nil
}

// noteAcceptedRules keeps the copy a restarted agent compares site's rules
// file with. Without it the rules are only put back to older ones after a
// restart, until the owner's next pass, so a failure does not fail the pass.
func (p *Provisioner) noteAcceptedRules(site string, file []byte) {
	if _, err := provisioner.WriteFileIfChanged(p.acceptedRulesPath(site), file, 0o644); err != nil {
		slog.Warn("static site rules: keeping a copy of the accepted ones failed", "site", site, "error", err)
	}
}

func (p *Provisioner) makeStaticDir() error {
	if err := os.MkdirAll(p.staticDir, 0o755); err != nil { // #nosec G301 -- nginx's master reads the rules files; they hold no secret
		return fmt.Errorf("create static rules dir: %w", err)
	}
	return nil
}

// recoverStaticRules replaces, once per process, each rules file an earlier
// process wrote and did not see accepted, with the last accepted ones of the
// same account or the rules without a file. The caller holds
// LockConfigMutation and has written no rules yet.
func (p *Provisioner) recoverStaticRules() {
	if p.static.recovered {
		return
	}
	entries, err := os.ReadDir(p.staticDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("static site rules: reading the files on disk failed", "error", err)
		return
	}
	complete := true
	for _, entry := range entries {
		site, ok := strings.CutSuffix(entry.Name(), ".conf")
		if !ok || !entry.Type().IsRegular() || !validDomainName(site) {
			continue
		}
		if err := p.recoverSiteRules(site); err != nil {
			slog.Warn("static site rules: replacing unchecked ones failed", "site", site, "error", err)
			complete = false
		}
	}
	p.static.recovered = complete
}

func (p *Provisioner) recoverSiteRules(site string) error {
	file, err := os.ReadFile(p.staticRulesPath(site)) // #nosec G304 -- agent-owned rules file under the static dir, name checked by the caller
	if err != nil {
		return fmt.Errorf("read static rules: %w", err)
	}
	accepted, err := os.ReadFile(p.acceptedRulesPath(site)) // #nosec G304 -- agent-owned copy next to it
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read accepted static rules: %w", err)
	}
	haveAccepted, owner := err == nil, staticOwnerOf(file)
	if haveAccepted && string(accepted) == string(file) {
		return nil
	}
	if !haveAccepted || staticOwnerOf(accepted) != owner {
		rules, err := fallbackRules(siteconfig.ModeAuto, 0)
		if err != nil {
			return err
		}
		accepted = staticRulesFile(owner, rules.content)
		// The owner's next pass must know that no rules of the site are in
		// force.
		st := p.static.sites[site]
		if st == nil {
			st = &staticSite{owner: owner, mode: siteconfig.ModeAuto}
			p.static.sites[site] = st
		}
		if st.owner == owner {
			st.inForce = rules
		}
	}
	if err := p.putAcceptedRules(site, accepted); err != nil {
		return err
	}
	slog.Warn("static site rules were left unchecked; put back the ones nginx accepted", "site", site)
	return nil
}
