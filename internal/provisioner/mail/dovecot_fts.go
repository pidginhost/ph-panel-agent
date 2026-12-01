package mail

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// ftsConfPath is the conf.d snippet that enables Dovecot full-text
// search. It sorts after the host snippet (99-) because Dovecot 2.4
// boolean-list scalar assignments replace earlier values; loading
// after 99-phpanel.conf keeps the FTS plugins from being clobbered by
// the host snippet's legacy mail_plugins assignment.
const (
	ftsConfPath       = "/etc/dovecot/conf.d/99.5-phpanel-fts.conf"
	legacyFTSConfPath = "/etc/dovecot/conf.d/96-phpanel-fts.conf"
	ftsConfMode       = 0o644
	// dovecotModulesDir is where Dovecot loads plugin .so files from.
	// The fts-flatcurve backend ships as a separate module that some
	// distros (notably Ubuntu 26.04) do not package even on Dovecot
	// 2.4, so its presence is probed before FTS is enabled.
	dovecotModulesDir = "/usr/lib/dovecot/modules"
)

// FTSProvisioner manages the Dovecot full-text-search configuration.
// The flatcurve backend ships in Dovecot CE 2.4+, so the snippet is
// only written on 2.4+ hosts; on 2.3 the snippet is removed (if a
// previous 2.4 install left one) and IMAP SEARCH falls back to a
// server-side scan, which the webmail search path already tolerates.
//
// FTS is an enhancement, not a correctness requirement, so callers
// treat a provisioning failure as non-fatal: a broken or
// unrecognised host must not take mail down. The render-then-validate
// flow still guards against reloading Dovecot with a config doveconf
// rejects.
type FTSProvisioner struct {
	exec          platform.Executor
	platform      platform.Platform // nil on Darwin/unsupported; validate+reload skipped
	dovecotBinary string
	confPath      string
	legacyPaths   []string

	versionOverride dovecotVersion
	skipReload      bool
	modulesDir      string

	mu sync.Mutex
}

// FTSOption customises FTSProvisioner construction. Production callers
// pass nothing; tests override the filesystem root and version probe.
type FTSOption func(*FTSProvisioner)

// WithFTSFilesystemRoot reroots every host path the provisioner reads or
// writes, the conf.d snippets and the plugin module directory, under an
// alternate prefix (test usage), so the host's own Dovecot install cannot
// change the outcome.
func WithFTSFilesystemRoot(root string) FTSOption {
	return func(p *FTSProvisioner) {
		p.confPath = rerootFTSPath(root, ftsConfPath)
		p.legacyPaths = []string{rerootFTSPath(root, legacyFTSConfPath)}
		p.modulesDir = rerootFTSPath(root, dovecotModulesDir)
	}
}

// WithFTSVersionOverride forces a specific Dovecot version branch so
// tests can exercise both 2.3 and 2.4 paths without an installed
// Dovecot.
func WithFTSVersionOverride(v dovecotVersion) FTSOption {
	return func(p *FTSProvisioner) {
		p.versionOverride = v
	}
}

// WithFTSDovecotBinary overrides the binary the version probe invokes.
func WithFTSDovecotBinary(path string) FTSOption {
	return func(p *FTSProvisioner) {
		p.dovecotBinary = path
	}
}

// WithFTSModulesDir overrides the Dovecot plugin module directory the
// flatcurve-availability probe inspects (test usage).
func WithFTSModulesDir(dir string) FTSOption {
	return func(p *FTSProvisioner) {
		p.modulesDir = dir
	}
}

// WithFTSSkipReload disables the post-write reload (test usage).
func WithFTSSkipReload(skip bool) FTSOption {
	return func(p *FTSProvisioner) {
		p.skipReload = skip
	}
}

// NewFTSProvisioner returns a ready provisioner.
func NewFTSProvisioner(exec platform.Executor, plat platform.Platform, opts ...FTSOption) (*FTSProvisioner, error) {
	if exec == nil {
		return nil, errors.New("dovecot_fts: executor is nil")
	}
	p := &FTSProvisioner{
		exec:          exec,
		platform:      plat,
		dovecotBinary: "dovecot",
		confPath:      ftsConfPath,
		legacyPaths:   []string{legacyFTSConfPath},
		modulesDir:    dovecotModulesDir,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p, nil
}

// Ensure provisions (or removes) the FTS snippet for the detected
// Dovecot version. Safe to call on every agent boot. Returns
// ErrDovecotUnavailable when Dovecot is not installed so the caller
// can skip FTS quietly.
func (p *FTSProvisioner) Ensure(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	version, err := p.detectVersion(ctx)
	if err != nil {
		return err
	}

	changed, rollback, err := p.writeOrRemoveConf(version)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	if err := p.validate(ctx); err != nil {
		if rollbackErr := rollback(); rollbackErr != nil {
			return fmt.Errorf("dovecot_fts: validate dovecot config: %w; rollback failed: %v", err, rollbackErr)
		}
		return fmt.Errorf("dovecot_fts: validate dovecot config: %w", err)
	}
	if !p.skipReload {
		if err := p.reload(ctx); err != nil {
			return fmt.Errorf("dovecot_fts: reload dovecot: %w", err)
		}
	}
	return nil
}

func (p *FTSProvisioner) detectVersion(ctx context.Context) (dovecotVersion, error) {
	if p.versionOverride != dovecotUnknown {
		return p.versionOverride, nil
	}
	res, err := p.exec.Run(ctx, p.dovecotBinary, "--version")
	if err != nil {
		if isExecNotFound(err) || res.ExitCode == 127 {
			return dovecotUnknown, ErrDovecotUnavailable
		}
		return dovecotUnknown, fmt.Errorf("dovecot_fts: probe dovecot version: %w", err)
	}
	if res.ExitCode == 127 {
		return dovecotUnknown, ErrDovecotUnavailable
	}
	if res.ExitCode != 0 {
		return dovecotUnknown, fmt.Errorf("dovecot_fts: probe dovecot version: exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	version := parseDovecotVersion(res.Stdout)
	if version == dovecotUnknown {
		return dovecotUnknown, fmt.Errorf("dovecot_fts: unrecognised dovecot version %q", strings.TrimSpace(res.Stdout))
	}
	return version, nil
}

// writeOrRemoveConf renders the snippet for the version and reconciles
// it against disk. Returns changed=true when the file was written or
// removed, false on a no-op. When a change is made, rollback restores
// the pre-change FTS files so optional FTS cannot leave Dovecot with a
// config that validation rejects.
func (p *FTSProvisioner) writeOrRemoveConf(version dovecotVersion) (bool, func() error, error) {
	snapshots, err := p.snapshotManagedFiles()
	if err != nil {
		return false, nil, err
	}
	rollback := func() error {
		return restoreFTSFileSnapshots(snapshots)
	}

	conf, write, err := renderFTSConf(version)
	if err != nil {
		return false, nil, err
	}
	// The flatcurve backend is a separate Dovecot module some distros do
	// not package even on 2.4. Enabling it when the .so is absent breaks
	// every IMAP command ("Plugin 'fts_flatcurve' not found"), so fall
	// back to server-side search (no conf) when the module is missing.
	if write && !p.flatcurveAvailable() {
		write = false
	}
	if !write {
		changed, err := p.removeManagedConfs()
		return changed, rollback, err
	}
	legacyRemoved, err := p.removeLegacyConfs()
	if err != nil {
		return false, nil, err
	}
	written, err := p.writeConfIfChanged([]byte(conf))
	if err != nil {
		return false, nil, err
	}
	return legacyRemoved || written, rollback, nil
}

// flatcurveAvailable reports whether the fts-flatcurve plugin module is
// installed. It returns true when the modules directory cannot be read
// (unknown, e.g. the dev/test host has no Dovecot install) so the probe
// never disables FTS on ambiguity; it returns false only when the
// directory exists and contains no fts_flatcurve plugin.
func (p *FTSProvisioner) flatcurveAvailable() bool {
	dir := p.modulesDir
	if dir == "" {
		return true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "fts_flatcurve") {
			return true
		}
	}
	return false
}

func (p *FTSProvisioner) managedPaths() []string {
	paths := make([]string, 0, 1+len(p.legacyPaths))
	seen := make(map[string]struct{}, 1+len(p.legacyPaths))
	for _, path := range append([]string{p.confPath}, p.legacyPaths...) {
		if path == "" {
			continue
		}
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		paths = append(paths, path)
	}
	return paths
}

func (p *FTSProvisioner) snapshotManagedFiles() ([]ftsFileSnapshot, error) {
	paths := p.managedPaths()
	snapshots := make([]ftsFileSnapshot, 0, len(paths))
	for _, path := range paths {
		snapshot, err := snapshotFTSFile(path)
		if err != nil {
			return nil, err
		}
		snapshots = append(snapshots, snapshot)
	}
	return snapshots, nil
}

func (p *FTSProvisioner) removeManagedConfs() (bool, error) {
	return removeFTSFiles(p.managedPaths())
}

func (p *FTSProvisioner) removeLegacyConfs() (bool, error) {
	return removeFTSFiles(p.legacyPaths)
}

func removeFTSFiles(paths []string) (bool, error) {
	changed := false
	for _, path := range paths {
		if path == "" {
			continue
		}
		err := os.Remove(path)
		if err == nil {
			changed = true
			continue
		}
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		return false, fmt.Errorf("dovecot_fts: remove %s: %w", path, err)
	}
	return changed, nil
}

func (p *FTSProvisioner) writeConfIfChanged(data []byte) (bool, error) {
	if existing, err := os.ReadFile(p.confPath); err == nil { // #nosec G304 -- provisioner-owned Dovecot config path or a test override
		if sha256.Sum256(existing) == sha256.Sum256(data) {
			if ftsFileModeMatches(p.confPath, ftsConfMode) {
				return false, nil
			}
			if err := os.Chmod(p.confPath, ftsConfMode); err != nil { // #nosec G302 -- Dovecot config snippet; Dovecot and doveconf read it as non-root
				return false, fmt.Errorf("dovecot_fts: chmod %s: %w", p.confPath, err)
			}
			return true, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("dovecot_fts: read %s: %w", p.confPath, err)
	}

	if err := writeFTSFileAtomically(p.confPath, data, ftsConfMode); err != nil {
		return false, err
	}
	return true, nil
}

func (p *FTSProvisioner) validate(ctx context.Context) error {
	if p.platform == nil {
		return nil
	}
	return p.platform.ValidateServiceConfig(ctx, "dovecot")
}

func (p *FTSProvisioner) reload(ctx context.Context) error {
	if p.platform == nil {
		return nil
	}
	return p.platform.ServiceReload(ctx, "dovecot")
}

// renderFTSConf returns the conf.d snippet for the detected version.
// The second return reports whether the file should exist at all:
// only Dovecot 2.4+ gets an FTS snippet, since the flatcurve backend
// is not present on 2.3.
//
// The 2.4 config follows the upstream fts-flatcurve example. It is
// validated with doveconf before Dovecot is reloaded, and the deploy
// burn-in confirms it against a live 2.4 daemon.
func renderFTSConf(version dovecotVersion) (string, bool, error) {
	switch version {
	case dovecotV23:
		return "", false, nil
	case dovecotV24:
		return `# Managed by phpanel-server-agent; do not edit by hand.
# Dovecot 2.4 full-text search via the bundled fts-flatcurve backend.
#
# flatcurve ships in Dovecot CE 2.4+, so this snippet is only written
# on 2.4+ hosts. On 2.3 it is absent and IMAP SEARCH falls back to a
# server-side scan, which the webmail search path already tolerates.

mail_plugins {
  fts = yes
  fts_flatcurve = yes
}

fts flatcurve {
}

# The host snippet has its own protocol lmtp mail_plugins assignment
# for Sieve delivery. Re-enable FTS in that more-specific filter as
# well so fts_autoindex applies to LMTP deliveries, not just IMAP
# APPEND/search sessions.
protocol lmtp {
  mail_plugins {
    fts = yes
    fts_flatcurve = yes
  }
}

# Index mail as it is delivered so interactive SEARCH does not pay the
# first-time indexing cost. Only build the index for body searches;
# header-only SEARCH stays on the IMAP fast path.
fts_autoindex = yes
fts_search_add_missing = body-search-only

# Default indexing language. flatcurve delegates stemming to Dovecot's
# language framework; the default applies when detection fails.
language en {
  default = yes
}
`, true, nil
	default:
		return "", false, fmt.Errorf("dovecot_fts: cannot render conf for unsupported dovecot version")
	}
}

type ftsFileSnapshot struct {
	path   string
	data   []byte
	mode   os.FileMode
	exists bool
}

func snapshotFTSFile(path string) (ftsFileSnapshot, error) {
	snapshot := ftsFileSnapshot{path: path}
	data, err := os.ReadFile(path) // #nosec G304 -- provisioner-owned Dovecot config path or a test override
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return snapshot, nil
		}
		return snapshot, fmt.Errorf("dovecot_fts: read %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return snapshot, fmt.Errorf("dovecot_fts: stat %s: %w", path, err)
	}
	snapshot.data = data
	snapshot.mode = info.Mode() & os.ModePerm
	snapshot.exists = true
	return snapshot, nil
}

func restoreFTSFileSnapshots(snapshots []ftsFileSnapshot) error {
	for _, snapshot := range snapshots {
		if !snapshot.exists {
			err := os.Remove(snapshot.path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("dovecot_fts: remove rollback %s: %w", snapshot.path, err)
			}
			continue
		}
		if err := writeFTSFileAtomically(snapshot.path, snapshot.data, snapshot.mode); err != nil {
			return fmt.Errorf("dovecot_fts: restore rollback %s: %w", snapshot.path, err)
		}
	}
	return nil
}

func ftsFileModeMatches(path string, mode os.FileMode) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModePerm == mode
}

func writeFTSFileAtomically(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- Dovecot config directories must remain traversable by service tooling
		return fmt.Errorf("dovecot_fts: mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("dovecot_fts: create temp in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("dovecot_fts: write %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("dovecot_fts: close %s: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("dovecot_fts: chmod %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("dovecot_fts: rename %s: %w", path, err)
	}
	cleanup = false
	return nil
}

func rerootFTSPath(root, path string) string {
	return filepath.Join(root, strings.TrimPrefix(path, string(filepath.Separator)))
}
