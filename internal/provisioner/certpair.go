package provisioner

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// Public names retain the selected pair after an interrupted publication.
// Nginx uses one include with immutable paths because its reload outlives the
// config lock and opens the certificate and key separately.
const (
	CertFileName = "cert.pem"
	KeyFileName  = "key.pem"

	certPairLink       = "live"
	certPairPrefix     = "pair-"
	certPairConfigName = "ssl_certificate.conf"
)

// CertPairSwap is one switch of a domain's live certificate pair.
type CertPairSwap struct {
	dir, previous, next string
	syncDir             func(string) error
}

// Undo points the domain back at the pair it served before the swap. When
// there was none, it removes the links too, so cert.pem and key.pem are
// absent again.
func (s *CertPairSwap) Undo() error {
	if s.previous != "" {
		return s.switchLive(s.previous)
	}
	var errs []error
	for _, name := range []string{CertFileName, KeyFileName, certPairLink} {
		if err := os.Remove(filepath.Join(s.dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("withdraw certificate pair: %w", err))
		}
	}
	return errors.Join(append(errs, s.syncDir(s.dir))...)
}

// Redo points the domain at the pair the swap installed.
func (s *CertPairSwap) Redo() error {
	if s.previous == "" {
		if _, err := linkCertFiles(s.dir, "", s.syncDir); err != nil {
			return err
		}
	}
	return s.switchLive(s.next)
}

func (s *CertPairSwap) switchLive(target string) error {
	if err := ReplaceWithSymlink(target, filepath.Join(s.dir, certPairLink)); err != nil {
		return err
	}
	return s.syncDir(s.dir)
}

// InstallCertPair retains the replaced pair for nginx validation and reversal.
// Callers hold the nginx config lock before CertMu to exclude agent validation
// and other writers. A non-nil swap on error still needs activation.
func InstallCertPair(dir string, cert, key []byte) (*CertPairSwap, error) {
	return installCertPair(dir, cert, key, syncCertPairDir)
}

func installCertPair(dir string, cert, key []byte, syncDir func(string) error) (*CertPairSwap, error) {
	dir = filepath.Clean(dir)
	if _, err := certPairConfig(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- per-domain cert dir; the key file is 0640
		return nil, fmt.Errorf("create certificate directory: %w", err)
	}
	// Persist an earlier switch before pruning unused entries. Sync ancestors
	// too, since MkdirAll may have created more than the domain directory.
	for path := dir; ; path = filepath.Dir(path) {
		if err := syncDir(path); err != nil {
			return nil, err
		}
		if filepath.Dir(path) == path {
			break
		}
	}
	current, err := liveCertPair(dir)
	if err != nil {
		return nil, err
	}
	linked := certLinkIs(dir, CertFileName) && certLinkIs(dir, KeyFileName)
	if linked && current != "" {
		same, err := certPairHolds(filepath.Join(dir, current), cert, key)
		if err != nil || same {
			return nil, err
		}
	}
	if !linked {
		if current, err = linkCertFiles(dir, current, syncDir); err != nil {
			return nil, err
		}
	}
	// Legacy links may name a pair directory that pruning would otherwise
	// remove before its contents have been preserved for a rejected change.
	if err := removeStaleCertPairs(dir, current); err != nil {
		return nil, err
	}
	next, err := writeCertPair(dir, cert, key, syncDir)
	if err != nil {
		return nil, err
	}
	swap := &CertPairSwap{dir: dir, previous: current, next: next, syncDir: syncDir}
	if err := swap.switchLive(next); err != nil {
		return swap, fmt.Errorf("switch certificate pair: %w", err)
	}
	return swap, nil
}

// liveCertPair returns the pair directory the live link names, or "" when
// there is none.
func liveCertPair(dir string) (string, error) {
	target, err := os.Readlink(filepath.Join(dir, certPairLink))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read live certificate pair: %w", err)
	}
	if !strings.HasPrefix(target, certPairPrefix) || filepath.Base(target) != target {
		return "", fmt.Errorf("live certificate pair link names %q", target)
	}
	return target, nil
}

func certLinkIs(dir, name string) bool {
	target, err := os.Readlink(filepath.Join(dir, name))
	return err == nil && target == filepath.Join(certPairLink, name)
}

func certPairHolds(pairDir string, cert, key []byte) (bool, error) {
	certSame, err := managedFileMatches(filepath.Join(pairDir, CertFileName), cert, 0o644)
	if err != nil || !certSame {
		return false, err
	}
	keySame, err := managedFileMatches(filepath.Join(pairDir, KeyFileName), key, 0o640)
	if err != nil || !keySame {
		return false, err
	}
	config, err := certPairConfig(pairDir)
	if err != nil {
		return false, err
	}
	return managedFileMatches(filepath.Join(pairDir, certPairConfigName), config, 0o644)
}

// A master may still be reading an old include after any number of reload
// commands. Only generations without a reader config are safe to prune.
func removeStaleCertPairs(dir, keep string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list certificate pairs: %w", err)
	}
	for _, entry := range entries {
		if name := entry.Name(); strings.HasPrefix(name, certPairPrefix) && name != keep {
			if _, err := os.Lstat(filepath.Join(dir, name, certPairConfigName)); err == nil {
				continue
			} else if !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("inspect retained certificate pair: %w", err)
			}
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				return fmt.Errorf("remove stale certificate pair: %w", err)
			}
		}
	}
	return nil
}

// writeCertPair writes a new pair directory and returns its name.
func writeCertPair(dir string, cert, key []byte, syncDir func(string) error) (name string, retErr error) {
	pairDir, err := os.MkdirTemp(dir, certPairPrefix)
	if err != nil {
		return "", fmt.Errorf("create certificate pair: %w", err)
	}
	defer func() {
		if retErr != nil {
			// No live link has named this directory yet. Retaining its include
			// would keep an unusable generation on every failed retry.
			retErr = errors.Join(retErr, os.RemoveAll(pairDir), syncDir(dir))
		}
	}()
	if err := os.Chmod(pairDir, 0o755); err != nil { // #nosec G302 -- nginx reads the pair; the key file is 0640
		return "", fmt.Errorf("chmod certificate pair: %w", err)
	}
	if _, err := WriteFileIfChanged(filepath.Join(pairDir, KeyFileName), key, 0o640); err != nil {
		return "", fmt.Errorf("write private key: %w", err)
	}
	if _, err := WriteFileIfChanged(filepath.Join(pairDir, CertFileName), cert, 0o644); err != nil {
		return "", fmt.Errorf("write certificate: %w", err)
	}
	config, err := certPairConfig(pairDir)
	if err != nil {
		return "", err
	}
	if _, err := WriteFileIfChanged(filepath.Join(pairDir, certPairConfigName), config, 0o644); err != nil {
		return "", fmt.Errorf("write certificate reader config: %w", err)
	}
	// File fsync does not persist the directory entries created by rename.
	if err := syncDir(pairDir); err != nil {
		return "", err
	}
	if err := syncDir(dir); err != nil {
		return "", err
	}
	return filepath.Base(pairDir), nil
}

// Rendering needs a path without changing files during tenant preflight.
func CertPairConfigPath(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve certificate directory: %w", err)
	}
	if _, err := certPairConfig(abs); err != nil {
		return "", err
	}
	return filepath.Join(abs, certPairLink, certPairConfigName), nil
}

// Legacy bytes must be pinned before a vhost can start a reload. The caller
// holds the nginx config lock; unchanged bytes protect existing CertMu readers
// while the public paths are adopted. Return the swap so callers validate and
// activate a changed include even when their vhost text stays the same.
func PrepareCertPairConfig(dir string) (*CertPairSwap, error) {
	if _, err := CertPairConfigPath(dir); err != nil {
		return nil, err
	}
	current, err := liveCertPair(dir)
	if err != nil {
		return nil, err
	}
	if current != "" {
		pairDir := filepath.Join(dir, current)
		configPath := filepath.Join(pairDir, certPairConfigName)
		info, err := os.Lstat(configPath)
		if err == nil {
			if !info.Mode().IsRegular() {
				return nil, errors.New("certificate reader config is not a regular file")
			}
			config, err := certPairConfig(pairDir)
			if err != nil {
				return nil, err
			}
			same, err := managedFileMatches(configPath, config, 0o644)
			if err != nil {
				return nil, err
			}
			if same && certLinkIs(dir, CertFileName) && certLinkIs(dir, KeyFileName) {
				return nil, nil
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("inspect certificate reader config: %w", err)
		}
	}
	cert, certExists, err := readLegacyCertFile(dir, CertFileName)
	if err != nil {
		return nil, err
	}
	key, keyExists, err := readLegacyCertFile(dir, KeyFileName)
	if err != nil {
		return nil, err
	}
	if !certExists || !keyExists {
		return nil, errors.New("certificate pair is incomplete")
	}
	swap, err := InstallCertPair(dir, cert, key)
	if err != nil {
		return swap, fmt.Errorf("prepare certificate reader config: %w", err)
	}
	return swap, nil
}

func certPairConfig(pairDir string) ([]byte, error) {
	abs, err := filepath.Abs(pairDir)
	if err != nil {
		return nil, fmt.Errorf("resolve certificate directory: %w", err)
	}
	// The paths are nginx tokens, not quoted strings or runtime variables.
	if strings.ContainsAny(abs, "\"'`$;{}\\#*?[]") || strings.IndexFunc(abs, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return nil, errors.New("certificate directory contains nginx syntax characters")
	}
	return fmt.Appendf(nil, "ssl_certificate %s;\nssl_certificate_key %s;\n",
		filepath.Join(abs, CertFileName), filepath.Join(abs, KeyFileName)), nil
}

// Snapshot readable legacy entries before replacing either public name so a
// rejected certificate can restore the previous bytes, including through links.
func linkCertFiles(dir, current string, syncDir func(string) error) (string, error) {
	legacyCert, certExists, err := readLegacyCertFile(dir, CertFileName)
	if err != nil {
		return "", fmt.Errorf("write certificate: %w", err)
	}
	legacyKey, keyExists, err := readLegacyCertFile(dir, KeyFileName)
	if err != nil {
		return "", fmt.Errorf("write private key: %w", err)
	}
	if certExists && keyExists && (!certLinkIs(dir, CertFileName) || !certLinkIs(dir, KeyFileName)) {
		legacy, err := writeCertPair(dir, legacyCert, legacyKey, syncDir)
		if err != nil {
			return "", err
		}
		if err := ReplaceWithSymlink(legacy, filepath.Join(dir, certPairLink)); err != nil {
			return "", fmt.Errorf("adopt existing certificate pair: %w", err)
		}
		if err := syncDir(dir); err != nil {
			return "", err
		}
		current = legacy
	}
	for _, name := range []string{KeyFileName, CertFileName} {
		if err := ReplaceWithSymlink(filepath.Join(certPairLink, name), filepath.Join(dir, name)); err != nil {
			return "", fmt.Errorf("write %s: %w", certFileRole[name], err)
		}
	}
	return current, syncDir(dir)
}

func syncCertPairDir(path string) error {
	dir, err := os.Open(path) // #nosec G304 -- agent-owned certificate directory or its ancestry
	if err != nil {
		return fmt.Errorf("open certificate directory for sync: %w", err)
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return fmt.Errorf("sync certificate directory: %w", err)
	}
	return nil
}

var certFileRole = map[string]string{KeyFileName: "private key", CertFileName: "certificate"}

func readLegacyCertFile(dir, name string) ([]byte, bool, error) {
	path := filepath.Join(dir, name)
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("inspect existing %s: %w", certFileRole[name], err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("existing %s is not a regular file", certFileRole[name])
	}
	data, err := os.ReadFile(path) // #nosec G304 -- regular file in the agent-owned certificate directory
	if err != nil {
		return nil, false, fmt.Errorf("read existing %s: %w", certFileRole[name], err)
	}
	return data, true, nil
}

// ReplaceWithSymlink installs a link to target at path by renaming a fresh
// link over whatever entry path holds, so readers see either the old entry
// or the new link.
func ReplaceWithSymlink(target, path string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".phpanel-link-*")
	if err != nil {
		return fmt.Errorf("reserve link name for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	if err := errors.Join(tmp.Close(), os.Remove(tmpPath)); err != nil {
		return fmt.Errorf("reserve link name for %s: %w", path, err)
	}
	if err := os.Symlink(target, tmpPath); err != nil {
		return fmt.Errorf("create link for %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return errors.Join(fmt.Errorf("install link %s: %w", path, err), os.Remove(tmpPath))
	}
	return nil
}
