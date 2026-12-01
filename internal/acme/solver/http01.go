package solver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// Webroot locates one domain's HTTP-01 document root.
type Webroot struct {
	// Base is a directory the tenant cannot replace or redirect: the
	// tenant home for a tenant domain, or an agent-owned directory. It is
	// the only part of the path that is opened by name.
	Base string
	// Dir is the document root: Base itself or a directory below it.
	Dir string
}

// TenantWebroot is the webroot for a tenant domain: the document root
// resolved with provisioner.ResolveDocumentRoot, anchored at the tenant
// home. A document root outside the home, or one nginx would read as
// configuration syntax, is refused before any file is written or the CA is
// contacted.
func TenantWebroot(homeDir, documentRoot string) (Webroot, error) {
	dir, err := provisioner.ResolveDocumentRoot(homeDir, documentRoot)
	if err != nil {
		return Webroot{}, err
	}
	return Webroot{Base: filepath.Clean(homeDir), Dir: dir}, nil
}

// HTTP01 implements lego's challenge.Provider for HTTP-01 challenges.
// It writes challenge response files to per-domain webroot directories.
//
// A tenant document root is tenant-controlled, and the agent writes into
// it as root. Every path component from Base down to the challenge
// directory is therefore opened with tenantfs, one entry at a time and
// refused if it is a symbolic link, and the token file is replaced by
// rename, so a link the tenant plants anywhere on that path cannot redirect
// the write or the removal.
type HTTP01 struct {
	webroots map[string]Webroot // domain -> webroot
}

// NewHTTP01 returns an HTTP-01 solver. webroots maps domain names to the
// webroot their challenge files are placed under.
func NewHTTP01(webroots map[string]Webroot) *HTTP01 {
	return &HTTP01{webroots: webroots}
}

var validToken = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// challengeDir is the challenge directory below a document root.
var challengeDir = []string{".well-known", "acme-challenge"}

// Present writes the challenge file to the domain's webroot.
func (s *HTTP01) Present(_ context.Context, domain, token, keyAuth string) (retErr error) {
	if !validToken.MatchString(token) {
		return fmt.Errorf("invalid ACME challenge token %q", token)
	}
	w, ok := s.webroots[domain]
	if !ok {
		return fmt.Errorf("no webroot configured for domain %q", domain)
	}
	base, names, err := w.open()
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, base.Close()) }()

	// 0755 and 0644: nginx serves the token to the ACME server.
	dir, err := base.EnsurePath(0o755, nil, names...)
	if err != nil {
		return fmt.Errorf("create challenge dir: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, dir.Close()) }()
	return dir.ReplaceFile(token, tenantfs.ReplaceOptions{TempPrefix: ".phpanel-acme-", Perm: 0o644}, func(w io.Writer) error {
		_, err := io.WriteString(w, keyAuth)
		return err
	})
}

// CleanUp removes the challenge file after validation. A challenge
// directory or webroot base that no longer exists has nothing to clean up.
func (s *HTTP01) CleanUp(_ context.Context, domain, token, keyAuth string) (retErr error) {
	if !validToken.MatchString(token) {
		return fmt.Errorf("invalid ACME challenge token %q", token)
	}
	w, ok := s.webroots[domain]
	if !ok {
		return nil
	}
	base, names, err := w.open()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, base.Close()) }()

	dir, err := base.OpenPath(names...)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open challenge dir: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, dir.Close()) }()
	if err := dir.Remove(token); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove challenge file: %w", err)
	}
	return nil
}

// Timeout returns the timeout and interval for HTTP-01 challenge propagation checks.
func (s *HTTP01) Timeout() (timeout, interval int) {
	return 60, 2
}

// open opens Base and returns the entries from it to the challenge
// directory.
func (w Webroot) open() (*tenantfs.Dir, []string, error) {
	rel, err := filepath.Rel(filepath.Clean(w.Base), filepath.Clean(w.Dir))
	if err != nil {
		return nil, nil, fmt.Errorf("resolve webroot %q under %q: %w", w.Dir, w.Base, err)
	}
	names, err := tenantfs.SplitPath(rel)
	if err != nil {
		return nil, nil, fmt.Errorf("webroot %q under %q: %w", w.Dir, w.Base, err)
	}
	base, err := tenantfs.OpenRoot(w.Base)
	if err != nil {
		return nil, nil, fmt.Errorf("open webroot base: %w", err)
	}
	return base, append(names, challengeDir...), nil
}
