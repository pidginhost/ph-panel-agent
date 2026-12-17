package solver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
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

// StaticWebrootBase holds one challenge directory per static site domain.
// A static site's document root is a link the tenant replaces with every
// version, and the solver never follows links, so its challenges are written
// here, outside every home, and its vhost serves them from here.
const StaticWebrootBase = "/var/lib/phpanel/static-acme"

// StaticWebroot is the webroot of a static site domain: a directory named
// after the domain below StaticWebrootBase, created 0755 and owned by the
// agent.
func StaticWebroot(domain string) (Webroot, error) {
	return staticWebrootIn(StaticWebrootBase, domain)
}

func staticWebrootIn(base, domain string) (Webroot, error) {
	if !validStaticDomain(domain) {
		return Webroot{}, fmt.Errorf("static site challenge directory: invalid domain %q", domain)
	}
	dir := filepath.Join(base, domain)
	for _, path := range []string{base, dir} {
		if err := ensureAgentDir(path); err != nil {
			return Webroot{}, fmt.Errorf("static site challenge directory: %w", err)
		}
	}
	return Webroot{Base: dir, Dir: dir}, nil
}

// ensureAgentDir creates path, or accepts an existing directory of the agent,
// and gives it mode 0755. Nothing but the agent writes here, so a link,
// another kind of file or another owner is refused rather than repaired.
func ensureAgentDir(path string) (retErr error) {
	if err := os.Mkdir(path, 0o755); err != nil && !errors.Is(err, fs.ErrExist) { // #nosec G301 -- nginx runs as another user and serves the tokens
		return fmt.Errorf("create %s: %w", path, err)
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0) // #nosec G304 -- the agent's own directory, named from a validated domain
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { retErr = errors.Join(retErr, dir.Close()) }()
	info, err := dir.Stat()
	if err != nil {
		return fmt.Errorf("inspect %s: %w", path, err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is not owned by the agent", path)
	}
	if info.Mode().Perm() != 0o755 {
		if err := dir.Chmod(0o755); err != nil { // #nosec G302 -- a directory nginx, another user, serves the tokens from
			return fmt.Errorf("set mode of %s: %w", path, err)
		}
	}
	return nil
}

// validStaticDomain accepts a DNS name without a trailing dot, the only names
// that become directory names here.
func validStaticDomain(domain string) bool {
	if domain == "" || len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if !hostnameByte(label[i]) {
				return false
			}
		}
	}
	return true
}

func hostnameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}
