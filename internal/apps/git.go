package apps

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

const (
	// gitCloneTimeout bounds clone/pull (network-bound).
	gitCloneTimeout = 5 * time.Minute
	// gitQuickTimeout bounds local status/checkout queries.
	gitQuickTimeout = 30 * time.Second
	// gitOutputLimit prevents a hostile remote from exhausting agent memory
	// through unbounded git stderr/stdout.
	gitOutputLimit = 1 << 20
)

// GitManager runs Git operations inside a tenant's home directory as the
// tenant Linux user. The caller (service layer) is responsible for
// resolving and containment-checking absolute paths against the tenant
// home before calling; this type validates the git-specific inputs
// (clone URL, branch) that would otherwise reach the git command line.
type GitManager struct{}

func NewGitManager() *GitManager { return &GitManager{} }

// GitRepoStatus is the observed state of a repository directory.
type GitRepoStatus struct {
	RepoPath          string
	CloneURL          string
	CurrentBranch     string
	LastCommit        string
	LastCommitMessage string
	LastCommitAt      string
	Exists            bool
}

// CreateRequest creates or clones a repository. RepoAbs and (for clone
// fallback) its parent must already be validated within the tenant home.
type CreateRequest struct {
	Tenant   tenantcmd.Tenant
	RepoAbs  string
	CloneURL string
	Branch   string
}

// ValidateCloneURL accepts only https:// URLs and rejects the shell-unsafe
// and dangerous-transport forms (ext::, scp-like, file://) that would
// otherwise turn a clone into arbitrary command execution, and plaintext
// git:// and http://.
func ValidateCloneURL(raw string) error {
	if raw == "" {
		return nil // empty clone URL means "git init"
	}
	if raw != strings.TrimSpace(raw) {
		return fmt.Errorf("clone url must not contain leading or trailing whitespace")
	}
	if len(raw) > 2048 {
		return fmt.Errorf("clone url is too long")
	}
	if hasASCIIControl(raw) {
		return fmt.Errorf("clone url contains control characters")
	}
	if strings.ContainsAny(raw, " ;|&$`<>()'\"\\") {
		return fmt.Errorf("clone url contains unsafe characters")
	}
	if strings.Contains(raw, "::") {
		return fmt.Errorf("clone url transport is not allowed")
	}
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "https://") {
		return fmt.Errorf("clone url must use https://")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid clone url: %w", err)
	}
	if u.Opaque != "" {
		return fmt.Errorf("clone url must use authority form")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("clone url must use https://")
	}
	if u.User != nil {
		return fmt.Errorf("clone url must not include credentials")
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("clone url must include a host")
	}
	return nil
}

// ValidateBranch rejects refs that could be parsed as a git option or
// break the ref grammar. Empty is allowed (use the remote default).
func ValidateBranch(branch string) error {
	if branch == "" {
		return nil
	}
	if branch != strings.TrimSpace(branch) {
		return fmt.Errorf("branch name must not contain leading or trailing whitespace")
	}
	if len(branch) > 255 {
		return fmt.Errorf("branch name is too long")
	}
	if strings.HasPrefix(branch, "-") {
		return fmt.Errorf("branch name must not start with '-'")
	}
	if branch == "@" {
		return fmt.Errorf("branch name must not be '@'")
	}
	if hasASCIIControl(branch) {
		return fmt.Errorf("branch name contains control characters")
	}
	if strings.ContainsAny(branch, " ~^:?*[\\") {
		return fmt.Errorf("branch name contains invalid characters")
	}
	if strings.Contains(branch, "..") {
		return fmt.Errorf("branch name must not contain '..'")
	}
	if strings.Contains(branch, "@{") {
		return fmt.Errorf("branch name must not contain '@{'")
	}
	if strings.Contains(branch, "//") {
		return fmt.Errorf("branch name must not contain consecutive slashes")
	}
	if strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".") {
		return fmt.Errorf("branch name has an invalid suffix")
	}
	for _, component := range strings.Split(branch, "/") {
		if component == "" {
			return fmt.Errorf("branch name contains an empty path component")
		}
		if strings.HasPrefix(component, ".") {
			return fmt.Errorf("branch name component must not start with '.'")
		}
		if strings.HasSuffix(component, ".lock") {
			return fmt.Errorf("branch name component must not end with '.lock'")
		}
	}
	return nil
}

// gitArgs prefixes the hardening flags shared by every invocation: no
// interactive credential prompt (would hang), an https-only transport
// allowlist, and hooks and fsmonitor disabled so tenant-controlled repository
// config cannot expand a git action into running a program it names.
// Command-line config outranks every config file the tenant can write.
func gitArgs(extra ...string) []string {
	base := []string{
		"env", "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=true", "GIT_ALLOW_PROTOCOL=https",
		"git",
		"-c", "protocol.allow=never",
		"-c", "protocol.ext.allow=never",
		"-c", "protocol.file.allow=never",
		"-c", "protocol.ssh.allow=never",
		"-c", "protocol.https.allow=always",
		"-c", "protocol.git.allow=never",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=",
	}
	return append(base, extra...)
}

func gitSpec(timeout time.Duration) tenantcmd.Spec {
	return tenantcmd.Spec{Timeout: timeout, StdoutLimit: gitOutputLimit, StderrLimit: gitOutputLimit}
}

func sudoGit(ctx context.Context, timeout time.Duration, tenant tenantcmd.Tenant, gitSubArgs ...string) (string, string, error) {
	args := gitArgs(gitSubArgs...)
	return tenantcmd.RunAsTenant(ctx, tenant, gitSpec(timeout), args[0], args[1:]...)
}

// Create clones CloneURL into RepoAbs, or initialises an empty repo when
// CloneURL is empty. It refuses to overwrite an existing repository.
func (m *GitManager) Create(ctx context.Context, req CreateRequest) (GitRepoStatus, error) {
	if err := ValidateCloneURL(req.CloneURL); err != nil {
		return GitRepoStatus{}, err
	}
	if err := ValidateBranch(req.Branch); err != nil {
		return GitRepoStatus{}, err
	}
	if isGitRepo(req.RepoAbs) {
		return GitRepoStatus{}, fmt.Errorf("a git repository already exists at this path")
	}

	if strings.TrimSpace(req.CloneURL) == "" {
		sub := []string{"init", "-q"}
		if req.Branch != "" {
			sub = append(sub, "--initial-branch="+req.Branch)
		}
		sub = append(sub, req.RepoAbs)
		if _, stderr, err := sudoGit(ctx, gitQuickTimeout, req.Tenant, sub...); err != nil {
			return GitRepoStatus{}, fmt.Errorf("git init: %w (%s)", err, tenantcmd.ExitOutput(stderr))
		}
	} else {
		sub := []string{"clone"}
		if req.Branch != "" {
			sub = append(sub, "--branch", req.Branch)
		}
		sub = append(sub, "--", req.CloneURL, req.RepoAbs)
		if _, stderr, err := sudoGit(ctx, gitCloneTimeout, req.Tenant, sub...); err != nil {
			return GitRepoStatus{}, fmt.Errorf("git clone: %w (%s)", err, tenantcmd.ExitOutput(stderr))
		}
	}
	return m.Status(ctx, req.Tenant, req.RepoAbs), nil
}

// Pull fast-forwards the repository to its tracked upstream branch.
func (m *GitManager) Pull(ctx context.Context, tenant tenantcmd.Tenant, repoAbs string) (GitRepoStatus, error) {
	if !isGitRepo(repoAbs) {
		return GitRepoStatus{}, fmt.Errorf("not a git repository")
	}
	if err := m.validateOriginRemote(ctx, tenant, repoAbs); err != nil {
		return GitRepoStatus{}, err
	}
	if _, stderr, err := sudoGit(ctx, gitCloneTimeout, tenant, "-C", repoAbs, "pull", "--ff-only"); err != nil {
		return GitRepoStatus{}, fmt.Errorf("git pull: %w (%s)", err, tenantcmd.ExitOutput(stderr))
	}
	return m.Status(ctx, tenant, repoAbs), nil
}

// Deploy checks the working tree out into deployAbs without touching the
// repository's own working tree. branch is optional (defaults to HEAD).
func (m *GitManager) Deploy(ctx context.Context, tenant tenantcmd.Tenant, repoAbs, deployAbs, branch string) (GitRepoStatus, error) {
	if err := ValidateBranch(branch); err != nil {
		return GitRepoStatus{}, err
	}
	if !isGitRepo(repoAbs) {
		return GitRepoStatus{}, fmt.Errorf("not a git repository")
	}
	if _, stderr, err := sudoGit(ctx, gitQuickTimeout, tenant, "-C", repoAbs, "rev-parse", "--git-dir"); err != nil {
		return GitRepoStatus{}, fmt.Errorf("resolve git dir: %w (%s)", err, tenantcmd.ExitOutput(stderr))
	}
	// mkdir -p the deploy target as the tenant so ownership is correct.
	if _, stderr, err := tenantcmd.RunAsTenant(ctx, tenant, gitSpec(gitQuickTimeout), "mkdir", "-p", deployAbs); err != nil {
		return GitRepoStatus{}, fmt.Errorf("create deploy path: %w (%s)", err, tenantcmd.ExitOutput(stderr))
	}
	sub := []string{
		"--git-dir=" + filepath.Join(repoAbs, ".git"),
		"--work-tree=" + deployAbs,
		"checkout", "-f",
	}
	if branch != "" {
		sub = append(sub, branch)
	}
	if _, stderr, err := sudoGit(ctx, gitQuickTimeout, tenant, sub...); err != nil {
		return GitRepoStatus{}, fmt.Errorf("git deploy checkout: %w (%s)", err, tenantcmd.ExitOutput(stderr))
	}
	return m.Status(ctx, tenant, repoAbs), nil
}

// Delete removes the repository directory through an os.Root anchored at the
// tenant home, so the final removal cannot escape even if path components race.
func (m *GitManager) Delete(homeAbs, repoAbs string) error {
	if !isGitRepo(repoAbs) {
		return fmt.Errorf("not a git repository")
	}
	homeAbs = filepath.Clean(homeAbs)
	repoAbs = filepath.Clean(repoAbs)
	rel, err := filepath.Rel(homeAbs, repoAbs)
	if err != nil {
		return fmt.Errorf("resolve repository under tenant home: %w", err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("repository path escapes tenant home")
	}
	root, err := os.OpenRoot(homeAbs)
	if err != nil {
		return fmt.Errorf("open tenant home: %w", err)
	}
	defer func() { _ = root.Close() }()
	if err := root.RemoveAll(rel); err != nil {
		return fmt.Errorf("remove repository: %w", err)
	}
	return nil
}

// Status reads the current branch, last commit, and origin URL. A
// missing or non-repo path returns Exists=false with no error so the
// panel can show "not provisioned" rather than a hard failure.
func (m *GitManager) Status(ctx context.Context, tenant tenantcmd.Tenant, repoAbs string) GitRepoStatus {
	st := GitRepoStatus{RepoPath: repoAbs}
	if !isGitRepo(repoAbs) {
		return st
	}
	st.Exists = true
	if out, _, err := sudoGit(ctx, gitQuickTimeout, tenant, "-C", repoAbs, "rev-parse", "--abbrev-ref", "HEAD"); err == nil {
		st.CurrentBranch = strings.TrimSpace(out)
	}
	if out, _, err := sudoGit(ctx, gitQuickTimeout, tenant, "-C", repoAbs, "config", "--get", "remote.origin.url"); err == nil {
		st.CloneURL = statusCloneURL(out)
	}
	if out, _, err := sudoGit(ctx, gitQuickTimeout, tenant, "-C", repoAbs, "log", "-1", "--format=%h%x1f%s%x1f%cI"); err == nil {
		parts := strings.SplitN(strings.TrimSpace(out), "\x1f", 3)
		if len(parts) == 3 {
			st.LastCommit, st.LastCommitMessage, st.LastCommitAt = parts[0], parts[1], parts[2]
		}
	}
	return st
}

// isGitRepo reports whether dir contains a .git directory or file
// (the latter for worktrees/submodules).
func isGitRepo(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		return true
	}
	return false
}

func (m *GitManager) validateOriginRemote(ctx context.Context, tenant tenantcmd.Tenant, repoAbs string) error {
	// `git config --get-all` exits non-zero when the key is unset; a repo
	// with no origin remote is the local-init case, nothing to validate.
	out, stderr, err := sudoGit(ctx, gitQuickTimeout, tenant, "-C", repoAbs, "config", "--get-all", "remote.origin.url")
	if err != nil {
		if isUnsetGitConfig(out, stderr, err) {
			return nil
		}
		if details := tenantcmd.ExitOutput(stderr); details != "" {
			return fmt.Errorf("read origin remote url: %w (%s)", err, details)
		}
		return fmt.Errorf("read origin remote url: %w", err)
	}
	return validateOriginRemoteConfig(out)
}

func gitConfigValue(out string) string {
	return strings.TrimSuffix(out, "\n")
}

func statusCloneURL(out string) string {
	remote := gitConfigValue(out)
	if remote == "" {
		return ""
	}
	if err := ValidateCloneURL(remote); err != nil {
		return ""
	}
	return remote
}

func validateOriginRemoteConfig(out string) error {
	values := gitConfigValues(out)
	if len(values) == 0 {
		return fmt.Errorf("origin remote url is empty")
	}
	for _, remote := range values {
		if remote == "" {
			return fmt.Errorf("origin remote url is empty")
		}
		if err := ValidateCloneURL(remote); err != nil {
			return fmt.Errorf("origin remote url is not allowed: %w", err)
		}
	}
	return nil
}

func gitConfigValues(out string) []string {
	out = strings.TrimSuffix(out, "\n")
	if out == "" {
		return []string{""}
	}
	return strings.Split(out, "\n")
}

func isUnsetGitConfig(stdout, stderr string, err error) bool {
	if err == nil || strings.TrimSpace(stdout) != "" || strings.TrimSpace(stderr) != "" {
		return false
	}
	// Only a plain exit status means an absent key. A joined cleanup
	// failure or cancellation wrapper must not authorize the next command.
	exitErr, ok := err.(*exec.ExitError)
	return ok && exitErr.ExitCode() == 1
}

func hasASCIIControl(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
