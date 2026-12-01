package apps

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateCloneURL(t *testing.T) {
	valid := []string{
		"",                           // empty = git init
		"https://github.com/o/r.git", // https
		"HTTPS://github.com/o/r.git", // scheme is case-insensitive
		"https://gitlab.com/g/p",     // https no .git
	}
	for _, u := range valid {
		assert.NoError(t, ValidateCloneURL(u), u)
	}
	invalid := []string{
		"ssh://git@github.com/o/r.git",    // ssh needs keys, not allowed v1
		"git://example.com/repo.git",      // plaintext and unauthenticated
		"git@github.com:o/r.git",          // scp-like
		"file:///etc/passwd",              // local file
		"ext::sh -c 'id'",                 // ext transport = RCE
		"https://x.com/r; rm -rf /",       // shell metachar
		"https://x.com/r\nrm",             // newline
		"http://x.com/r",                  // http not allowed (downgrade)
		"https://",                        // no host
		"https://:443/r.git",              // empty host with port
		"https://user@github.com/o/r.git", // embedded credentials would leak through git config/errors
		"https://token:secret@github.com/o/r.git",
		" https://github.com/o/r.git",    // leading whitespace must not be trimmed into a valid URL
		"https://github.com/o/r.git ",    // trailing whitespace must not be trimmed into a valid URL
		"https://github.com/o/r.git\x00", // NUL cannot reach exec.Command
		"https://[::1]/repo.git",         // rejects :: to keep git ext syntax unambiguous
		"not a url at all",               // no scheme
	}
	for _, u := range invalid {
		assert.Error(t, ValidateCloneURL(u), u)
	}
}

func TestValidateBranch(t *testing.T) {
	for _, b := range []string{"", "main", "release/1.2", "feature-x", "v1.0.0"} {
		assert.NoError(t, ValidateBranch(b), b)
	}
	for _, b := range []string{
		"-x",
		"--upload-pack=evil",
		" main",
		"main ",
		"a b",
		"a~b",
		"a^b",
		"a:b",
		"a..b",
		"a?b",
		"a*b",
		"a[b",
		"a\\b",
		"@",
		"a@{b",
		"a//b",
		"a/",
		"a.",
		".a",
		"a/.b",
		"a.lock",
		"a/b.lock",
		"a\x00b",
		"a\x1fb",
	} {
		assert.Error(t, ValidateBranch(b), b)
	}
}

func TestGitArgsHardenProtocolsAndHooks(t *testing.T) {
	args := gitArgs("clone", "--", "https://example.com/repo.git", "/home/alice/repo")
	assert.Contains(t, args, "protocol.allow=never")
	assert.Contains(t, args, "protocol.ext.allow=never")
	assert.Contains(t, args, "protocol.file.allow=never")
	assert.Contains(t, args, "protocol.ssh.allow=never")
	assert.Contains(t, args, "protocol.https.allow=always")
	assert.Contains(t, args, "protocol.git.allow=never")
	assert.NotContains(t, args, "protocol.git.allow=always")
	assert.Contains(t, args, "core.hooksPath=/dev/null")
	// A tenant repository's core.fsmonitor names a program git would run.
	assert.Contains(t, args, "core.fsmonitor=")
	// The environment allowlist also binds transports git starts itself.
	assert.Contains(t, args, "GIT_ALLOW_PROTOCOL=https")
}

func TestGitConfigValuePreservesURLWhitespace(t *testing.T) {
	assert.Equal(t, "https://example.com/repo.git", gitConfigValue("https://example.com/repo.git\n"))
	assert.Equal(t, " https://example.com/repo.git", gitConfigValue(" https://example.com/repo.git\n"))
	assert.Equal(t, "https://example.com/repo.git ", gitConfigValue("https://example.com/repo.git \n"))
}

func TestValidateOriginRemoteConfigChecksEveryURL(t *testing.T) {
	require.NoError(t, validateOriginRemoteConfig("https://one.example/repo.git\nhttps://two.example/repo.git\n"))
	require.Error(t, validateOriginRemoteConfig("https://one.example/repo.git\next::sh -c id\n"))
	require.Error(t, validateOriginRemoteConfig("https://one.example/repo.git\nhttps://token:secret@example.com/repo.git\n"))
	require.Error(t, validateOriginRemoteConfig("\n"))
	require.Error(t, validateOriginRemoteConfig("https://one.example/repo.git\n\n"))
	require.Error(t, validateOriginRemoteConfig("https://one.example/repo.git\r\n"))
}

func TestStatusCloneURLOnlyReturnsValidatedURLs(t *testing.T) {
	assert.Equal(t, "https://example.com/repo.git", statusCloneURL("https://example.com/repo.git\n"))
	assert.Equal(t, "", statusCloneURL("https://token:secret@example.com/repo.git\n"))
	assert.Equal(t, "", statusCloneURL("ext::sh -c id\n"))
	assert.Equal(t, "", statusCloneURL(" https://example.com/repo.git\n"))
	assert.Equal(t, "", statusCloneURL("https://example.com/repo.git\r\n"))
}

func TestIsUnsetGitConfigOnlyAcceptsMissingKeyExit(t *testing.T) {
	exitOne := commandExitError(t, "exit 1")
	assert.True(t, isUnsetGitConfig("", "", exitOne))
	assert.False(t, isUnsetGitConfig("https://example.com/repo.git\n", "", exitOne))
	assert.False(t, isUnsetGitConfig("", "fatal: bad config\n", exitOne))

	assert.False(t, isUnsetGitConfig("", "", commandExitError(t, "exit 2")))
	assert.False(t, isUnsetGitConfig("", "", errors.New("output limit exceeded")))
	assert.False(t, isUnsetGitConfig("", "", errors.Join(exitOne, errors.New("command cgroup cleanup failed"))))
	assert.False(t, isUnsetGitConfig("", "", fmt.Errorf("sudo canceled: %w", exitOne)))
	assert.False(t, isUnsetGitConfig("", "", nil))
}

func commandExitError(t *testing.T, script string) error {
	t.Helper()
	err := exec.Command("sh", "-c", script).Run()
	require.Error(t, err)
	return err
}

func TestIsGitRepo(t *testing.T) {
	dir := t.TempDir()
	assert.False(t, isGitRepo(dir), "empty dir is not a repo")
	assert.False(t, isGitRepo(""), "empty path is not a repo")
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".git"), 0o755))
	assert.True(t, isGitRepo(dir), "dir with .git is a repo")
}

func TestDeleteRemovesRepositoryWithinHome(t *testing.T) {
	home := t.TempDir()
	repo := filepath.Join(home, "repositories", "site")
	require.NoError(t, os.MkdirAll(filepath.Join(repo, ".git"), 0o755))

	err := NewGitManager().Delete(home, repo)
	require.NoError(t, err)
	require.NoDirExists(t, repo)
}

func TestDeleteRejectsRepositoryOutsideHome(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	repo := filepath.Join(outside, "repo")
	require.NoError(t, os.MkdirAll(filepath.Join(repo, ".git"), 0o755))

	err := NewGitManager().Delete(home, repo)
	require.Error(t, err)
	require.DirExists(t, repo)
}

func TestDeleteRemovesSymlinkInsteadOfTarget(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "repo")
	require.NoError(t, os.MkdirAll(filepath.Join(target, ".git"), 0o755))
	link := filepath.Join(home, "repo-link")
	require.NoError(t, os.Symlink(target, link))

	err := NewGitManager().Delete(home, link)
	require.NoError(t, err)
	require.NoFileExists(t, link)
	require.DirExists(t, target)
}
