package server

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func TestResolveWithinHome(t *testing.T) {
	home := "/home/alice"

	ok := []struct{ rel, want string }{
		{"repositories/site", "/home/alice/repositories/site"},
		{"public_html", "/home/alice/public_html"},
		{"a/b/c", "/home/alice/a/b/c"},
		{"./repo", "/home/alice/repo"},
	}
	for _, tc := range ok {
		got, err := resolveWithinHome(home, tc.rel)
		require.NoError(t, err, tc.rel)
		assert.Equal(t, tc.want, got, tc.rel)
	}

	bad := []string{
		"",                       // empty
		"/etc/passwd",            // absolute
		"../bob/secret",          // escapes via ..
		"../../etc",              // escapes
		"repositories/../../etc", // cleans to escape
		".",                      // resolves to home itself
		"..",                     // parent of home
	}
	for _, rel := range bad {
		_, err := resolveWithinHome(home, rel)
		assert.Error(t, err, rel)
	}
}

func TestResolveWithinHomeRejectsHomeItself(t *testing.T) {
	home := "/home/alice"
	_, err := resolveWithinHome(home, "repositories/..")
	require.Error(t, err, "a path that resolves to the home root must be rejected")
}

func TestResolveWithinHomeRejectsUnsafePathBytes(t *testing.T) {
	home := "/home/alice"
	for _, rel := range []string{" repo", "repo ", "repo\x00name"} {
		_, err := resolveWithinHome(home, rel)
		assert.Error(t, err, rel)
	}
}

func TestResolveWithinHomeRejectsSymlinkComponents(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires Unix-like path semantics")
	}

	root := t.TempDir()
	home := filepath.Join(root, "home", "alice")
	outside := filepath.Join(root, "outside")
	require.NoError(t, os.MkdirAll(home, 0o755))
	require.NoError(t, os.MkdirAll(outside, 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "link")))

	_, err := resolveWithinHome(home, "link/repo")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must not traverse symlink")
}

func TestTenantHomeRejectsInvalidDesiredUsername(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "tenant-1", Username: "../alice"}},
	}))

	svc := newGitService(store, nil, "/home")
	_, _, err = svc.tenantHome(context.Background(), "tenant-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid username")
}

// Git keeps the bytes a customer committed, in whatever encoding.
func TestGitInfoProtoCanBeSentWhenNotUTF8(t *testing.T) {
	info := gitInfoProto("repo", apps.GitRepoStatus{
		CloneURL: "https://example.com/\xe9.git", CurrentBranch: "caf\xe9", LastCommit: "abc1234",
		LastCommitMessage: "caf\xe9 menu", LastCommitAt: "2026-12-25T10:00:00Z", Exists: true,
	})
	_, err := proto.Marshal(info)
	require.NoError(t, err)
	assert.Equal(t, "caf\uFFFD menu", info.LastCommitMessage)
}
