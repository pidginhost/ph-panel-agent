package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// TestUninstallApp_RemoveRootTrue verifies that when remove_root=true the
// docroot directory itself is deleted.
func TestUninstallApp_RemoveRootTrue(t *testing.T) {
	username := "alice"
	homeBase := t.TempDir()
	homeDir := filepath.Join(homeBase, username)
	docroot := filepath.Join(homeDir, "blog")
	require.NoError(t, os.MkdirAll(docroot, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "index.php"), []byte("<?php"), 0644))

	store := seedDesiredState(t, "t-uninstall-1", username)
	svc := newAppInstallerService(store, nil, homeBase)

	resp, err := svc.UninstallApp(context.Background(), &agentv1.UninstallAppRequest{
		TenantId:     "t-uninstall-1",
		DocumentRoot: docroot,
		RemoveRoot:   true,
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.True(t, resp.Success, "expected success=true, got message: %s", resp.Message)
	assert.False(t, resp.AlreadyUninstalled)

	// Docroot itself must be gone.
	_, statErr := os.Stat(docroot)
	assert.True(t, os.IsNotExist(statErr), "docroot must be deleted when remove_root=true")
}

// TestUninstallApp_RemoveRootFalse verifies that when remove_root=false the
// docroot directory is kept but its contents are removed.
func TestUninstallApp_RemoveRootFalse(t *testing.T) {
	username := "bob"
	homeBase := t.TempDir()
	homeDir := filepath.Join(homeBase, username)
	docroot := filepath.Join(homeDir, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "app.php"), []byte("<?php"), 0644))
	require.NoError(t, os.MkdirAll(filepath.Join(docroot, "assets"), 0755))

	store := seedDesiredState(t, "t-uninstall-2", username)
	svc := newAppInstallerService(store, nil, homeBase)

	resp, err := svc.UninstallApp(context.Background(), &agentv1.UninstallAppRequest{
		TenantId:     "t-uninstall-2",
		DocumentRoot: docroot,
		RemoveRoot:   false,
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.True(t, resp.Success, "expected success=true, got message: %s", resp.Message)
	assert.False(t, resp.AlreadyUninstalled)

	// Docroot must still exist but be empty.
	entries, err := os.ReadDir(docroot)
	require.NoError(t, err)
	assert.Empty(t, entries, "docroot contents must be removed when remove_root=false")
}

// TestUninstallApp_AlreadyGone verifies that a missing docroot returns
// success=true and already_uninstalled=true without error.
func TestUninstallApp_AlreadyGone(t *testing.T) {
	username := "carol"
	homeBase := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(homeBase, username), 0755))

	store := seedDesiredState(t, "t-uninstall-3", username)
	svc := newAppInstallerService(store, nil, homeBase)

	// Use a docroot that does not exist.
	docroot := filepath.Join(homeBase, username, "nonexistent")

	resp, err := svc.UninstallApp(context.Background(), &agentv1.UninstallAppRequest{
		TenantId:     "t-uninstall-3",
		DocumentRoot: docroot,
		RemoveRoot:   true,
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.True(t, resp.Success)
	assert.True(t, resp.AlreadyUninstalled, "missing docroot must report already_uninstalled=true")
}

func TestUninstallApp_MissingHome(t *testing.T) {
	for _, tc := range []struct {
		name         string
		documentRoot string
		removeRoot   bool
	}{
		{name: "default docroot, clear contents"},
		{name: "default docroot, remove root", removeRoot: true},
		{name: "nested docroot, clear contents", documentRoot: "sites/blog"},
		{name: "nested docroot, remove root", documentRoot: "sites/blog", removeRoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			homeBase := t.TempDir()
			store := seedDesiredState(t, "removed-home", "carol")
			svc := newAppInstallerService(store, nil, homeBase)

			resp, err := svc.UninstallApp(context.Background(), &agentv1.UninstallAppRequest{
				TenantId:     "removed-home",
				DocumentRoot: tc.documentRoot,
				RemoveRoot:   tc.removeRoot,
			})
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.True(t, resp.Success, "uninstall failed: %s", resp.Message)
			assert.True(t, resp.AlreadyUninstalled)
			assert.NoDirExists(t, filepath.Join(homeBase, "carol"))
		})
	}
}

// TestUninstallApp_DocRootEscapeRejected verifies that a document_root
// that escapes the tenant home (after filepath.Clean) is rejected with
// InvalidArgument.
func TestUninstallApp_DocRootEscapeRejected(t *testing.T) {
	username := "dave"
	homeBase := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(homeBase, username), 0755))

	store := seedDesiredState(t, "t-uninstall-4", username)
	svc := newAppInstallerService(store, nil, homeBase)

	// Construct a path that looks absolute but escapes the tenant home.
	badRoot := homeBase + "/" + username + "/../../../etc/evil"

	_, err := svc.UninstallApp(context.Background(), &agentv1.UninstallAppRequest{
		TenantId:     "t-uninstall-4",
		DocumentRoot: badRoot,
		RemoveRoot:   true,
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, err.Error(), "escapes")
}

// TestUninstallApp_UnknownTenant verifies that an unknown tenant_id returns
// NotFound.
func TestUninstallApp_UnknownTenant(t *testing.T) {
	store := seedDesiredState(t, "real-tenant", "alice")
	homeBase := t.TempDir()
	svc := newAppInstallerService(store, nil, homeBase)

	_, err := svc.UninstallApp(context.Background(), &agentv1.UninstallAppRequest{
		TenantId:     "ghost-tenant",
		DocumentRoot: filepath.Join(homeBase, "alice", "public_html"),
		RemoveRoot:   false,
	})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err))
}

// TestUninstallApp_EmptyTenantID verifies that an empty tenant_id returns
// InvalidArgument.
func TestUninstallApp_EmptyTenantID(t *testing.T) {
	store := seedDesiredState(t, "t1", "alice")
	homeBase := t.TempDir()
	svc := newAppInstallerService(store, nil, homeBase)

	_, err := svc.UninstallApp(context.Background(), &agentv1.UninstallAppRequest{
		TenantId:     "",
		DocumentRoot: filepath.Join(homeBase, "alice", "public_html"),
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestUninstallApp_SymlinkedDocrootRefused verifies that a document_root the
// tenant replaced with a symbolic link is refused rather than followed, so
// the uninstall cannot delete whatever the link points at.
func TestUninstallApp_SymlinkedDocrootRefused(t *testing.T) {
	username := "erin"
	homeBase := t.TempDir()
	homeDir := filepath.Join(homeBase, username)
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "keep"), []byte("keep"), 0o644))
	require.NoError(t, os.MkdirAll(homeDir, 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(homeDir, "public_html")))

	store := seedDesiredState(t, "t-uninstall-5", username)
	svc := newAppInstallerService(store, nil, homeBase)

	resp, err := svc.UninstallApp(context.Background(), &agentv1.UninstallAppRequest{
		TenantId:     "t-uninstall-5",
		DocumentRoot: "public_html",
	})
	require.NoError(t, err)
	assert.False(t, resp.Success)
	assert.Contains(t, resp.Message, "symlink")
	_, err = os.Lstat(filepath.Join(outside, "keep"))
	assert.NoError(t, err, "the link target must survive")
}
