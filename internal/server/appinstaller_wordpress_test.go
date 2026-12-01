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

// The WordPress handlers anchor the installer at the tenant home, so a
// docroot the tenant turned into a link is refused instead of followed.
func TestUninstallWordPress_SymlinkedDocrootRefused(t *testing.T) {
	username := "carol"
	homeBase := t.TempDir()
	homeDir := filepath.Join(homeBase, username)
	outside := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(outside, "wp-content"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "wp-config.php"), []byte("<?php"), 0o640))
	require.NoError(t, os.MkdirAll(homeDir, 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(homeDir, "public_html")))

	store := seedDesiredState(t, "t-wp-uninstall", username)
	svc := newAppInstallerService(store, nil, homeBase)

	resp, err := svc.UninstallWordPress(context.Background(), &agentv1.UninstallWordPressRequest{
		TenantId:     "t-wp-uninstall",
		DocumentRoot: "public_html",
		RemoveRoot:   true,
	})
	require.NoError(t, err)
	assert.False(t, resp.Success)
	assert.Contains(t, resp.Message, "symlink")
	for _, rel := range []string{"wp-content", "wp-config.php"} {
		_, err := os.Lstat(filepath.Join(outside, rel))
		assert.NoError(t, err, "%s behind the link must survive", rel)
	}
}

func TestInstallWordPress_AbsoluteDocrootOutsideHomeRefused(t *testing.T) {
	username := "dave"
	homeBase := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(homeBase, username), 0o755))
	outside := t.TempDir()

	store := seedDesiredState(t, "t-wp-install", username)
	svc := newAppInstallerService(store, nil, homeBase)

	resp, err := svc.InstallWordPress(context.Background(), &agentv1.InstallWordPressRequest{
		TenantId:      "t-wp-install",
		Domain:        "example.com",
		DocumentRoot:  outside,
		DbName:        "wp",
		DbUser:        "wp",
		AdminUser:     "admin",
		AdminEmail:    "admin@example.com",
		AdminPassword: "admin-secret",
	})
	require.Error(t, err)
	assert.Nil(t, resp)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// A document root that is lexically inside the home passes the handler's
// resolution, so only the installer's no-follow walk from the tenant home
// can refuse a docroot the tenant turned into a link.
func TestInstallWordPress_SymlinkedDocrootRefused(t *testing.T) {
	username := "frank"
	homeBase := t.TempDir()
	homeDir := filepath.Join(homeBase, username)
	outside := t.TempDir()
	require.NoError(t, os.MkdirAll(homeDir, 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(homeDir, "public_html")))

	store := seedDesiredState(t, "t-wp-link", username)
	svc := newAppInstallerService(store, nil, homeBase)

	resp, err := svc.InstallWordPress(context.Background(), &agentv1.InstallWordPressRequest{
		TenantId:      "t-wp-link",
		Domain:        "example.com",
		DocumentRoot:  "public_html",
		DbName:        "wp",
		DbUser:        "wp",
		AdminUser:     "admin",
		AdminEmail:    "admin@example.com",
		AdminPassword: "admin-secret",
	})
	require.NoError(t, err)
	assert.False(t, resp.Success)
	assert.Contains(t, resp.Message, "symlink")
	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Empty(t, entries)
}
