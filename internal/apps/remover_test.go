package apps_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
)

// TestRemoveAppFiles_RemoveRootTrue verifies that when RemoveRoot=true the
// entire docroot directory is deleted.
func TestRemoveAppFiles_RemoveRootTrue(t *testing.T) {
	home := t.TempDir()
	docroot := filepath.Join(home, "myapp")
	require.NoError(t, os.MkdirAll(docroot, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "index.php"), []byte("<?php"), 0644))

	result, err := apps.RemoveAppFiles(apps.RemoveAppFilesRequest{
		HomeDir:      home,
		DocumentRoot: docroot,
		RemoveRoot:   true,
	})
	require.NoError(t, err)
	assert.False(t, result.AlreadyUninstalled)
	assert.NotEmpty(t, result.Message)

	// Docroot directory itself must be gone.
	_, statErr := os.Stat(docroot)
	assert.True(t, os.IsNotExist(statErr), "docroot must be deleted when RemoveRoot=true")
}

// TestRemoveAppFiles_RemoveRootFalse verifies that when RemoveRoot=false the
// docroot directory is kept but its contents are removed.
func TestRemoveAppFiles_RemoveRootFalse(t *testing.T) {
	home := t.TempDir()
	docroot := filepath.Join(home, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "index.html"), []byte("<html>"), 0644))
	require.NoError(t, os.MkdirAll(filepath.Join(docroot, "subdir"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "subdir", "page.php"), []byte("<?php"), 0644))

	result, err := apps.RemoveAppFiles(apps.RemoveAppFilesRequest{
		HomeDir:      home,
		DocumentRoot: docroot,
		RemoveRoot:   false,
	})
	require.NoError(t, err)
	assert.False(t, result.AlreadyUninstalled)
	assert.NotEmpty(t, result.Message)

	// Docroot must still exist.
	_, statErr := os.Stat(docroot)
	require.NoError(t, statErr, "docroot must still exist when RemoveRoot=false")

	// But all entries inside must be gone.
	entries, err := os.ReadDir(docroot)
	require.NoError(t, err)
	assert.Empty(t, entries, "docroot must be empty after RemoveRoot=false removal")
}

// TestRemoveAppFiles_AlreadyGone verifies that a missing docroot is reported as
// already_uninstalled=true without error.
func TestRemoveAppFiles_AlreadyGone(t *testing.T) {
	for _, tc := range []struct {
		name        string
		missingHome bool
		removeRoot  bool
	}{
		{name: "missing docroot, clear contents"},
		{name: "missing docroot, remove root", removeRoot: true},
		{name: "missing home, clear contents", missingHome: true},
		{name: "missing home, remove root", missingHome: true, removeRoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "tenant")
			if !tc.missingHome {
				require.NoError(t, os.Mkdir(home, 0o755))
			}
			docroot := filepath.Join(home, "nonexistent", "app")
			result, err := apps.RemoveAppFiles(apps.RemoveAppFilesRequest{
				HomeDir:      home,
				DocumentRoot: docroot,
				RemoveRoot:   tc.removeRoot,
			})
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.True(t, result.AlreadyUninstalled, "missing docroot must report already_uninstalled=true")
			assert.NotEmpty(t, result.Message)
			assert.NoFileExists(t, docroot)
			assert.NoDirExists(t, docroot)
			if tc.missingHome {
				assert.NoDirExists(t, home, "uninstall must not recreate the home")
			}
		})
	}
}

// TestRemoveAppFiles_RequiresAbsolutePath verifies that a non-absolute
// DocumentRoot is rejected.
func TestRemoveAppFiles_RequiresAbsolutePath(t *testing.T) {
	_, err := apps.RemoveAppFiles(apps.RemoveAppFilesRequest{
		DocumentRoot: "relative/path",
		RemoveRoot:   true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "absolute")
}

// TestRemoveAppFiles_RequiresNonEmpty verifies that an empty DocumentRoot is
// rejected.
func TestRemoveAppFiles_RequiresNonEmpty(t *testing.T) {
	_, err := apps.RemoveAppFiles(apps.RemoveAppFilesRequest{
		DocumentRoot: "",
		RemoveRoot:   false,
	})
	require.Error(t, err)
}
