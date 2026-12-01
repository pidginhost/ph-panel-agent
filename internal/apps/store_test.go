package apps_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
)

func TestStoreSaveLoadList(t *testing.T) {
	s := apps.NewStore(t.TempDir())
	m, _ := apps.ParseManifest(validManifestJSON())
	require.NoError(t, s.Save([]apps.Manifest{m}))
	got, err := s.Load("wordpress")
	require.NoError(t, err)
	assert.Equal(t, "6.7.1", got.Version)
	all, err := s.List()
	require.NoError(t, err)
	assert.Len(t, all, 1)
}

func TestStoreSaveRemovesStale(t *testing.T) {
	s := apps.NewStore(t.TempDir())
	m, _ := apps.ParseManifest(validManifestJSON())
	require.NoError(t, s.Save([]apps.Manifest{m}))
	require.NoError(t, s.Save(nil)) // empty catalog
	_, err := s.Load("wordpress")
	assert.Error(t, err)
}

func TestStoreRejectsUnsafeSlug(t *testing.T) {
	tmpDir := t.TempDir()
	s := apps.NewStore(tmpDir)

	// Test Load rejects path traversal slug
	_, err := s.Load("../../etc/passwd")
	assert.Error(t, err)

	// Test Save rejects path traversal slug
	m, _ := apps.ParseManifest(validManifestJSON())
	m.Slug = "../evil"
	err = s.Save([]apps.Manifest{m})
	assert.Error(t, err)

	// Verify that no file "evil.json" was created in the parent directory
	parentDir := filepath.Dir(tmpDir)
	evilPath := filepath.Join(parentDir, "evil.json")
	_, err = os.Stat(evilPath)
	assert.True(t, os.IsNotExist(err), "evil.json should not exist in parent directory")
}
