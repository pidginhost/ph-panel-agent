package identity_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/identity"
)

func TestIsBootstrappedPartialState(t *testing.T) {
	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	require.NoError(t, os.MkdirAll(certsDir, 0700))

	// No files
	assert.False(t, identity.IsBootstrapped(certsDir))

	// Only key
	require.NoError(t, os.WriteFile(filepath.Join(certsDir, "agent-key.pem"), []byte("key"), 0600))
	assert.False(t, identity.IsBootstrapped(certsDir))

	// Key + cert (missing CA)
	require.NoError(t, os.WriteFile(filepath.Join(certsDir, "agent-cert.pem"), []byte("cert"), 0644))
	assert.False(t, identity.IsBootstrapped(certsDir))

	// All three
	require.NoError(t, os.WriteFile(filepath.Join(certsDir, "ca-cert.pem"), []byte("ca"), 0644))
	assert.True(t, identity.IsBootstrapped(certsDir))
}

func TestIsBootstrappedRejectsDirectories(t *testing.T) {
	files := []string{"agent-key.pem", "agent-cert.pem", "ca-cert.pem"}
	for _, directory := range files {
		t.Run(directory, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range files {
				path := filepath.Join(dir, name)
				if name == directory {
					require.NoError(t, os.Mkdir(path, 0700))
				} else {
					require.NoError(t, os.WriteFile(path, []byte("file"), 0600))
				}
			}
			assert.False(t, identity.IsBootstrapped(dir))
		})
	}
}
