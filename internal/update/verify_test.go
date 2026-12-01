package update_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/update"
)

func TestVerifySHA256Valid(t *testing.T) {
	dir := t.TempDir()
	content := []byte("test binary content")
	path := filepath.Join(dir, "binary")
	require.NoError(t, os.WriteFile(path, content, 0644))

	h := sha256.Sum256(content)
	expected := hex.EncodeToString(h[:])

	err := update.VerifySHA256(path, expected)
	assert.NoError(t, err)
}

func TestVerifySHA256Invalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "binary")
	require.NoError(t, os.WriteFile(path, []byte("content"), 0644))

	err := update.VerifySHA256(path, "0000000000000000000000000000000000000000000000000000000000000000")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "mismatch")
}

func TestVerifySHA256MissingFile(t *testing.T) {
	err := update.VerifySHA256("/nonexistent", "abc")
	assert.Error(t, err)
}
