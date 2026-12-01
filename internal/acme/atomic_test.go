package acme

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAtomicWriteFile_ReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")

	require.NoError(t, atomicWriteFile(path, []byte("first"), 0644))
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "first", string(got))

	// Second write must fully replace, not append, and produce the
	// expected mode.
	require.NoError(t, atomicWriteFile(path, []byte("second"), 0640))
	got, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "second", string(got))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0640), info.Mode().Perm(),
		"chmod must be applied before rename, so the visible file has the requested mode")
}

func TestAtomicWriteFile_NoTempLeftOnFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission semantics differ on windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses dir-mode write checks (CI runs as root)")
	}
	dir := t.TempDir()
	// Make the destination directory read-only so CreateTemp (or
	// rename) fails. The function must not leave a tmp file behind.
	require.NoError(t, os.Chmod(dir, 0500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })

	err := atomicWriteFile(filepath.Join(dir, "out.pem"), []byte("x"), 0600)
	require.Error(t, err, "write into a read-only directory must fail")

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "no tmp files must be left behind on failure")
}
