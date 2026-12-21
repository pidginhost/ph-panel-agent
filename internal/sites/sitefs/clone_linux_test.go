package sitefs

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIncrementalFilesystemClone(t *testing.T) {
	dir := t.TempDir()
	src, err := os.CreateTemp(dir, "source")
	require.NoError(t, err)
	defer func() { require.NoError(t, src.Close()) }()
	dst, err := os.CreateTemp(dir, "destination")
	require.NoError(t, err)
	defer func() { require.NoError(t, dst.Close()) }()
	original := make([]byte, 8192)
	original[0] = 'A'
	_, err = src.Write(original)
	require.NoError(t, err)
	if !tryCloneRange(dst, src, int64(len(original))) {
		t.Skip("reflinks unavailable on this filesystem")
	}
	_, err = dst.WriteAt([]byte("B"), 0)
	require.NoError(t, err)
	b, err := os.ReadFile(src.Name())
	require.NoError(t, err)
	require.Equal(t, original, b)
	b, err = os.ReadFile(dst.Name())
	require.NoError(t, err)
	require.Equal(t, byte('B'), b[0])
}
