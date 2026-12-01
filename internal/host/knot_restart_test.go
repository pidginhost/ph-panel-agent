package host

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKnotRestartDoesNotFollowLinks(t *testing.T) {
	for _, hard := range []bool{false, true} {
		name := "symlink"
		link := os.Symlink
		if hard {
			name, link = "hardlink", os.Link
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "operator-file")
			require.NoError(t, os.WriteFile(target, []byte("keep\n"), 0o600))
			marker := knotRestart(filepath.Join(dir, "restart-pending"))
			require.NoError(t, link(target, string(marker)))
			require.NoError(t, marker.mark())
			data, err := os.ReadFile(target)
			require.NoError(t, err)
			assert.Equal(t, "keep\n", string(data))
			needed, err := marker.needed()
			require.NoError(t, err)
			assert.True(t, needed)
			require.NoError(t, marker.complete())
			needed, err = marker.needed()
			require.NoError(t, err)
			assert.False(t, needed)
		})
	}
}
