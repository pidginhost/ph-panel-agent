package files_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/files"
)

func TestWriteFileResolvesUncleanPath(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		wantError  bool
	}{
		{"parent after symlink", "link/../data", false},
		{"dot and repeated separator", "./link//../data", false},
		{"trailing slash", "data/", true},
		{"trailing dot", "data/.", true},
		{"parent after regular file", "data/../data", true},
		{"parent after outside link", "outside/../data", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(home, "real", "sub"), 0o755))
			require.NoError(t, os.Symlink("real/sub", filepath.Join(home, "link")))
			require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(home, "outside")))
			for _, name := range []string{"data", "real/data"} {
				require.NoError(t, os.WriteFile(filepath.Join(home, name), []byte("original"), 0o600))
			}

			err := files.WriteFile(home, tc.path, strings.NewReader("replacement"))
			if tc.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			body, err := os.ReadFile(filepath.Join(home, "data"))
			require.NoError(t, err)
			assert.Equal(t, "original", string(body), "lexical cleaning must not redirect the write")
			body, err = os.ReadFile(filepath.Join(home, "real", "data"))
			require.NoError(t, err)
			want := "replacement"
			if tc.wantError {
				want = "original"
			}
			assert.Equal(t, want, string(body))
		})
	}
}
