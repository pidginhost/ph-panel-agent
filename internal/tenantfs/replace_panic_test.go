package tenantfs

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReplaceFileClosesTemporaryFileOnPanic(t *testing.T) {
	for _, stage := range []string{"write", "chown"} {
		t.Run(stage, func(t *testing.T) {
			home := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(home, "target"), []byte("original"), 0o600))
			dir, err := OpenRoot(home)
			require.NoError(t, err)
			defer func() { require.NoError(t, dir.Close()) }()
			var opened *os.File
			opts := ReplaceOptions{TempPrefix: "upload-", Perm: 0o600}
			if stage == "chown" {
				opts.Chown = func(*os.File) error { panic("callback failed") }
			}
			require.PanicsWithValue(t, "callback failed", func() {
				require.NoError(t, dir.ReplaceFile("target", opts, func(w io.Writer) error {
					opened = w.(*os.File)
					if stage == "write" {
						panic("callback failed")
					}
					_, err := io.WriteString(w, "partial")
					return err
				}))
			})
			require.NotNil(t, opened)
			defer opened.Close()
			_, err = opened.Stat()
			assert.ErrorIs(t, err, os.ErrClosed, "recovery must not leak the unlinked file descriptor")
			body, err := os.ReadFile(filepath.Join(home, "target"))
			require.NoError(t, err)
			assert.Equal(t, "original", string(body))
			names, err := dir.ReadDirNames()
			require.NoError(t, err)
			assert.Equal(t, []string{"target"}, names)
		})
	}
}
