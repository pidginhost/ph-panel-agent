package cpanelarchive

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failedReader struct{ err error }

func (r failedReader) Read([]byte) (int, error) { return 0, r.err }

func TestWriteDocrootFilePreservesDestinationOnFailure(t *testing.T) {
	readErr := errors.New("archive read failed")
	for _, tc := range []struct {
		name      string
		reader    io.Reader
		wantError error
	}{
		{"read error", io.MultiReader(strings.NewReader("partial"), failedReader{readErr}), readErr},
		{"short file body", strings.NewReader("partial"), io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, root.Close()) })
			require.NoError(t, root.WriteFile("index.php", []byte("original"), 0o600))
			err = writeDocrootFile(root, "index.php", tc.reader, 20, 0o400)
			require.ErrorIs(t, err, tc.wantError)
			body, err := root.ReadFile("index.php")
			require.NoError(t, err)
			assert.Equal(t, "original", string(body))
			dir, err := root.Open(".")
			require.NoError(t, err)
			defer dir.Close()
			names, err := dir.Readdirnames(-1)
			require.NoError(t, err)
			assert.Equal(t, []string{"index.php"}, names, "failed writes must remove their temporary files")
		})
	}
}
