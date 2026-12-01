package apps

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

type cancelOnRead struct {
	reader io.Reader
	cancel context.CancelFunc
}

func (r cancelOnRead) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.cancel()
	return n, err
}

func TestArchiveCopyCancellationPreservesDestination(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(map[bool]string{false: "new file", true: "existing file"}[existing], func(t *testing.T) {
			path := t.TempDir()
			if existing {
				require.NoError(t, os.WriteFile(filepath.Join(path, "index.php"), []byte("keep"), 0o600))
			}
			dest, err := tenantfs.OpenRoot(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, dest.Close()) }()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := archiveContextReader{ctx: ctx, reader: cancelOnRead{
				reader: strings.NewReader(strings.Repeat("x", 128*1024)), cancel: cancel,
			}}
			err = writeArchiveFile(dest, "index.php", r, owner{})
			require.ErrorIs(t, err, context.Canceled)
			names, err := dest.ReadDirNames()
			require.NoError(t, err)
			if existing {
				assert.Equal(t, []string{"index.php"}, names, "partial temporary file must be removed")
				body, err := os.ReadFile(filepath.Join(path, "index.php"))
				require.NoError(t, err)
				assert.Equal(t, "keep", string(body))
			} else {
				assert.Empty(t, names, "neither a partial file nor a temporary file may remain")
			}
		})
	}
}
