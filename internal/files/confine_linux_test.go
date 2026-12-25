package files_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/files"
)

// The kernel gives up on a path with ".." when anything on the server is
// renamed meanwhile, which happens all the time on a busy one.
func TestOpenConfinedSurvivesUnrelatedRenames(t *testing.T) {
	home, other := t.TempDir(), t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "a", "b"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(home, "a", "data"), []byte("x"), 0o600))
	require.NoError(t, os.Symlink("a/b", filepath.Join(home, "link")))
	require.NoError(t, os.WriteFile(filepath.Join(other, "1"), nil, 0o600))
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		from, to := filepath.Join(other, "1"), filepath.Join(other, "2")
		for {
			select {
			case <-stop:
				return
			default:
				_ = os.Rename(from, to)
				from, to = to, from
			}
		}
	}()
	failed := 0
	const opens = 20000
	for range opens {
		f, err := files.OpenConfined(home, "link/../data", os.O_RDONLY, 0)
		if err != nil {
			failed++
			continue
		}
		_ = f.Close()
	}
	close(stop)
	<-done
	assert.Zero(t, failed, "of %d opens", opens)
}
