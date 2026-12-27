package sitefs

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The customer can swap a folder for a pipe after it was looked at. Opening one
// waits for a writer that never comes.
func TestSwappedPipeHoldsNothing(t *testing.T) {
	for name, open := range map[string]func(dir *os.Root, name string) error{
		"sync": syncDirectory,
		"visit": func(dir *os.Root, name string) error {
			return visitFolder(dir, name, 9, func(fs.DirEntry) error { return nil })
		},
		"count": func(dir *os.Root, name string) error { return new(tally).walk(dir, name) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			pipe := filepath.Join(dir, "pipe")
			require.NoError(t, syscall.Mkfifo(pipe, 0o644))
			root := openHome(t, dir)
			ended := make(chan error, 1)
			go func() { ended <- open(root, "pipe") }()
			select {
			case err := <-ended:
				require.Error(t, err)
			case <-time.After(5 * time.Second):
				assert.Fail(t, "held by the pipe")
				f, err := os.OpenFile(pipe, os.O_WRONLY, 0) // lets it go
				require.NoError(t, err)
				require.Error(t, <-ended)
				require.NoError(t, f.Close())
			}
		})
	}
}
