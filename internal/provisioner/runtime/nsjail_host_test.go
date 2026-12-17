package runtime

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJailRejectsPrivateResolverFiles(t *testing.T) {
	for _, name := range []string{"hosts", "resolv.conf"} {
		t.Run(name, func(t *testing.T) {
			etc := t.TempDir()
			target := filepath.Join(t.TempDir(), "private")
			require.NoError(t, os.WriteFile(target, []byte("private fixture"), 0o600))
			require.NoError(t, os.Symlink(target, filepath.Join(etc, name)))
			files, err := readJailHostFiles(etc)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "private fixture")
			assert.Empty(t, files)
		})
	}
}

func TestJailRejectsResolverFIFO(t *testing.T) {
	etc := t.TempDir()
	path := filepath.Join(etc, "hosts")
	require.NoError(t, syscall.Mkfifo(path, 0o644))
	done := make(chan error, 1)
	go func() {
		_, err := readJailHostFiles(etc)
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		// Release a blocking open before failing the test.
		writer, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		require.NoError(t, err)
		require.NoError(t, writer.Close())
		t.Fatalf("reading resolver files blocked on a FIFO, returned %v after release", <-done)
	}
}
