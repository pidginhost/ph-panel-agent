package files_test

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/files"
)

// fifoBlockBound separates a pass that finished from one stuck in a FIFO
// open, which never returns on its own. It is generous because a -race run
// on a loaded CI runner can take seconds for the whole pass.
const fifoBlockBound = 30 * time.Second

func TestConfinePathValid(t *testing.T) {
	resolved, err := files.ConfinePath("/home/alice", "public_html/index.html")
	require.NoError(t, err)
	assert.Equal(t, "/home/alice/public_html/index.html", resolved)
}

func TestConfinePathRoot(t *testing.T) {
	resolved, err := files.ConfinePath("/home/alice", "")
	require.NoError(t, err)
	assert.Equal(t, "/home/alice", resolved)
}

func TestConfinePathDot(t *testing.T) {
	resolved, err := files.ConfinePath("/home/alice", ".")
	require.NoError(t, err)
	assert.Equal(t, "/home/alice", resolved)
}

func TestConfinePathDotDotBlocked(t *testing.T) {
	_, err := files.ConfinePath("/home/alice", "../bob/secrets")
	assert.Error(t, err)
}

func TestConfinePathAbsoluteBlocked(t *testing.T) {
	_, err := files.ConfinePath("/home/alice", "/etc/passwd")
	assert.Error(t, err)
}

func TestConfinePathMiddleTraversalBlocked(t *testing.T) {
	_, err := files.ConfinePath("/home/alice", "public_html/../../etc/passwd")
	assert.Error(t, err)
}

func TestConfinePathPrefixBugBlocked(t *testing.T) {
	// /home/alice-evil must NOT pass /home/alice check
	_, err := files.ConfinePath("/home/alice", "../alice-evil/file")
	assert.Error(t, err)
}

func TestOpenConfinedValidFile(t *testing.T) {
	dir := t.TempDir()
	// Create a test file
	require.NoError(t, os.WriteFile(filepath.Join(dir, "test.txt"), []byte("hello"), 0644))

	f, err := files.OpenConfined(dir, "test.txt", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()

	data := make([]byte, 100)
	n, _ := f.Read(data)
	assert.Equal(t, "hello", string(data[:n]))
}

func TestOpenConfinedTraversalBlocked(t *testing.T) {
	dir := t.TempDir()
	_, err := files.OpenConfined(dir, "../../../etc/passwd", os.O_RDONLY, 0)
	assert.Error(t, err)
}

func TestOpenConfinedRegularReadsRegularFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "logs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "logs", "app.log"), []byte("hello\n"), 0o644))

	f, info, err := files.OpenConfinedRegular(dir, filepath.Join("logs", "app.log"))
	require.NoError(t, err)
	defer f.Close()
	assert.Equal(t, int64(6), info.Size())
	data, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "hello\n", string(data))
}

func TestOpenConfinedRegularRejectsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "app.log"), 0o600))

	done := make(chan error, 1)
	go func() {
		f, _, err := files.OpenConfinedRegular(dir, "app.log")
		if f != nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, files.ErrNotRegularFile)
	case <-time.After(fifoBlockBound):
		t.Fatal("opening a FIFO blocked the reader")
	}
}

func TestOpenConfinedRegularRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "app.log"), 0o755))

	_, _, err := files.OpenConfinedRegular(dir, "app.log")
	require.ErrorIs(t, err, files.ErrNotRegularFile)
}

func TestOpenConfinedRegularDoesNotFollowFinalSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.log")
	require.NoError(t, os.WriteFile(target, []byte("inside the base\n"), 0o644))
	require.NoError(t, os.Symlink(target, filepath.Join(dir, "app.log")))

	_, _, err := files.OpenConfinedRegular(dir, "app.log")
	require.Error(t, err, "a symlinked log must be refused even when it stays inside the base")
}

func TestOpenConfinedRegularMissingFileIsNotExist(t *testing.T) {
	_, _, err := files.OpenConfinedRegular(t.TempDir(), "missing.log")
	require.ErrorIs(t, err, os.ErrNotExist)
}
