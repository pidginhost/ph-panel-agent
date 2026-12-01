package logs_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/logs"
)

func TestTailFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	content := strings.Join([]string{"line1", "line2", "line3", "line4", "line5"}, "\n") + "\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0644))

	lines, err := logs.TailFileConfined(dir, filepath.Base(path), 3)
	require.NoError(t, err)
	assert.Equal(t, []string{"line3", "line4", "line5"}, lines)
}

func TestTailFileFewerLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	require.NoError(t, os.WriteFile(path, []byte("only\ntwo\n"), 0644))

	lines, err := logs.TailFileConfined(dir, filepath.Base(path), 10)
	require.NoError(t, err)
	assert.Equal(t, []string{"only", "two"}, lines)
}

func TestTailFileEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.log")
	require.NoError(t, os.WriteFile(path, []byte(""), 0644))

	lines, err := logs.TailFileConfined(dir, filepath.Base(path), 5)
	require.NoError(t, err)
	assert.Empty(t, lines)
}

func TestTailFileMissing(t *testing.T) {
	_, err := logs.TailFileConfined(t.TempDir(), "file.log", 5)
	assert.Error(t, err)
}

func TestTailFileZeroLines(t *testing.T) {
	lines, err := logs.TailFileConfined(t.TempDir(), "anything", 0)
	require.NoError(t, err)
	assert.Nil(t, lines)
}

func TestTailFileConfinedBlocksSymlinkEscape(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("openat2 confinement only enforced on linux")
	}

	homeDir := t.TempDir()
	logDir := filepath.Join(homeDir, "logs")
	require.NoError(t, os.MkdirAll(logDir, 0755))

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.log")
	require.NoError(t, os.WriteFile(outsideFile, []byte("secret\n"), 0644))
	require.NoError(t, os.Symlink(outsideFile, filepath.Join(logDir, "escape-access.log")))

	_, err := logs.TailFileConfined(homeDir, filepath.Join("logs", "escape-access.log"), 10)
	assert.Error(t, err)
}
