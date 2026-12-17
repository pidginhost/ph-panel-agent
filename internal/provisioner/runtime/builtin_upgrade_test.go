package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpgradePreviousPHPDefinition(t *testing.T) {
	current, err := builtinDefinitionsFS.ReadFile("builtin/php.yaml")
	require.NoError(t, err)
	old := string(current)
	for _, version := range []string{"8.3", "8.4", "8.5"} {
		for _, ext := range []string{"imagick", "redis", "igbinary", "soap", "gmp", "sqlite3"} {
			old = strings.ReplaceAll(old, ", php"+version+"-"+ext, "")
		}
	}
	require.True(t, isStaleStockDefinition("php.yaml", []byte(old)))
	for _, kind := range []string{"symlink", "hard link"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(t.TempDir(), "operator.yaml")
			dst := filepath.Join(dir, "php.yaml")
			require.NoError(t, os.WriteFile(target, []byte(old), 0o600))
			if kind == "symlink" {
				require.NoError(t, os.Symlink(target, dst))
			} else {
				require.NoError(t, os.Link(target, dst))
			}
			defs, err := LoadLayered(dir)
			require.NoError(t, err)
			v, err := defs["php"].GetVersion("8.4")
			require.NoError(t, err)
			_, err = EnsureBuiltinDefinitionsOnDisk(dir)
			require.NoError(t, err)
			got, err := os.ReadFile(target)
			require.NoError(t, err)
			assert.True(t, old == string(got), "must not modify the other file")
			info, err := os.Lstat(dst)
			require.NoError(t, err)
			if kind == "symlink" {
				assert.NotZero(t, info.Mode()&os.ModeSymlink)
				assert.NotContains(t, v.Packages["debian"], "php8.4-redis")
			} else {
				assert.Contains(t, v.Packages["debian"], "php8.4-redis")
				body, err := os.ReadFile(dst)
				require.NoError(t, err)
				assert.Equal(t, current, body)
			}
		})
	}
}
