//go:build linux

package runtime_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// As the tenant, every way to replace or add a name in the agent's socket
// directory fails, so nginx's backend name keeps reaching the agent's
// listener. Needs root to run the attempts under the tenant's ids.
func TestTenantCannotReplaceItsBackendSocketName(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to act as the tenant")
	}
	fx := provisionRedirectFixture(t)
	before, err := os.Lstat(fx.backend)
	require.NoError(t, err)
	dir := filepath.Dir(fx.backend)

	for name, script := range map[string]string{
		"unlink":  `rm -f "$1"`,
		"symlink": `ln -s /nonexistent "$1.link" && mv -f "$1.link" "$1"`,
		"rename":  `mv -f "$1" "$1.moved"`,
		"plant":   `: > "$2/planted"`,
		"listing": `ls "$2"`,
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", "-c", script, "sh", fx.backend, dir) // #nosec G204 -- fixed test scripts
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
				Uid: uint32(fx.tenant.UID), Gid: uint32(fx.tenant.GID), Groups: []uint32{},
			}}
			out, err := cmd.CombinedOutput()
			require.Error(t, err, "the tenant changed its socket directory: %s", out)
			assert.Contains(t, string(out), "Permission denied")

			after, err := os.Lstat(fx.backend)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after), "the backend name still holds the agent's socket")
		})
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotEqual(t, "planted", e.Name())
		assert.NotEqual(t, filepath.Base(fx.backend)+".moved", e.Name())
		assert.NotEqual(t, filepath.Base(fx.backend)+".link", e.Name())
	}
}
