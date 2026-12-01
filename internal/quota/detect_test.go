package quota

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mountLine renders one /proc/self/mountinfo record.
func mountLine(mount, opts, fstype, source string) string {
	return fmt.Sprintf("36 35 0:1 / %s %s - %s %s rw", mount, opts, fstype, source)
}

// writeMountinfo writes the given mountinfo lines to a temp file and
// returns its path.
func writeMountinfo(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mountinfo")
	body := ""
	for _, l := range lines {
		body += l + "\n"
	}
	require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
	return p
}

func TestDetectFilesystem_ZFS(t *testing.T) {
	mi := writeMountinfo(t,
		mountLine("/", "rw", "ext4", "/dev/sda1"),
		mountLine("/home", "rw", "zfs", "tank/home"),
	)
	info, err := detectFilesystem(mi, "/home/alice")
	require.NoError(t, err)
	assert.Equal(t, KindZFS, info.Kind)
	assert.Equal(t, "zfs", info.FSType)
	assert.Equal(t, "/home", info.Mount)
	assert.Equal(t, "tank/home", info.Source)
}

func TestDetectFilesystem_Ext4IsVFS(t *testing.T) {
	mi := writeMountinfo(t, mountLine("/home", "rw,usrquota", "ext4", "/dev/sda1"))
	info, err := detectFilesystem(mi, "/home/bob")
	require.NoError(t, err)
	assert.Equal(t, KindVFS, info.Kind)
	assert.Equal(t, "ext4", info.FSType)
}

func TestDetectFilesystem_LongestPrefixWins(t *testing.T) {
	mi := writeMountinfo(t,
		mountLine("/", "rw", "ext4", "/dev/sda1"),
		mountLine("/home", "rw", "zfs", "tank/home"),
	)
	// /home/alice is covered by both / and /home; the longer mount wins.
	info, err := detectFilesystem(mi, "/home/alice/public_html")
	require.NoError(t, err)
	assert.Equal(t, KindZFS, info.Kind)

	// A path outside /home falls back to the root mount.
	rootInfo, err := detectFilesystem(mi, "/var/log")
	require.NoError(t, err)
	assert.Equal(t, KindVFS, rootInfo.Kind)
	assert.Equal(t, "/", rootInfo.Mount)
}

func TestDetectFilesystem_ComponentAware(t *testing.T) {
	mi := writeMountinfo(t,
		mountLine("/", "rw", "ext4", "/dev/sda1"),
		mountLine("/home", "rw", "zfs", "tank/home"),
	)
	// /home2 must not be captured by the /home mount.
	info, err := detectFilesystem(mi, "/home2/x")
	require.NoError(t, err)
	assert.Equal(t, "/", info.Mount)
	assert.Equal(t, KindVFS, info.Kind)
}

func TestDetectFilesystem_NoCoveringMount(t *testing.T) {
	mi := writeMountinfo(t, mountLine("/data", "rw", "ext4", "/dev/sdb1"))
	_, err := detectFilesystem(mi, "/home/alice")
	require.Error(t, err)
}

func TestDetectFilesystem_ReadError(t *testing.T) {
	_, err := detectFilesystem(filepath.Join(t.TempDir(), "missing"), "/home")
	require.Error(t, err)
}
