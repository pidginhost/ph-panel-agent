package provisioner_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func inode(t *testing.T, path string) (ino uint64, uid, gid uint32, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	st := info.Sys().(*syscall.Stat_t)
	return st.Ino, st.Uid, st.Gid, info.Mode()
}

// TestReplaceSystemFileKeepsOwnerAndMode proves an edited host file is
// replaced by rename, never rewritten in place, and keeps the owner and mode
// its package gave it (knot.conf is root:knot 0640 on Debian).
func TestReplaceSystemFileKeepsOwnerAndMode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown to another owner needs root")
	}
	path := filepath.Join(t.TempDir(), "knot.conf")
	require.NoError(t, os.WriteFile(path, []byte("old\n"), 0o640))
	require.NoError(t, os.Chown(path, 0, 4321))
	before, _, _, _ := inode(t, path)

	changed, err := provisioner.ReplaceSystemFile(path, []byte("new\n"), 0o644)
	require.NoError(t, err)
	assert.True(t, changed)
	after, uid, gid, mode := inode(t, path)
	assert.NotEqual(t, before, after, "the file must be replaced by rename so readers never see a partial write")
	assert.Equal(t, uint32(0), uid)
	assert.Equal(t, uint32(4321), gid)
	assert.Equal(t, os.FileMode(0o640), mode.Perm())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "new\n", string(data))

	changed, err = provisioner.ReplaceSystemFile(path, []byte("new\n"), 0o644)
	require.NoError(t, err)
	assert.False(t, changed)
	again, _, _, _ := inode(t, path)
	assert.Equal(t, after, again, "identical content is left alone")
}

func TestReplaceSystemFileCreatesAndFollowsLinks(t *testing.T) {
	dir := t.TempDir()
	created := filepath.Join(dir, "default-knot")
	changed, err := provisioner.ReplaceSystemFile(created, []byte("KNOTD_ARGS=\n"), 0o644)
	require.NoError(t, err)
	assert.True(t, changed)
	_, _, _, mode := inode(t, created)
	assert.Equal(t, os.FileMode(0o644), mode.Perm())

	// An operator link (fstab managed elsewhere) keeps pointing at its target.
	target := filepath.Join(dir, "fstab.real")
	require.NoError(t, os.WriteFile(target, []byte("old\n"), 0o644))
	link := filepath.Join(dir, "fstab")
	require.NoError(t, os.Symlink(target, link))
	_, err = provisioner.ReplaceSystemFile(link, []byte("new\n"), 0o644)
	require.NoError(t, err)
	_, _, _, mode = inode(t, link)
	assert.NotZero(t, mode&os.ModeSymlink, "the link stays a link")
	data, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "new\n", string(data))
}

func TestReplaceSystemFileDanglingLinks(t *testing.T) {
	for _, kind := range []string{"relative", "absolute", "chain", "parent link", "parent traversal"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target")
			link := filepath.Join(dir, "config")
			destination := "target"
			switch kind {
			case "absolute":
				destination = target
			case "chain":
				require.NoError(t, os.Symlink("target", filepath.Join(dir, "middle")))
				destination = "middle"
			case "parent link":
				require.NoError(t, os.Symlink(dir, filepath.Join(dir, "parent")))
				destination = "parent/target"
			case "parent traversal":
				require.NoError(t, os.MkdirAll(filepath.Join(dir, "nested", "child"), 0o700))
				require.NoError(t, os.Symlink("nested/child", filepath.Join(dir, "parent")))
				destination = "parent/../target"
				target = filepath.Join(dir, "nested", "target")
			}
			require.NoError(t, os.Symlink(destination, link))
			before, err := os.Lstat(link)
			require.NoError(t, err)

			changed, err := provisioner.ReplaceSystemFile(link, []byte("new\n"), 0o640)
			require.NoError(t, err)
			assert.True(t, changed)
			after, err := os.Lstat(link)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after), "operator links must retain their identity")
			data, err := os.ReadFile(target)
			require.NoError(t, err)
			assert.Equal(t, "new\n", string(data))
			info, err := os.Stat(target)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())

			changed, err = provisioner.ReplaceSystemFile(link, []byte("new\n"), 0o640)
			require.NoError(t, err)
			assert.False(t, changed)
		})
	}
}

func TestReplaceSystemFileRefusesInvalidTargets(t *testing.T) {
	for _, kind := range []string{"missing parent", "link loop", "directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config")
			switch kind {
			case "missing parent":
				require.NoError(t, os.Symlink("missing/target", path))
			case "link loop":
				require.NoError(t, os.Symlink("config", path))
			case "directory":
				require.NoError(t, os.Mkdir(path, 0o700))
			case "fifo":
				require.NoError(t, unix.Mkfifo(path, 0o600))
			}
			before, err := os.Lstat(path)
			require.NoError(t, err)

			changed, err := provisioner.ReplaceSystemFile(path, []byte("new\n"), 0o644)
			require.Error(t, err)
			assert.False(t, changed)
			after, err := os.Lstat(path)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, entries, 1)
		})
	}
}

func TestReplaceSystemFileKeepsOwnerInSetgidDirectory(t *testing.T) {
	require.Zero(t, os.Geteuid(), "run on the Linux test VM as root")
	for _, owner := range []struct {
		name string
		uid  int
		gid  int
	}{
		{name: "agent owner", uid: os.Geteuid(), gid: os.Getegid()},
		{name: "service owner", uid: 4321, gid: 4322},
	} {
		t.Run(owner.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Chown(dir, os.Geteuid(), os.Getegid()+1))
			require.NoError(t, os.Chmod(dir, 0o750|os.ModeSetgid))
			path := filepath.Join(dir, "config")
			require.NoError(t, os.WriteFile(path, []byte("old\n"), 0o640))
			require.NoError(t, os.Chown(path, owner.uid, owner.gid))

			changed, err := provisioner.ReplaceSystemFile(path, []byte("new\n"), 0o644)
			require.NoError(t, err)
			assert.True(t, changed)
			_, uid, gid, mode := inode(t, path)
			assert.EqualValues(t, owner.uid, uid)
			assert.EqualValues(t, owner.gid, gid)
			assert.Equal(t, os.FileMode(0o640), mode.Perm())
		})
	}
}

func TestReplaceSystemFilePreservesAccessACL(t *testing.T) {
	for _, existingACL := range []bool{false, true} {
		name := "no existing ACL"
		if existingACL {
			name = "existing ACL"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config")
			require.NoError(t, os.WriteFile(path, []byte("old\n"), 0o640))
			require.NoError(t, os.Chmod(path, 0o640))
			acl := systemFileTestACL(4321)
			if existingACL {
				require.NoError(t, unix.Setxattr(path, "system.posix_acl_access", acl, 0))
			}
			// The replacement must not gain readers from a later directory default.
			require.NoError(t, unix.Setxattr(dir, "system.posix_acl_default", systemFileTestACL(5432), 0))

			changed, err := provisioner.ReplaceSystemFile(path, []byte("new\n"), 0o644)
			require.NoError(t, err)
			assert.True(t, changed)
			buf := make([]byte, 4096)
			n, err := unix.Getxattr(path, "system.posix_acl_access", buf)
			if existingACL {
				require.NoError(t, err)
				assert.Equal(t, acl, buf[:n])
			} else {
				assert.ErrorIs(t, err, unix.ENODATA)
			}
			_, _, _, mode := inode(t, path)
			assert.Equal(t, os.FileMode(0o640), mode.Perm())
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "new\n", string(data))
		})
	}
}

func systemFileTestACL(uid uint32) []byte {
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range []struct {
		tag  uint16
		perm uint16
		id   uint32
	}{
		{tag: 1, perm: 6, id: ^uint32(0)},
		{tag: 2, perm: 4, id: uid},
		{tag: 4, perm: 0, id: ^uint32(0)},
		{tag: 16, perm: 4, id: ^uint32(0)},
		{tag: 32, perm: 0, id: ^uint32(0)},
	} {
		acl = binary.LittleEndian.AppendUint16(acl, entry.tag)
		acl = binary.LittleEndian.AppendUint16(acl, entry.perm)
		acl = binary.LittleEndian.AppendUint32(acl, entry.id)
	}
	return acl
}
