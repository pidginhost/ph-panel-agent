//go:build linux

package files

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
)

// A root agent's mailbox import must write as the mailbox owner, never as
// root: root's CAP_SYS_RESOURCE ignores a VFS disk quota. The worker writes
// owner-owned files into the Maildir it was handed, cannot write where the
// owner cannot, and applies the limits it was sent.
func TestWorkerClientImportMaildirWritesAsTheOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the privilege drop needs a root test runner")
	}
	const uid, gid = 65534, 65534
	t.Setenv("PHPANEL_FILE_WORKER_TEST", "1")
	base, err := os.MkdirTemp("", "phpanel-maildir-worker-*")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(base)) })
	require.NoError(t, os.Chmod(base, 0o755))
	executable, err := os.Executable()
	require.NoError(t, err)
	body, err := os.ReadFile(executable)
	require.NoError(t, err)
	worker := &WorkerClient{executable: filepath.Join(base, "worker")}
	require.NoError(t, os.WriteFile(worker.executable, body, 0o755))

	home := filepath.Join(base, "home")
	maildir := filepath.Join(home, "Maildir")
	require.NoError(t, os.MkdirAll(maildir, 0o700))
	require.NoError(t, os.Chown(home, uid, gid))
	require.NoError(t, os.Chown(maildir, uid, gid))
	// A root-owned directory the owner cannot write: a root writer would.
	require.NoError(t, os.Mkdir(filepath.Join(maildir, "blocked"), 0o755))

	archive := func(name, body string) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(body))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		require.NoError(t, gz.Close())
		return buf.Bytes()
	}
	run := func(data []byte, limits mail.ArchiveLimits) error {
		dir, err := os.Open(maildir)
		require.NoError(t, err)
		defer dir.Close() //nolint:errcheck
		return worker.ImportMaildir(t.Context(), dir, home, uid, gid, bytes.NewReader(data), limits)
	}

	require.NoError(t, run(archive("cur/1.eml", "Subject: hi\n"), mail.DefaultArchiveLimits))
	info, err := os.Stat(filepath.Join(maildir, "cur", "1.eml"))
	require.NoError(t, err)
	stat := info.Sys().(*syscall.Stat_t)
	assert.Equal(t, uint32(uid), stat.Uid)
	assert.Equal(t, uint32(gid), stat.Gid)

	err = run(archive("blocked/2.eml", "x"), mail.DefaultArchiveLimits)
	require.Error(t, err, "the worker must not write where the owner cannot")
	assert.NoFileExists(t, filepath.Join(maildir, "blocked", "2.eml"))

	err = run(archive("cur/3.eml", "0123456789"), mail.ArchiveLimits{MaxBytes: 9, MaxEntries: 10})
	require.ErrorContains(t, err, "expands past 9 bytes")
	assert.NoFileExists(t, filepath.Join(maildir, "cur", "3.eml"))
}
