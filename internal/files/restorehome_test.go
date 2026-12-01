package files

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// A whole-tenant restore replaces everything in the tenant home with a
// snapshot's copy. The home belongs to the tenant, who can swap any entry in
// it for a symlink at any moment, so the copy runs in the file worker dropped
// to the tenant's uid and resolves every write through the home handle: a
// swapped-in link cannot steer a write anywhere the tenant could not write.

type homeEntry struct {
	hdr  tar.Header
	body string
}

func homeArchive(t *testing.T, entries ...homeEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := e.hdr
		if hdr.Typeflag == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		require.NoError(t, tw.WriteHeader(&hdr))
		if e.body != "" {
			_, err := io.WriteString(tw, e.body)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func TestRestoreHomeReplacesTheHomeContents(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.Chmod(home, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(home, "stale.txt"), []byte("old"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "stale", "deep"), 0o700))
	require.NoError(t, os.Symlink("/etc", filepath.Join(home, "stale-link")))

	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	archive := homeArchive(t,
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "public_html/", Mode: 0o711, ModTime: mtime}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "public_html/index.php", Mode: 0o640, ModTime: mtime}, body: "<?php echo 1;"},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeLink, Name: "public_html/same.php", Linkname: "public_html/index.php"}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "current", Linkname: "public_html"}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "bin/tool", Mode: 0o4755}, body: "#!/bin/sh\n"},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeFifo, Name: "run.fifo", Mode: 0o600}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "private/", Mode: 0o500}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "private/secret", Mode: 0o400}, body: "s"},
	)

	require.NoError(t, RestoreHome(home, bytes.NewReader(archive)))

	for _, gone := range []string{"stale.txt", "stale", "stale-link"} {
		_, err := os.Lstat(filepath.Join(home, gone))
		assert.True(t, os.IsNotExist(err), "%s from the live home must be gone", gone)
	}
	body, err := os.ReadFile(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	assert.Equal(t, "<?php echo 1;", string(body))

	info, err := os.Stat(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	assert.True(t, info.ModTime().Equal(mtime))
	same, err := os.Stat(filepath.Join(home, "public_html", "same.php"))
	require.NoError(t, err)
	assert.True(t, os.SameFile(info, same), "a hard link is restored as a link, not a copy")

	dir, err := os.Stat(filepath.Join(home, "public_html"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o711), dir.Mode().Perm(), "directory modes land after their contents")
	assert.True(t, dir.ModTime().Equal(mtime))

	target, err := os.Readlink(filepath.Join(home, "current"))
	require.NoError(t, err)
	assert.Equal(t, "public_html", target, "a symlink is restored as a link")

	tool, err := os.Stat(filepath.Join(home, "bin", "tool"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), tool.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky), "setuid and setgid bits are not restored")

	_, err = os.Lstat(filepath.Join(home, "run.fifo"))
	assert.True(t, os.IsNotExist(err), "special files are not recreated")

	private, err := os.Stat(filepath.Join(home, "private"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o500), private.Mode().Perm(), "a read-only directory still receives its contents")
	require.NoError(t, os.Chmod(filepath.Join(home, "private"), 0o700), "let the test clean up")

	homeInfo, err := os.Stat(home)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o750), homeInfo.Mode().Perm(), "the home directory itself belongs to the provisioner")
}

// swapReader plants a symlink the first time the worker reads the archive,
// which is after the old contents are gone and before the first entry is
// written: the moment a tenant racing the restore would swap one in.
type swapReader struct {
	r      io.Reader
	swap   func()
	swapAt int // the read that triggers the swap; 0 is the first
	reads  int
}

func (s *swapReader) Read(p []byte) (int, error) {
	if s.reads == s.swapAt {
		s.swap()
	}
	s.reads++
	return s.r.Read(p)
}

// TestRestoreHomeRefusesASymlinkSwappedInMidRestore: the old restore ran
// `cp -a` as root into the live home, so a directory the tenant replaced with
// a link to /etc or to another tenant's home mid-copy received root's writes.
func TestRestoreHomeRefusesASymlinkSwappedInMidRestore(t *testing.T) {
	archive := homeArchive(t,
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "public_html/", Mode: 0o755}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "public_html/index.php", Mode: 0o644}, body: "planted"},
	)
	for _, tc := range []struct {
		name   string
		swapAt int
		refuse bool
	}{
		// Planted before the directory is placed: the link is replaced by the
		// restored directory, never followed.
		{"before the directory entry", 0, false},
		// Swapped in after the directory is placed: the write below it must
		// not go through the link.
		{"after the directory entry", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			home := filepath.Join(base, "home")
			outside := filepath.Join(base, "outside")
			require.NoError(t, os.Mkdir(home, 0o750))
			require.NoError(t, os.Mkdir(outside, 0o700))
			in := &swapReader{r: bytes.NewReader(archive), swapAt: tc.swapAt, swap: func() {
				require.NoError(t, os.RemoveAll(filepath.Join(home, "public_html")))
				require.NoError(t, os.Symlink(outside, filepath.Join(home, "public_html")))
			}}

			err := RestoreHome(home, in)
			if tc.refuse {
				require.Error(t, err, "a link swapped in for a restored directory must stop the restore")
			} else {
				require.NoError(t, err)
				info, statErr := os.Lstat(filepath.Join(home, "public_html"))
				require.NoError(t, statErr)
				assert.True(t, info.IsDir(), "the planted link is replaced by the restored directory")
			}
			entries, readErr := os.ReadDir(outside)
			require.NoError(t, readErr)
			assert.Empty(t, entries, "nothing may be written through the swapped-in link")
		})
	}
}

func TestRestoreHomeRefusesEntriesOutsideTheHome(t *testing.T) {
	for _, name := range []string{"../escape", "/abs", "a/../../escape", "", "."} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			home := filepath.Join(base, "home")
			require.NoError(t, os.Mkdir(home, 0o750))
			archive := homeArchive(t, homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644}, body: "x"})
			require.Error(t, RestoreHome(home, bytes.NewReader(archive)))
			_, err := os.Lstat(filepath.Join(base, "escape"))
			assert.True(t, os.IsNotExist(err))
		})
	}
	t.Run("hard link to outside", func(t *testing.T) {
		base := t.TempDir()
		home := filepath.Join(base, "home")
		require.NoError(t, os.Mkdir(home, 0o750))
		archive := homeArchive(t, homeEntry{hdr: tar.Header{Typeflag: tar.TypeLink, Name: "passwd", Linkname: "../../../etc/passwd"}})
		require.Error(t, RestoreHome(home, bytes.NewReader(archive)))
		_, err := os.Lstat(filepath.Join(home, "passwd"))
		assert.True(t, os.IsNotExist(err))
	})
}

// restoreHomeWorker lets a privilege-dropped test worker reach its executable
// and home even when the test runner itself runs as root.
func restoreHomeWorker(t *testing.T) (*WorkerClient, *TenantInfo) {
	t.Helper()
	t.Setenv("PHPANEL_FILE_WORKER_TEST", "1")
	base, err := os.MkdirTemp("", "phpanel-restore-home-test-*")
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
	require.NoError(t, os.Mkdir(home, 0o750))
	tenant := &TenantInfo{HomeDir: home, UID: os.Geteuid(), GID: os.Getegid()}
	if os.Geteuid() == 0 {
		tenant.UID, tenant.GID = 65534, 65534
		require.NoError(t, os.Chown(home, tenant.UID, tenant.GID))
	}
	return worker, tenant
}

func TestWorkerClientRestoreHome(t *testing.T) {
	worker, tenant := restoreHomeWorker(t)
	home := tenant.HomeDir
	archive := homeArchive(t,
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "public_html/", Mode: 0o755}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "public_html/index.php", Mode: 0o644}, body: "ok"},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "www", Linkname: "public_html"}},
	)
	require.NoError(t, worker.RestoreHome(context.Background(), tenant, bytes.NewReader(archive)))

	for _, name := range []string{"public_html", "public_html/index.php", "www"} {
		info, err := os.Lstat(filepath.Join(home, name))
		require.NoError(t, err)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, tenant.UID, int(st.Uid), "%s must belong to the tenant", name)
		assert.Equal(t, tenant.GID, int(st.Gid), "%s must belong to the tenant", name)
	}
}

// A granular restore places a snapshot's paths into the home, as the tenant,
// merging with what is there: existing entries at the restored names are
// replaced, everything else is left alone.
func TestRestorePathsMergesIntoTheDestination(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "public_html"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(home, "keep.txt"), []byte("keep"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(home, "public_html", "other.php"), []byte("other"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(home, "public_html", "index.php"), []byte("current"), 0o600))
	require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(home, "public_html", "config.php")))

	archive := homeArchive(t,
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "public_html/", Mode: 0o750}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "public_html/index.php", Mode: 0o640}, body: "restored"},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "public_html/config.php", Mode: 0o600}, body: "restored config"},
	)
	require.NoError(t, RestorePaths(home, ".", bytes.NewReader(archive)))

	for name, want := range map[string]string{
		"keep.txt":               "keep",
		"public_html/other.php":  "other",
		"public_html/index.php":  "restored",
		"public_html/config.php": "restored config",
	} {
		body, err := os.ReadFile(filepath.Join(home, name))
		require.NoError(t, err, name)
		assert.Equal(t, want, string(body), name)
	}
	info, err := os.Lstat(filepath.Join(home, "public_html", "config.php"))
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular(), "a link at a restored name is replaced, never written through")
}

func TestRestorePathsStagesUnderADestination(t *testing.T) {
	home := t.TempDir()
	archive := homeArchive(t,
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "home/", Mode: 0o755}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "home/alice/", Mode: 0o750}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "home/alice/notes.txt", Mode: 0o600}, body: "notes"},
	)
	require.NoError(t, RestorePaths(home, ".restore-staging/snap-1", bytes.NewReader(archive)))
	body, err := os.ReadFile(filepath.Join(home, ".restore-staging", "snap-1", "home", "alice", "notes.txt"))
	require.NoError(t, err)
	assert.Equal(t, "notes", string(body))
}

// TestRestorePathsRefusesASymlinkSwappedInMidRestore: the old granular
// restore ran restic as root with its target inside the tenant home, so a
// directory the tenant swapped for a link to /etc mid-restore received root's
// writes.
func TestRestorePathsRefusesASymlinkSwappedInMidRestore(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	outside := filepath.Join(base, "outside")
	require.NoError(t, os.Mkdir(home, 0o750))
	require.NoError(t, os.Mkdir(outside, 0o700))

	archive := homeArchive(t,
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "home/", Mode: 0o755}},
		homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "home/planted.php", Mode: 0o644}, body: "planted"},
	)
	staged := filepath.Join(home, ".restore-staging", "snap-1", "home")
	// The swap lands after the directory entry is placed and before the
	// file below it is written.
	in := &swapReader{r: bytes.NewReader(archive), swapAt: 1, swap: func() {
		require.NoError(t, os.RemoveAll(staged))
		require.NoError(t, os.Symlink(outside, staged))
	}}

	err := RestorePaths(home, ".restore-staging/snap-1", in)
	require.Error(t, err, "a link swapped in for a restored directory must stop the restore")
	entries, readErr := os.ReadDir(outside)
	require.NoError(t, readErr)
	assert.Empty(t, entries, "nothing may be written through the swapped-in link")
}

func TestRestorePathsRefusesADestinationOutsideTheHome(t *testing.T) {
	for _, dest := range []string{"", "../escape", "/abs", "a/../../escape"} {
		t.Run(dest, func(t *testing.T) {
			base := t.TempDir()
			home := filepath.Join(base, "home")
			require.NoError(t, os.Mkdir(home, 0o750))
			archive := homeArchive(t, homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "x", Mode: 0o644}, body: "x"})
			require.Error(t, RestorePaths(home, dest, bytes.NewReader(archive)))
			_, err := os.Lstat(filepath.Join(base, "escape"))
			assert.True(t, os.IsNotExist(err))
		})
	}
}

func TestWorkerClientRestorePaths(t *testing.T) {
	t.Setenv("PHPANEL_FILE_WORKER_TEST", "1")
	base, err := os.MkdirTemp("", "phpanel-restore-paths-test-*")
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
	require.NoError(t, os.Mkdir(home, 0o750))
	tenant := &TenantInfo{HomeDir: home, UID: os.Geteuid(), GID: os.Getegid()}
	if os.Geteuid() == 0 {
		tenant.UID, tenant.GID = 65534, 65534
		require.NoError(t, os.Chown(home, tenant.UID, tenant.GID))
	}
	archive := homeArchive(t, homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "home/alice/notes.txt", Mode: 0o600}, body: "notes"})
	require.NoError(t, worker.RestorePaths(context.Background(), tenant, ".restore-staging/snap-1", bytes.NewReader(archive)))

	for _, name := range []string{".restore-staging", ".restore-staging/snap-1/home/alice/notes.txt"} {
		info, err := os.Lstat(filepath.Join(home, name))
		require.NoError(t, err)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, tenant.UID, int(st.Uid), "%s must belong to the tenant", name)
	}
}

func TestWorkerClientRestoreHomeRetriesReadOnlyDirectories(t *testing.T) {
	for _, mode := range []int64{0o500, 0o000} {
		t.Run(fmt.Sprintf("mode_%o", mode), func(t *testing.T) {
			worker, tenant := restoreHomeWorker(t)
			home := tenant.HomeDir
			outside := filepath.Join(filepath.Dir(home), "outside")
			require.NoError(t, os.Mkdir(outside, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(outside, "keep"), []byte("safe"), 0o600))
			t.Cleanup(func() {
				require.NoError(t, os.Chmod(filepath.Join(home, "private"), 0o700))
				require.NoError(t, os.Chmod(filepath.Join(home, "private/deep"), 0o700))
			})
			archive := homeArchive(t,
				homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "private/", Mode: mode}},
				homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "private/deep/", Mode: mode}},
				homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "private/deep/data", Mode: 0o400}, body: "restored"},
				homeEntry{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "private/outside", Linkname: outside}},
			)
			for attempt := range 2 {
				require.NoError(t, worker.RestoreHome(t.Context(), tenant, bytes.NewReader(archive)), "attempt %d", attempt)
			}
			info, err := os.Stat(filepath.Join(home, "private"))
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(mode), info.Mode().Perm())
			info, err = os.Stat(outside)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), "never chmod through a symlink")
			body, err := os.ReadFile(filepath.Join(outside, "keep"))
			require.NoError(t, err)
			assert.Equal(t, "safe", string(body))
		})
	}
}

func TestWorkerClientCheckRestoreHome(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      os.FileMode
		missing   bool
		wantError bool
	}{
		{"writable", 0o750, false, false},
		{"read only", 0o500, false, true},
		{"unsearchable", 0o600, false, true},
		{"unreadable", 0o300, false, true},
		{"missing", 0, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			worker, tenant := restoreHomeWorker(t)
			if tc.missing {
				require.NoError(t, os.Remove(tenant.HomeDir))
			} else {
				require.NoError(t, os.WriteFile(filepath.Join(tenant.HomeDir, "keep"), []byte("untouched"), 0o600))
				require.NoError(t, os.Chmod(tenant.HomeDir, tc.mode))
				t.Cleanup(func() { require.NoError(t, os.Chmod(tenant.HomeDir, 0o750)) })
			}
			err := worker.CheckRestoreHome(t.Context(), tenant)
			if tc.wantError {
				require.Error(t, err)
				assert.NotContains(t, err.Error(), "unknown file operation")
			} else {
				require.NoError(t, err)
			}
			if !tc.missing {
				require.NoError(t, os.Chmod(tenant.HomeDir, 0o750))
				body, err := os.ReadFile(filepath.Join(tenant.HomeDir, "keep"))
				require.NoError(t, err)
				assert.Equal(t, "untouched", string(body))
			}
		})
	}
}

func TestWorkerClientRestoreHomeRemovesForeignDirectories(t *testing.T) {
	for _, mode := range []os.FileMode{0o000, 0o777} {
		t.Run(fmt.Sprintf("mode_%o", mode), func(t *testing.T) {
			worker, tenant := restoreHomeWorker(t)
			foreign := filepath.Join(tenant.HomeDir, "foreign")
			require.NoError(t, os.Mkdir(foreign, 0o700))
			if mode == 0o777 {
				require.NoError(t, os.WriteFile(filepath.Join(foreign, "stale"), []byte("old"), 0o600))
			}
			require.NoError(t, os.Chmod(foreign, mode))
			// Under root, this directory belongs to root while the worker
			// runs as the tenant. Both cases can be deleted without chmod.
			require.NoError(t, worker.RestoreHome(t.Context(), tenant, bytes.NewReader(homeArchive(t))))
			_, err := os.Lstat(foreign)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestWorkerClientRestoreHomePreservesModificationTimes(t *testing.T) {
	worker, tenant := restoreHomeWorker(t)
	src := t.TempDir()
	outside := filepath.Join(filepath.Dir(tenant.HomeDir), "outside-file")
	require.NoError(t, os.WriteFile(outside, []byte("untouched"), 0o600))
	outsideInfo, err := os.Stat(outside)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(src, "dir"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(src, "dir/file"), []byte("restored"), 0o600))
	require.NoError(t, os.Link(filepath.Join(src, "dir/file"), filepath.Join(src, "dir/hardlink")))
	require.NoError(t, os.Symlink(outside, filepath.Join(src, "dir/symlink")))
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
	names := []string{"dir/file", "dir/hardlink", "dir/symlink", "dir"}
	for _, name := range names {
		ts := unix.NsecToTimespec(mtime.UnixNano())
		require.NoError(t, unix.UtimesNanoAt(unix.AT_FDCWD, filepath.Join(src, name), []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW))
	}
	require.NoError(t, StreamTree(t.Context(), src, func(archive io.Reader) error {
		return worker.RestoreHome(t.Context(), tenant, archive)
	}))
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			want, err := os.Lstat(filepath.Join(src, name))
			require.NoError(t, err)
			got, err := os.Lstat(filepath.Join(tenant.HomeDir, name))
			require.NoError(t, err)
			assert.Equal(t, want.ModTime(), got.ModTime())
		})
	}
	gotOutside, err := os.Stat(outside)
	require.NoError(t, err)
	assert.Equal(t, outsideInfo.ModTime(), gotOutside.ModTime(), "restoring symlink metadata must not touch the target")
}

func TestWorkerClientRestorePathsRetriesReadOnlyDirectories(t *testing.T) {
	for _, dest := range []string{".", ".restore-staging/snapshot"} {
		for _, mode := range []int64{0o500, 0o000} {
			t.Run(fmt.Sprintf("%s/mode_%o", dest, mode), func(t *testing.T) {
				worker, tenant := restoreHomeWorker(t)
				dir := filepath.Join(tenant.HomeDir, dest, "private")
				t.Cleanup(func() {
					require.NoError(t, os.Chmod(dir, 0o700))
					require.NoError(t, os.Chmod(filepath.Join(dir, "deep"), 0o700))
				})
				entries := []homeEntry{
					{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "private/", Mode: mode}},
					{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "private/deep/", Mode: mode}},
					{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "private/deep/data", Mode: 0o400}, body: "old"},
					{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "private/deep/keep", Mode: 0o400}, body: "untouched"},
				}
				require.NoError(t, worker.RestorePaths(t.Context(), tenant, dest, bytes.NewReader(homeArchive(t, entries...))))
				entries[2].body = "new"
				require.NoError(t, worker.RestorePaths(t.Context(), tenant, dest, bytes.NewReader(homeArchive(t, entries[:3]...))))
				for _, name := range []string{dir, filepath.Join(dir, "deep")} {
					info, err := os.Stat(name)
					require.NoError(t, err)
					assert.Equal(t, os.FileMode(mode), info.Mode().Perm())
					require.NoError(t, os.Chmod(name, 0o700))
				}
				for name, want := range map[string]string{"data": "new", "keep": "untouched"} {
					body, err := os.ReadFile(filepath.Join(dir, "deep", name))
					require.NoError(t, err)
					assert.Equal(t, want, string(body))
				}
			})
		}
	}
}

func TestWorkerClientRestorePathsReplacesReadOnlyDirectories(t *testing.T) {
	for _, kind := range []byte{tar.TypeReg, tar.TypeSymlink, tar.TypeLink} {
		t.Run(string(kind), func(t *testing.T) {
			worker, tenant := restoreHomeWorker(t)
			old := homeArchive(t,
				homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "entry/", Mode: 0o500}},
				homeEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: "entry/deep/", Mode: 0o000}},
				homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "entry/deep/data", Mode: 0o400}, body: "old"},
			)
			// Repair permissions if the regression leaves the old tree behind.
			t.Cleanup(func() {
				p := filepath.Join(tenant.HomeDir, "entry")
				if info, err := os.Lstat(p); err == nil && info.IsDir() {
					require.NoError(t, os.Chmod(p, 0o700))
					require.NoError(t, os.Chmod(filepath.Join(p, "deep"), 0o700))
				}
			})
			require.NoError(t, worker.RestorePaths(t.Context(), tenant, ".", bytes.NewReader(old)))
			replacement := homeEntry{hdr: tar.Header{Typeflag: kind, Name: "entry", Mode: 0o600}}
			if kind == tar.TypeReg {
				replacement.body = "new"
			} else {
				replacement.hdr.Linkname = "target"
			}
			archive := homeArchive(t,
				homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "target", Mode: 0o600}, body: "new"},
				replacement,
			)
			require.NoError(t, worker.RestorePaths(t.Context(), tenant, ".", bytes.NewReader(archive)))
			body, err := os.ReadFile(filepath.Join(tenant.HomeDir, "entry"))
			require.NoError(t, err)
			assert.Equal(t, "new", string(body))
		})
	}
}
