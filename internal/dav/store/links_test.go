package store

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hangBound separates a call that returned from one stuck opening a FIFO,
// which never returns on its own.
const hangBound = 30 * time.Second

// treeState records every entry below dir with its mode, owner and content,
// so a test can prove nothing there was created, changed, chmodded or
// chowned.
func treeState(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		entry := fmt.Sprintf("%s %d:%d", info.Mode(), st.Uid, st.Gid)
		if info.Mode().IsRegular() {
			body, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entry += " " + string(body)
		}
		out[rel] = entry
		return nil
	}))
	return out
}

// returnsWithin runs call and fails the test if it does not return, which is
// how an open blocked on a FIFO shows up.
func returnsWithin(t *testing.T, what string, call func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(hangBound):
		t.Fatalf("%s blocked", what)
		return nil
	}
}

func testPaths(t *testing.T) Paths {
	t.Helper()
	paths, err := PathsFor(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(paths.MetaDir, 0o700))
	return paths
}

// TestSeqLockDoesNotFollowSymlink plants the sequence lock file as a link to
// a path outside the home. Opening it with O_CREAT through the link would
// let any tenant make the root agent create an empty root-owned file
// anywhere, such as /etc/nologin.
func TestSeqLockDoesNotFollowSymlink(t *testing.T) {
	paths := testPaths(t)
	outside := t.TempDir()
	target := filepath.Join(outside, "nologin")
	require.NoError(t, os.Symlink(target, filepath.Join(paths.MetaDir, seqLockFileName)))

	_, err := NewSeq(paths).Increment(context.Background(), "alice@example.org", SeqKindCalendar)
	require.Error(t, err)
	_, err = NewSeq(paths).Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.Error(t, err)

	assert.NoFileExists(t, target)
	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestSeqRefusesSymlinkedSeqFile keeps the sequence file from being read
// through a link: the root agent must not take a counter, or anything else,
// from a file outside the tenant tree.
func TestSeqRefusesSymlinkedSeqFile(t *testing.T) {
	paths := testPaths(t)
	outside := t.TempDir()
	target := filepath.Join(outside, "seq.json")
	require.NoError(t, os.WriteFile(target, []byte(`{"alice@example.org:calendar": 41}`), 0o600))
	require.NoError(t, os.Symlink(target, filepath.Join(paths.MetaDir, seqFileName)))
	before := treeState(t, outside)

	_, err := NewSeq(paths).Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.Error(t, err)
	_, err = NewSeq(paths).Increment(context.Background(), "alice@example.org", SeqKindCalendar)
	require.Error(t, err)

	assert.Equal(t, before, treeState(t, outside))
}

// TestSeqRefusesSpecialEntriesWithoutBlocking puts a FIFO where the
// sequence store expects a file or its directory. Callers hold the DAV
// backend's global lock, so an open that blocks on the FIFO would stop every
// tenant's DAV writes; each call must fail instead.
func TestSeqRefusesSpecialEntriesWithoutBlocking(t *testing.T) {
	for _, entry := range []string{seqFileName, seqLockFileName, ""} {
		name := entry
		if name == "" {
			name = "meta directory"
		}
		t.Run(name, func(t *testing.T) {
			paths := testPaths(t)
			fifo := filepath.Join(paths.MetaDir, entry)
			if entry == "" {
				require.NoError(t, os.Remove(paths.MetaDir))
				fifo = paths.MetaDir
			}
			require.NoError(t, syscall.Mkfifo(fifo, 0o600))

			err := returnsWithin(t, "Read", func() error {
				_, err := NewSeq(paths).Read(context.Background(), "alice@example.org", SeqKindCalendar)
				return err
			})
			require.Error(t, err)
			err = returnsWithin(t, "Increment", func() error {
				_, err := NewSeq(paths).Increment(context.Background(), "alice@example.org", SeqKindCalendar)
				return err
			})
			require.Error(t, err)
		})
	}
}

// TestSeqRefusesOversizedSeqFile bounds what the root agent reads into
// memory from a file the tenant can write.
func TestSeqRefusesOversizedSeqFile(t *testing.T) {
	paths := testPaths(t)
	body := `{"alice@example.org:calendar": 1}` + strings.Repeat(" ", maxSeqFileBytes)
	require.NoError(t, os.WriteFile(filepath.Join(paths.MetaDir, seqFileName), []byte(body), 0o600))

	_, err := NewSeq(paths).Read(context.Background(), "alice@example.org", SeqKindCalendar)
	require.ErrorContains(t, err, "exceeds")
	_, err = NewSeq(paths).Increment(context.Background(), "alice@example.org", SeqKindCalendar)
	require.ErrorContains(t, err, "exceeds")
}

// TestEnsureDAVRootReconcilesThroughDescriptors swaps each entry EnsureDAVRoot
// reconciles for a link to a directory or file outside the home, after the
// entry was checked and before its mode and owner are set. Setting them by
// name as root would chmod and chown the link target; the descriptor the
// entry was opened through cannot reach it.
func TestEnsureDAVRootReconcilesThroughDescriptors(t *testing.T) {
	for _, swapped := range []string{
		DAVDir,
		filepath.Join(DAVDir, CalendarsSubdir),
		filepath.Join(DAVDir, AddressbooksSubdir),
		filepath.Join(DAVDir, MetaSubdir),
		DraftBlobsDir,
		filepath.Join(DAVDir, CalendarsSubdir, DefaultCalendarSlug),
		filepath.Join(DAVDir, AddressbooksSubdir, DefaultAddressbookSlug),
		filepath.Join(DAVDir, RecipientHistoryFile),
	} {
		t.Run(swapped, func(t *testing.T) {
			home := t.TempDir()
			id := newProvisionIdentity(t, home)
			_, err := EnsureDAVRoot(context.Background(), id)
			require.NoError(t, err)

			outside := t.TempDir()
			require.NoError(t, os.Chmod(outside, 0o755))
			outsideTarget := outside
			if swapped == filepath.Join(DAVDir, RecipientHistoryFile) {
				outsideTarget = filepath.Join(outside, "file")
				require.NoError(t, os.WriteFile(outsideTarget, []byte("outside"), 0o644))
				require.NoError(t, os.Chmod(outsideTarget, 0o644))
			} else {
				require.NoError(t, os.WriteFile(filepath.Join(outside, "keep"), []byte("outside"), 0o644))
			}
			before := treeState(t, outside)

			target := filepath.Join(home, swapped)
			swappedOnce := false
			beforeReconcile = func(path string) {
				if swappedOnce || filepath.Clean(path) != target {
					return
				}
				swappedOnce = true
				require.NoError(t, os.Rename(target, target+".moved"))
				require.NoError(t, os.Symlink(outsideTarget, target))
			}
			t.Cleanup(func() { beforeReconcile = nil })

			_, runErr := EnsureDAVRoot(context.Background(), id)
			require.True(t, swappedOnce, "EnsureDAVRoot never reconciled %s (err: %v)", swapped, runErr)
			assert.Equal(t, before, treeState(t, outside), "EnsureDAVRoot reached outside the home (err: %v)", runErr)
			require.NoError(t, runErr, "the entries EnsureDAVRoot opened are still its to finish")
		})
	}
}

// TestEnsureDAVRootReplacesForeignHistoryFile plants a hard link to a file
// the tenant does not own as its recipient history. Chowning or chmodding
// that name in place would hand the linked file to the tenant; the store
// replaces the entry with a new empty file instead.
func TestEnsureDAVRootReplacesForeignHistoryFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to plant a file owned by someone other than the tenant; covered by the Linux root container")
	}
	home := t.TempDir()
	id := newProvisionIdentity(t, home)
	paths, err := EnsureDAVRoot(context.Background(), id)
	require.NoError(t, err)

	outside := filepath.Join(filepath.Dir(home), "outside-secret")
	require.NoError(t, os.WriteFile(outside, []byte("root secret"), 0o640))
	t.Cleanup(func() { require.NoError(t, os.Remove(outside)) })
	require.NoError(t, os.Remove(paths.RecipientHistoryFile))
	require.NoError(t, os.Link(outside, paths.RecipientHistoryFile))

	_, err = EnsureDAVRoot(context.Background(), id)
	require.NoError(t, err)

	info, err := os.Stat(outside)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	st := info.Sys().(*syscall.Stat_t)
	assert.Equal(t, uint32(0), st.Uid, "the linked file must stay root's")
	body, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, "root secret", string(body))

	history, err := os.Stat(paths.RecipientHistoryFile)
	require.NoError(t, err)
	assert.False(t, os.SameFile(info, history), "the history entry must be a new file")
	assert.Equal(t, int64(0), history.Size(), "nothing of the linked file may reach the tenant")
	hst := history.Sys().(*syscall.Stat_t)
	assert.Equal(t, uint32(id.UID), hst.Uid)
	assert.Equal(t, os.FileMode(0o600), history.Mode().Perm())
}

// TestLockWaitsStopOnCancel holds the sequence lock and the recipient
// history lock through an independently opened flock, as a tenant process
// can for as long as it likes. Callers hold the DAV backend's global lock
// while they wait, so each wait must end with its context. Releasing the
// lock on failure lets a blocked call finish so the suite does not hang.
func TestLockWaitsStopOnCancel(t *testing.T) {
	for _, operation := range []string{"seq read", "seq increment", "provision"} {
		t.Run(operation, func(t *testing.T) {
			id := newProvisionIdentity(t, t.TempDir())
			paths, err := EnsureDAVRoot(context.Background(), id)
			require.NoError(t, err)
			name := filepath.Join(paths.MetaDir, seqLockFileName)
			if operation == "provision" {
				name = filepath.Join(paths.DAVRoot, RecipientHistoryFile+".lock")
			}
			lock, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
			require.NoError(t, err)
			defer lock.Close()
			fd, err := lockFileDescriptor(lock)
			require.NoError(t, err)
			require.NoError(t, syscall.Flock(fd, syscall.LOCK_EX))
			defer func() { require.NoError(t, syscall.Flock(fd, syscall.LOCK_UN)) }()

			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				var err error
				switch operation {
				case "seq read":
					_, err = NewSeq(paths).Read(ctx, "alice@example.org", SeqKindCalendar)
				case "seq increment":
					_, err = NewSeq(paths).Increment(ctx, "alice@example.org", SeqKindCalendar)
				case "provision":
					_, err = EnsureDAVRoot(ctx, id)
				}
				done <- err
			}()
			select {
			case err := <-done:
				assert.ErrorIs(t, err, context.DeadlineExceeded)
			case <-time.After(2 * time.Second):
				assert.Fail(t, "operation ignored cancellation while waiting for a lock")
				require.NoError(t, syscall.Flock(fd, syscall.LOCK_UN))
				_ = <-done
			}
		})
	}
}
