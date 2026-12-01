package recipient

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
)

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

func recordBob(rec *Recorder) error {
	_, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	return err
}

// onHistoryStage runs swap once when the recorder reaches stage.
func onHistoryStage(t *testing.T, stage string, swap func()) *bool {
	t.Helper()
	done := false
	historyHook = func(got string) {
		if got != stage || done {
			return
		}
		done = true
		swap()
	}
	t.Cleanup(func() { historyHook = nil })
	return &done
}

// TestRecordAppendDoesNotFollowSwappedDAVRoot swaps .dav for a link to a
// directory outside the home right before the rows are appended. An append
// that resolves the history path again by name as root would write into
// the link target.
func TestRecordAppendDoesNotFollowSwappedDAVRoot(t *testing.T) {
	rec, paths, _ := newRecorder(t, &stubSink{}, time.Now)
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, store.RecipientHistoryFile), []byte("outside\n"), 0o600))
	before := treeState(t, outside)
	swapped := onHistoryStage(t, "append", func() {
		require.NoError(t, os.Rename(paths.DAVRoot, paths.DAVRoot+".moved"))
		require.NoError(t, os.Symlink(outside, paths.DAVRoot))
	})

	err := recordBob(rec)
	require.True(t, *swapped)
	assert.Equal(t, before, treeState(t, outside), "the append reached outside the home (err: %v)", err)
	require.NoError(t, err, "the append still lands in the history the recorder checked")
	rows := readHistory(t, filepath.Join(paths.DAVRoot+".moved", store.RecipientHistoryFile))
	require.Len(t, rows, 1)
	assert.Equal(t, "bob@example.org", rows[0]["email_lower"])
}

// TestRecordRefusesFIFOHistoryWithoutBlocking swaps the history file for a
// FIFO right before it is read. The recorder holds its lock and the
// history flock there, so an open that blocks would stall every later
// submission.
func TestRecordRefusesFIFOHistoryWithoutBlocking(t *testing.T) {
	rec, paths, _ := newRecorder(t, &stubSink{}, time.Now)
	swapped := onHistoryStage(t, "read", func() {
		require.NoError(t, os.Remove(paths.RecipientHistoryFile))
		require.NoError(t, syscall.Mkfifo(paths.RecipientHistoryFile, 0o600))
	})

	done := make(chan error, 1)
	go func() { done <- recordBob(rec) }()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("reading a FIFO in place of the history blocked")
	}
	require.True(t, *swapped)
}

// rootOwnedOutsideFile creates a root-owned file in the parent of the test
// temp dir, on the same filesystem as the tenant tree, so it can be hard
// linked into it.
func rootOwnedOutsideFile(t *testing.T, home string) string {
	t.Helper()
	path := filepath.Join(filepath.Dir(home), "root-secret")
	require.NoError(t, os.WriteFile(path, []byte("root secret\n"), 0o640))
	require.NoError(t, os.Chmod(path, 0o640))
	t.Cleanup(func() { require.NoError(t, os.Remove(path)) })
	return path
}

func requireRootFileUntouched(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	st := info.Sys().(*syscall.Stat_t)
	assert.Equal(t, uint32(0), st.Uid, "the linked file must stay root's")
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "root secret\n", string(body))
}

// TestRecordLeavesHardLinkedForeignFilesAlone plants hard links to a file
// the tenant does not own as the history file and as its lock file. The
// recorder runs as root: chmodding, chowning or appending to either name in
// place would change the linked file.
func TestRecordLeavesHardLinkedForeignFilesAlone(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to plant a file owned by someone other than the tenant; covered by the Linux root container")
	}
	for _, name := range []string{store.RecipientHistoryFile, store.RecipientHistoryFile + historyLockSuffix} {
		t.Run(name, func(t *testing.T) {
			rec, paths, _ := newRecorder(t, &stubSink{}, time.Now)
			secret := rootOwnedOutsideFile(t, paths.TenantHome)
			link := filepath.Join(paths.DAVRoot, name)
			if err := os.Remove(link); err != nil {
				require.ErrorIs(t, err, fs.ErrNotExist)
			}
			require.NoError(t, os.Link(secret, link))

			require.NoError(t, recordBob(rec))

			requireRootFileUntouched(t, secret)
		})
	}
}

// TestRecordRefusesHistorySwappedForForeignFile swaps the history file for a
// hard link to a file the tenant does not own right before the append.
func TestRecordRefusesHistorySwappedForForeignFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to plant a file owned by someone other than the tenant; covered by the Linux root container")
	}
	rec, paths, _ := newRecorder(t, &stubSink{}, time.Now)
	secret := rootOwnedOutsideFile(t, paths.TenantHome)
	swapped := onHistoryStage(t, "append", func() {
		require.NoError(t, os.Remove(paths.RecipientHistoryFile))
		require.NoError(t, os.Link(secret, paths.RecipientHistoryFile))
	})

	err := recordBob(rec)
	require.True(t, *swapped)
	require.Error(t, err)
	requireRootFileUntouched(t, secret)
}

// TestRecordRefusesSymlinkedLock never creates the history lock through a
// link: the root agent would create or lock a file outside the home.
func TestRecordRefusesSymlinkedLock(t *testing.T) {
	rec, paths, _ := newRecorder(t, &stubSink{}, time.Now)
	outside := t.TempDir()
	target := filepath.Join(outside, "created")
	// Provisioning now creates the shared lock before the first record.
	require.NoError(t, os.Remove(paths.RecipientHistoryFile+historyLockSuffix))
	require.NoError(t, os.Symlink(target, paths.RecipientHistoryFile+historyLockSuffix))

	require.Error(t, recordBob(rec))
	assert.NoFileExists(t, target)
}

// TestRecorderLockWaitsStopOnCancel holds the history lock and the
// sequence lock through an independently opened flock, as a tenant process
// can for as long as it likes. Record runs on a mail submission and Import
// on a migration RPC, so both must give up when their context ends.
// Releasing the lock on failure lets a blocked call finish so the suite
// does not hang.
func TestRecorderLockWaitsStopOnCancel(t *testing.T) {
	for _, tc := range []struct{ operation, lock string }{
		{"record", "history"}, {"record", "seq"},
		{"import", "history"}, {"import", "seq"},
	} {
		t.Run(tc.operation+"/"+tc.lock, func(t *testing.T) {
			rec, paths, _ := newRecorder(t, &stubSink{}, time.Now)
			name := paths.RecipientHistoryFile + historyLockSuffix
			if tc.lock == "seq" {
				name = filepath.Join(paths.MetaDir, "seq.json.lock")
			}
			lock, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
			require.NoError(t, err)
			defer lock.Close()
			fd, err := safeFD(lock)
			require.NoError(t, err)
			require.NoError(t, syscall.Flock(fd, syscall.LOCK_EX))
			defer func() { require.NoError(t, syscall.Flock(fd, syscall.LOCK_UN)) }()

			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				var err error
				switch tc.operation {
				case "record":
					_, err = rec.Record(ctx, Submission{Mailbox: "alice@example.org", To: []Address{{Email: "bob@example.org"}}})
				case "import":
					_, _, err = rec.Import(ctx, "alice@example.org", []ImportEntry{{EmailLower: "bob@example.org", HitCount: 1, LastSeenAt: time.Now().UTC()}})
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
