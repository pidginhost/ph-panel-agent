package draftimap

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

	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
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

func sampleRefs() map[string]refsRecord {
	return map[string]refsRecord{
		"draft-1": {Revision: "1:1", Attachments: []string{strings.Repeat("a", 64)}, UpdatedAt: time.Now().UTC()},
	}
}

func referencedBlobs(paths store.Paths, id state.TenantIdentity) (map[string]struct{}, error) {
	r := NewRefIndexReader(func(state.TenantIdentity) (store.Paths, error) { return paths, nil })
	return r.ReferencedBlobs(context.Background(), id)
}

// onRefsStage runs swap once when the ref index code reaches stage.
func onRefsStage(t *testing.T, stage string, swap func()) *bool {
	t.Helper()
	done := false
	refsHook = func(got string) {
		if got != stage || done {
			return
		}
		done = true
		swap()
	}
	t.Cleanup(func() { refsHook = nil })
	return &done
}

// TestRefsWriteDoesNotFollowSwappedMeta swaps .dav/.meta for a link to a
// directory outside the home right before the ref index is replaced. A
// writer that resolves the path again by name as root would create its
// temporary file there and rename it into the link target.
func TestRefsWriteDoesNotFollowSwappedMeta(t *testing.T) {
	id, paths := newTestIdentity(t)
	outside := t.TempDir()
	before := treeState(t, outside)
	swapped := onRefsStage(t, "write", func() {
		require.NoError(t, os.Rename(paths.MetaDir, paths.MetaDir+".moved"))
		require.NoError(t, os.Symlink(outside, paths.MetaDir))
	})

	err := writeRefsFile(paths, sampleRefs(), id)
	require.True(t, *swapped)
	assert.Equal(t, before, treeState(t, outside), "the write reached outside the home (err: %v)", err)
	require.NoError(t, err, "the write still lands in the directory it locked")
	got, err := loadRefsForTest(filepath.Join(paths.MetaDir+".moved", store.DraftBlobRefsFile))
	require.NoError(t, err)
	assert.Contains(t, got, "draft-1")
}

// TestRefsReadRefusesSpecialFilesWithoutBlocking puts a FIFO, and a link to
// a ref index outside the home, where the index is read. The reader holds
// the ref index flock there, so a blocking open would stall every writer,
// and a followed link would feed the janitor another tenant's hashes.
func TestRefsReadRefusesSpecialFilesWithoutBlocking(t *testing.T) {
	for _, kind := range []string{"fifo", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			id, paths := newTestIdentity(t)
			outside := t.TempDir()
			outsideIndex := filepath.Join(outside, store.DraftBlobRefsFile)
			require.NoError(t, writeRefsFileForTest(outsideIndex, sampleRefs()))
			swapped := onRefsStage(t, "read", func() {
				if err := os.Remove(paths.DraftBlobRefsFile); err != nil {
					require.ErrorIs(t, err, fs.ErrNotExist)
				}
				if kind == "fifo" {
					require.NoError(t, syscall.Mkfifo(paths.DraftBlobRefsFile, 0o600))
				} else {
					require.NoError(t, os.Symlink(outsideIndex, paths.DraftBlobRefsFile))
				}
			})

			done := make(chan error, 1)
			var got map[string]struct{}
			go func() {
				var err error
				got, err = referencedBlobs(paths, id)
				done <- err
			}()
			select {
			case err := <-done:
				require.Error(t, err)
				assert.Nil(t, got)
			case <-time.After(30 * time.Second):
				t.Fatal("reading the ref index blocked")
			}
			require.True(t, *swapped)
		})
	}
}

// TestRefsReadRefusesOversizedIndex bounds what the root agent reads into
// memory from a file the tenant can write.
func TestRefsReadRefusesOversizedIndex(t *testing.T) {
	id, paths := newTestIdentity(t)
	body := `{}` + strings.Repeat(" ", maxRefsFileBytes)
	require.NoError(t, os.WriteFile(paths.DraftBlobRefsFile, []byte(body), 0o600))

	_, err := referencedBlobs(paths, id)
	require.ErrorContains(t, err, "exceeds")
}

// TestRefsLeavesHardLinkedLockAlone plants the ref index lock as a hard
// link to a file the tenant does not own. Chmodding or chowning the lock
// name in place as root would hand that file to the tenant.
func TestRefsLeavesHardLinkedLockAlone(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to plant a file owned by someone other than the tenant; covered by the Linux root container")
	}
	id, paths := newTestIdentity(t)
	secret := filepath.Join(filepath.Dir(paths.TenantHome), "root-secret")
	require.NoError(t, os.WriteFile(secret, []byte("root secret\n"), 0o640))
	require.NoError(t, os.Chmod(secret, 0o640))
	t.Cleanup(func() { require.NoError(t, os.Remove(secret)) })
	lock := paths.DraftBlobRefsFile + refsLockSuffix
	if err := os.Remove(lock); err != nil {
		require.ErrorIs(t, err, fs.ErrNotExist)
	}
	require.NoError(t, os.Link(secret, lock))

	require.NoError(t, writeRefsFile(paths, sampleRefs(), id))

	info, err := os.Stat(secret)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	assert.Equal(t, uint32(0), info.Sys().(*syscall.Stat_t).Uid, "the linked file must stay root's")
}

func writeRefsFileForTest(path string, m map[string]refsRecord) error {
	body, err := encodeRefsFile(m)
	if err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o600)
}

// TestRefsCancelLockWait holds the ref index lock through an independently
// opened flock, as a tenant process can for as long as it likes. The
// janitor reads the index on a shared worker and a draft save runs on a
// request, so both must give up when their context ends. Releasing the lock
// on failure lets a blocked call finish so the suite does not hang.
func TestRefsCancelLockWait(t *testing.T) {
	for _, operation := range []string{"janitor read", "save"} {
		t.Run(operation, func(t *testing.T) {
			w, paths := newTestWrapper(t, newFakeIMAP(), &stubSink{}, staticTime(time.Now().UTC()))
			lock, err := os.OpenFile(paths.DraftBlobRefsFile+refsLockSuffix, os.O_CREATE|os.O_RDWR, 0o600)
			require.NoError(t, err)
			defer lock.Close()
			fd, err := safeFD(lock)
			require.NoError(t, err)
			require.NoError(t, syscall.Flock(fd, syscall.LOCK_EX))
			defer func() { require.NoError(t, syscall.Flock(fd, syscall.LOCK_UN)) }()

			body := buildMIME(t, "draft-locked", "s", "to@example.org", "", nil)
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				switch operation {
				case "janitor read":
					r := NewRefIndexReader(func(state.TenantIdentity) (store.Paths, error) { return paths, nil })
					_, err := r.ReferencedBlobs(ctx, w.identity)
					done <- err
				case "save":
					_, err := w.Save(ctx, testMailbox, SaveInput{DraftID: "draft-locked", MIMEBody: body})
					done <- err
				}
			}()
			select {
			case err := <-done:
				assert.ErrorIs(t, err, context.DeadlineExceeded)
			case <-time.After(2 * time.Second):
				assert.Fail(t, "operation ignored cancellation while waiting for the ref index lock")
				require.NoError(t, syscall.Flock(fd, syscall.LOCK_UN))
				_ = <-done
			}
		})
	}
}
