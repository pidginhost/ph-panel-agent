package draftblobs

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// treeState records every entry below dir with its mode, owner and content,
// so a test can prove nothing there was created, changed, chmodded, chowned
// or removed.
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

// onBlobStage runs swap once when the blob code reaches stage.
func onBlobStage(t *testing.T, stage string, swap func()) *bool {
	t.Helper()
	done := false
	blobHook = func(got string) {
		if got != stage || done {
			return
		}
		done = true
		swap()
	}
	t.Cleanup(func() { blobHook = nil })
	return &done
}

func swapForLink(t *testing.T, dir, target string) {
	t.Helper()
	require.NoError(t, os.Rename(dir, dir+".moved"))
	require.NoError(t, os.Symlink(target, dir))
}

// TestBlobWritesDoNotFollowSwappedBlobsDir swaps .draft-blobs for a link to
// a directory outside the home right before a blob is written. A writer
// that resolves the path again by name as root would create, chmod, chown
// and rename files in the link target.
func TestBlobWritesDoNotFollowSwappedBlobsDir(t *testing.T) {
	body := []byte("draft attachment body")
	hash := sha256Hex(body)
	for _, tc := range []struct {
		name  string
		write func(id state.TenantIdentity, paths store.Paths) error
	}{
		{"http put", func(id state.TenantIdentity, _ store.Paths) error {
			rec := httptest.NewRecorder()
			New().ServeHTTP(rec, newAuthedRequest(http.MethodPut, RoutePrefix+hash, bytes.NewReader(body), id))
			if rec.Code != http.StatusOK {
				return fmt.Errorf("status %d", rec.Code)
			}
			return nil
		}},
		{"import", func(id state.TenantIdentity, paths store.Paths) error {
			_, _, err := WriteBlob(context.Background(), paths, id, hash, bytes.NewReader(body), 0)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, paths := testIdentity(t)
			require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0o700))
			outside := t.TempDir()
			before := treeState(t, outside)
			swapped := onBlobStage(t, "write", func() { swapForLink(t, paths.DraftBlobsDir, outside) })

			err := tc.write(id, paths)
			require.True(t, *swapped)
			assert.Equal(t, before, treeState(t, outside), "the write reached outside the home (err: %v)", err)
			require.NoError(t, err, "the write still lands in the directory it locked")
			got, err := os.ReadFile(filepath.Join(paths.DraftBlobsDir+".moved", hash))
			require.NoError(t, err)
			assert.Equal(t, body, got)
		})
	}
}

// TestJanitorDoesNotFollowSwappedBlobsDir swaps .draft-blobs for a link to a
// directory holding files with the same names right before the janitor
// removes entries. Removing by name as root would delete the link target's
// files.
func TestJanitorDoesNotFollowSwappedBlobsDir(t *testing.T) {
	id, paths := janitorTestIdentity(t, "tenant-1")
	old := time.Now().Add(-72 * time.Hour)
	hash := mustHash(t, "old blob")
	writeBlob(t, paths.DraftBlobsDir, hash, []byte("old blob"), old)
	outside := t.TempDir()
	writeBlob(t, outside, hash, []byte("outside"), old)
	before := treeState(t, outside)
	swapped := onBlobStage(t, "sweep", func() { swapForLink(t, paths.DraftBlobsDir, outside) })

	j, err := NewJanitor(JanitorConfig{
		Tenants:  &fakeLister{tenants: []state.TenantIdentity{id}},
		RefIndex: &fakeRefIndex{},
		MaxAge:   24 * time.Hour,
		Now:      time.Now,
	})
	require.NoError(t, err)
	sweepErr := j.SweepOnce(context.Background())

	require.True(t, *swapped)
	assert.Equal(t, before, treeState(t, outside), "the sweep reached outside the home (err: %v)", sweepErr)
	require.NoError(t, sweepErr)
	assert.NoFileExists(t, filepath.Join(paths.DraftBlobsDir+".moved", hash), "the sweep still clears the directory it listed")
}

// TestHandlerReadsRefuseFIFOWithoutBlocking plants a FIFO at a blob name.
// GET and HEAD must answer without opening it for reading, which would
// block the request forever.
func TestHandlerReadsRefuseFIFOWithoutBlocking(t *testing.T) {
	id, paths := testIdentity(t)
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0o700))
	hash := sha256Hex([]byte("never written"))
	require.NoError(t, syscall.Mkfifo(filepath.Join(paths.DraftBlobsDir, hash), 0o600))

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		done := make(chan int, 1)
		go func() {
			rec := httptest.NewRecorder()
			New().ServeHTTP(rec, newAuthedRequest(method, RoutePrefix+hash, nil, id))
			done <- rec.Code
		}()
		select {
		case code := <-done:
			assert.NotEqual(t, http.StatusOK, code, method)
		case <-time.After(30 * time.Second):
			t.Fatalf("%s on a FIFO blocked", method)
		}
	}
}

// TestBlobLocksLeaveHardLinkedFilesAlone plants the sweep lock and a blob
// lock as hard links to a file the tenant does not own. Chowning either
// lock name in place as root would hand that file to the tenant.
func TestBlobLocksLeaveHardLinkedFilesAlone(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to plant a file owned by someone other than the tenant; covered by the Linux root container")
	}
	body := []byte("draft attachment body")
	hash := sha256Hex(body)
	for _, lock := range []string{".sweep.lock", hash + blobLockSuffix} {
		t.Run(lock, func(t *testing.T) {
			id, paths := testIdentity(t)
			require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0o700))
			secret := filepath.Join(filepath.Dir(paths.TenantHome), "root-secret")
			require.NoError(t, os.WriteFile(secret, []byte("root secret\n"), 0o640))
			require.NoError(t, os.Chmod(secret, 0o640))
			t.Cleanup(func() { require.NoError(t, os.Remove(secret)) })
			require.NoError(t, os.Link(secret, filepath.Join(paths.DraftBlobsDir, lock)))

			_, _, err := WriteBlob(context.Background(), paths, id, hash, bytes.NewReader(body), 0)
			require.NoError(t, err)

			info, err := os.Stat(secret)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
			assert.Equal(t, uint32(0), info.Sys().(*syscall.Stat_t).Uid, "the linked file must stay root's")
		})
	}
}
