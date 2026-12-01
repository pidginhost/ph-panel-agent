package draftblobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

type fakeLister struct {
	tenants []state.TenantIdentity
	err     error
	calls   int
}

func (f *fakeLister) ListTenants(_ context.Context) ([]state.TenantIdentity, error) {
	f.calls++
	return f.tenants, f.err
}

type fakeRefIndex struct {
	byTenant map[string]map[string]struct{}
	errs     map[string]error
	// locked tenants wait for ctx, as a ref index lock a tenant holds does.
	locked map[string]bool
}

func (f *fakeRefIndex) ReferencedBlobs(ctx context.Context, id state.TenantIdentity) (map[string]struct{}, error) {
	if f == nil {
		return map[string]struct{}{}, nil
	}
	if f.locked[id.TenantID] {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := f.errs[id.TenantID]; err != nil {
		return nil, err
	}
	if set, ok := f.byTenant[id.TenantID]; ok {
		return set, nil
	}
	return map[string]struct{}{}, nil
}

func mustHash(t *testing.T, body string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func writeBlob(t *testing.T, dir, hash string, body []byte, mtime time.Time) string {
	t.Helper()
	path := filepath.Join(dir, hash)
	require.NoError(t, os.WriteFile(path, body, 0600))
	require.NoError(t, os.Chtimes(path, mtime, mtime))
	return path
}

func janitorTestIdentity(t *testing.T, tenantID string) (state.TenantIdentity, store.Paths) {
	t.Helper()
	home := t.TempDir()
	uid := os.Getuid()
	if uid == 0 {
		uid = 1
	}
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	id := state.TenantIdentity{
		TenantID:   tenantID,
		Username:   "alice@example.com",
		HomeDir:    home,
		UID:        uid,
		GID:        gid,
		ResolvedAt: time.Now().UTC(),
	}
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0700))
	return id, paths
}

// TestJanitorDeletesOldUnreferencedBlobs verifies a blob 25h old +
// not referenced by any draft is removed by the sweep.
func TestJanitorDeletesOldUnreferencedBlobs(t *testing.T) {
	id, paths := janitorTestIdentity(t, "tenant-1")
	hash := mustHash(t, "old-and-orphaned")
	now := time.Now().UTC()
	old := writeBlob(t, paths.DraftBlobsDir, hash, []byte("body"), now.Add(-25*time.Hour))

	j, err := NewJanitor(JanitorConfig{
		Tenants:  &fakeLister{tenants: []state.TenantIdentity{id}},
		RefIndex: &fakeRefIndex{},
		MaxAge:   24 * time.Hour,
		Now:      func() time.Time { return now },
	})
	require.NoError(t, err)
	require.NoError(t, j.SweepOnce(context.Background()))

	_, err = os.Stat(old)
	assert.True(t, os.IsNotExist(err), "expected old blob removed, got err=%v", err)
}

// TestJanitorKeepsOldButReferencedBlobs verifies a blob 25h old that
// IS still referenced by a draft is preserved.
func TestJanitorKeepsOldButReferencedBlobs(t *testing.T) {
	id, paths := janitorTestIdentity(t, "tenant-1")
	hash := mustHash(t, "old-but-referenced")
	now := time.Now().UTC()
	kept := writeBlob(t, paths.DraftBlobsDir, hash, []byte("body"), now.Add(-25*time.Hour))

	j, err := NewJanitor(JanitorConfig{
		Tenants: &fakeLister{tenants: []state.TenantIdentity{id}},
		RefIndex: &fakeRefIndex{byTenant: map[string]map[string]struct{}{
			"tenant-1": {hash: {}},
		}},
		MaxAge: 24 * time.Hour,
		Now:    func() time.Time { return now },
	})
	require.NoError(t, err)
	require.NoError(t, j.SweepOnce(context.Background()))

	_, err = os.Stat(kept)
	require.NoError(t, err, "referenced blob must not be deleted even when old")
}

// TestJanitorKeepsEveryBlobWhenRefIndexFails verifies a tenant whose
// draft references cannot be read keeps all of its blobs, even ones old
// enough to be removed, while the next tenant is still swept.
func TestJanitorKeepsEveryBlobWhenRefIndexFails(t *testing.T) {
	id, paths := janitorTestIdentity(t, "tenant-1")
	now := time.Now().UTC()
	oldBlob := writeBlob(t, paths.DraftBlobsDir, mustHash(t, "old-unknown-refs"), []byte("body"), now.Add(-25*time.Hour))
	oldTemp := writeBlob(t, paths.DraftBlobsDir, blobTempPrefix+"abc123", []byte("half"), now.Add(-72*time.Hour))
	otherID, otherPaths := janitorTestIdentity(t, "tenant-2")
	otherOld := writeBlob(t, otherPaths.DraftBlobsDir, mustHash(t, "old-other-orphan"), []byte("body"), now.Add(-25*time.Hour))

	j, err := NewJanitor(JanitorConfig{
		Tenants:  &fakeLister{tenants: []state.TenantIdentity{id, otherID}},
		RefIndex: &fakeRefIndex{errs: map[string]error{"tenant-1": errors.New("ref index unreadable")}},
		MaxAge:   24 * time.Hour,
		Now:      func() time.Time { return now },
	})
	require.NoError(t, err)

	err = j.SweepOnce(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tenant-1")
	assert.FileExists(t, oldBlob, "a blob must survive when its tenant's references are unknown")
	assert.FileExists(t, oldTemp, "nothing is removed for a tenant whose references are unknown")
	assert.NoFileExists(t, otherOld, "other tenants are still swept")
}

// TestJanitorSkipsTenantHoldingItsLocks holds one tenant's sweep lock
// through an independently opened flock, or keeps its ref index locked, as
// the tenant can. The sweep must give up on that tenant after LockWait,
// leave its blobs alone and still sweep the next tenant.
func TestJanitorSkipsTenantHoldingItsLocks(t *testing.T) {
	for _, held := range []string{"sweep", "refs"} {
		t.Run(held, func(t *testing.T) {
			now := time.Now().UTC()
			lockedID, lockedPaths := janitorTestIdentity(t, "tenant-locked")
			lockedOld := writeBlob(t, lockedPaths.DraftBlobsDir, mustHash(t, "locked-orphan"), []byte("body"), now.Add(-48*time.Hour))
			otherID, otherPaths := janitorTestIdentity(t, "tenant-other")
			otherOld := writeBlob(t, otherPaths.DraftBlobsDir, mustHash(t, "other-orphan"), []byte("body"), now.Add(-48*time.Hour))
			refs := &fakeRefIndex{}
			if held == "sweep" {
				lock, err := os.OpenFile(filepath.Join(lockedPaths.DraftBlobsDir, sweepLockName), os.O_CREATE|os.O_RDWR, 0o600)
				require.NoError(t, err)
				defer lock.Close()
				fd, err := safeFD(lock)
				require.NoError(t, err)
				require.NoError(t, syscall.Flock(fd, syscall.LOCK_EX))
				defer func() { require.NoError(t, syscall.Flock(fd, syscall.LOCK_UN)) }()
			} else {
				refs.locked = map[string]bool{"tenant-locked": true}
			}

			j, err := NewJanitor(JanitorConfig{
				Tenants:  &fakeLister{tenants: []state.TenantIdentity{lockedID, otherID}},
				RefIndex: refs,
				MaxAge:   24 * time.Hour,
				LockWait: 100 * time.Millisecond,
				Now:      func() time.Time { return now },
			})
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() { done <- j.SweepOnce(context.Background()) }()
			var sweepErr error
			select {
			case sweepErr = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("a tenant holding its lock stalled the sweep")
			}

			require.Error(t, sweepErr)
			assert.ErrorIs(t, sweepErr, context.DeadlineExceeded)
			assert.Contains(t, sweepErr.Error(), "tenant-locked")
			assert.NotContains(t, sweepErr.Error(), "tenant-other", "the next tenant's sweep must not fail")
			assert.FileExists(t, lockedOld, "nothing is removed for a tenant the sweep skipped")
			assert.NoFileExists(t, otherOld, "the next tenant is still swept")
		})
	}
}

// TestHoldBlobsKeepsBlobsFromSweep holds an old blob no draft references,
// as a draft save does until its references are written. The sweep waits
// for the hold, and a hash with no blob on disk is refused.
func TestHoldBlobsKeepsBlobsFromSweep(t *testing.T) {
	id, paths := janitorTestIdentity(t, "tenant-1")
	hash := mustHash(t, "held")
	held := writeBlob(t, paths.DraftBlobsDir, hash, []byte("held"), time.Now().Add(-48*time.Hour))
	_, err := HoldBlobs(context.Background(), paths, id, []string{hash, mustHash(t, "absent")})
	require.ErrorIs(t, err, ErrBlobMissing)

	release, err := HoldBlobs(context.Background(), paths, id, []string{hash})
	require.NoError(t, err)
	j, err := NewJanitor(JanitorConfig{
		Tenants:  &fakeLister{tenants: []state.TenantIdentity{id}},
		RefIndex: &fakeRefIndex{},
	})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, j.SweepOnce(ctx), context.DeadlineExceeded)
	assert.FileExists(t, held, "a held blob must survive the sweep")

	require.NoError(t, release())
	require.NoError(t, j.SweepOnce(context.Background()))
	assert.NoFileExists(t, held, "the blob is swept once the hold ends")
}

// TestJanitorKeepsFreshBlobs verifies a blob 1h old is never removed
// regardless of reference state. This is the safety net that covers
// the race window between blob write and draft index update.
func TestJanitorKeepsFreshBlobs(t *testing.T) {
	id, paths := janitorTestIdentity(t, "tenant-1")
	hash := mustHash(t, "young-and-orphaned")
	now := time.Now().UTC()
	kept := writeBlob(t, paths.DraftBlobsDir, hash, []byte("body"), now.Add(-1*time.Hour))

	j, err := NewJanitor(JanitorConfig{
		Tenants:  &fakeLister{tenants: []state.TenantIdentity{id}},
		RefIndex: &fakeRefIndex{}, // no refs at all
		MaxAge:   24 * time.Hour,
		Now:      func() time.Time { return now },
	})
	require.NoError(t, err)
	require.NoError(t, j.SweepOnce(context.Background()))

	_, err = os.Stat(kept)
	require.NoError(t, err, "fresh blob must not be deleted even when no references exist")
}

// TestJanitorMissingBlobsDirIsNoOp asserts that a tenant whose home
// has never been provisioned (no .draft-blobs/) does not trip the
// sweep. EnsureDAVRoot creates the dir at provisioning time but a
// fresh tenant might land before that runs.
func TestJanitorMissingBlobsDirIsNoOp(t *testing.T) {
	home := t.TempDir()
	id := state.TenantIdentity{
		TenantID: "tenant-fresh",
		Username: "alice@example.com",
		HomeDir:  home,
		UID:      1,
		GID:      1,
	}
	// Deliberately do NOT mkdir .draft-blobs/.

	j, err := NewJanitor(JanitorConfig{
		Tenants:  &fakeLister{tenants: []state.TenantIdentity{id}},
		RefIndex: &fakeRefIndex{},
		MaxAge:   24 * time.Hour,
		Now:      time.Now,
	})
	require.NoError(t, err)
	require.NoError(t, j.SweepOnce(context.Background()), "missing .draft-blobs dir must not error")
}

// TestJanitorIgnoresUnknownFilenames asserts that anything not
// matching the SHA-256 shape under .draft-blobs/ is left alone. The
// janitor is not a general-purpose GC.
func TestJanitorIgnoresUnknownFilenames(t *testing.T) {
	id, paths := janitorTestIdentity(t, "tenant-1")
	stranger := filepath.Join(paths.DraftBlobsDir, "not-a-hash.txt")
	require.NoError(t, os.WriteFile(stranger, []byte("strange"), 0600))
	require.NoError(t, os.Chtimes(stranger, time.Now().Add(-100*time.Hour), time.Now().Add(-100*time.Hour)))

	j, err := NewJanitor(JanitorConfig{
		Tenants:  &fakeLister{tenants: []state.TenantIdentity{id}},
		RefIndex: &fakeRefIndex{},
		MaxAge:   24 * time.Hour,
		Now:      time.Now,
	})
	require.NoError(t, err)
	require.NoError(t, j.SweepOnce(context.Background()))

	_, err = os.Stat(stranger)
	require.NoError(t, err, "unknown filenames must not be touched by the janitor")
}

// TestJanitorReapsStaleTempFiles asserts a stale `blob-.tmp-*` from
// a crashed upload is removed once it exceeds MaxAge, so the disk
// does not leak temp files indefinitely.
func TestJanitorReapsStaleTempFiles(t *testing.T) {
	id, paths := janitorTestIdentity(t, "tenant-1")
	stale := filepath.Join(paths.DraftBlobsDir, "blob-.tmp-abc123")
	require.NoError(t, os.WriteFile(stale, []byte("half"), 0600))
	require.NoError(t, os.Chtimes(stale, time.Now().Add(-72*time.Hour), time.Now().Add(-72*time.Hour)))

	j, err := NewJanitor(JanitorConfig{
		Tenants:  &fakeLister{tenants: []state.TenantIdentity{id}},
		RefIndex: &fakeRefIndex{},
		MaxAge:   24 * time.Hour,
		Now:      time.Now,
	})
	require.NoError(t, err)
	require.NoError(t, j.SweepOnce(context.Background()))

	_, err = os.Stat(stale)
	assert.True(t, os.IsNotExist(err), "stale temp file must be reaped, got err=%v", err)
}

// TestJanitorDoesNotReapFreshTempFiles asserts that a temp file
// younger than MaxAge is left alone so a concurrent upload cannot
// lose its temp file mid-write.
func TestJanitorDoesNotReapFreshTempFiles(t *testing.T) {
	id, paths := janitorTestIdentity(t, "tenant-1")
	fresh := filepath.Join(paths.DraftBlobsDir, "blob-.tmp-abc123")
	require.NoError(t, os.WriteFile(fresh, []byte("half"), 0600))

	j, err := NewJanitor(JanitorConfig{
		Tenants:  &fakeLister{tenants: []state.TenantIdentity{id}},
		RefIndex: &fakeRefIndex{},
		MaxAge:   24 * time.Hour,
		Now:      time.Now,
	})
	require.NoError(t, err)
	require.NoError(t, j.SweepOnce(context.Background()))

	_, err = os.Stat(fresh)
	require.NoError(t, err, "fresh temp file must not be reaped (concurrent upload in flight)")
}

func TestJanitorSweepOnceReturnsTenantErrorsAndContinues(t *testing.T) {
	badHome := t.TempDir()
	badID := state.TenantIdentity{
		TenantID: "tenant-bad",
		Username: "bad",
		HomeDir:  badHome,
		UID:      os.Getuid(),
		GID:      os.Getgid(),
	}
	if badID.UID == 0 {
		badID.UID = 1
	}
	if badID.GID == 0 {
		badID.GID = 1
	}
	badPaths, err := store.PathsFor(badHome)
	require.NoError(t, err)
	require.NoError(t, os.Symlink(t.TempDir(), badPaths.DraftBlobsDir))

	goodID, goodPaths := janitorTestIdentity(t, "tenant-good")
	hash := mustHash(t, "old-good-orphan")
	now := time.Now().UTC()
	old := writeBlob(t, goodPaths.DraftBlobsDir, hash, []byte("body"), now.Add(-25*time.Hour))

	j, err := NewJanitor(JanitorConfig{
		Tenants:  &fakeLister{tenants: []state.TenantIdentity{badID, goodID}},
		RefIndex: &fakeRefIndex{},
		MaxAge:   24 * time.Hour,
		Now:      func() time.Time { return now },
	})
	require.NoError(t, err)

	err = j.SweepOnce(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tenant-bad")
	_, statErr := os.Stat(old)
	assert.True(t, os.IsNotExist(statErr), "sweep should continue after a tenant error, got err=%v", statErr)
}

func TestNewJanitorRequiresTenants(t *testing.T) {
	_, err := NewJanitor(JanitorConfig{})
	require.Error(t, err)
}

// TestNewJanitorRequiresRefIndex refuses a janitor that cannot tell which
// blobs drafts still use: without a ref index every blob past the age cap
// would be removed, including the attachments of live drafts.
func TestNewJanitorRequiresRefIndex(t *testing.T) {
	_, err := NewJanitor(JanitorConfig{
		Tenants: &fakeLister{},
	})
	require.Error(t, err)
}
