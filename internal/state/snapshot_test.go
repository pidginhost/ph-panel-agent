package state

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"
)

func seedStore(t *testing.T, path string) {
	t.Helper()
	s, err := Open(path)
	require.NoError(t, err)
	require.NoError(t, s.Set("agent", "id", []byte("node-123")))
	require.NoError(t, s.Set("fleet", "acme_email", []byte("ops@example.com")))
	require.NoError(t, s.Close())
}

type failAfterWriter struct {
	remaining int
}

func (w *failAfterWriter) Write(p []byte) (int, error) {
	if w.remaining <= 0 {
		return 0, errors.New("writer full")
	}
	if len(p) > w.remaining {
		n := w.remaining
		w.remaining = 0
		return n, errors.New("writer full")
	}
	w.remaining -= len(p)
	return len(p), nil
}

func TestSnapshotToFileProducesReadableConsistentCopy(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "agent.state")
	s, err := Open(src)
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("agent", "id", []byte("node-123")))
	require.NoError(t, s.Set("fleet", "acme_email", []byte("ops@example.com")))

	snap := filepath.Join(dir, "agent.state.snapshot")
	n, err := s.SnapshotToFile(snap)
	require.NoError(t, err)
	assert.Positive(t, n)

	// No temp artifact left behind on success.
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), ".tmp", "temp snapshot must be cleaned up")
	}

	// Snapshot file is 0600.
	info, err := os.Stat(snap)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// The copy is a usable bbolt DB carrying the same data.
	reopened, err := Open(snap)
	require.NoError(t, err)
	defer reopened.Close()
	got, err := reopened.Get("agent", "id")
	require.NoError(t, err)
	assert.Equal(t, []byte("node-123"), got)
}

func TestSnapshotToFileDuringWritesProducesValidCopy(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "agent.state")
	s, err := Open(src)
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("agent", "id", []byte("node-123")))

	started := make(chan struct{})
	stop := make(chan struct{})
	done := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		defer close(done)
		close(started)
		value := byte(0)
		for {
			select {
			case <-stop:
				return
			default:
				if err := s.Set("writer", "counter", []byte{value}); err != nil {
					errCh <- err
					return
				}
				value++
				time.Sleep(time.Millisecond)
			}
		}
	}()
	<-started

	snap := filepath.Join(dir, "agent.state.snapshot")
	_, snapErr := s.SnapshotToFile(snap)
	close(stop)
	<-done
	select {
	case writeErr := <-errCh:
		require.NoError(t, writeErr)
	default:
	}
	require.NoError(t, snapErr)
	require.NoError(t, ValidateSnapshot(snap))

	reopened, err := Open(snap)
	require.NoError(t, err)
	defer reopened.Close()
	got, err := reopened.Get("agent", "id")
	require.NoError(t, err)
	assert.Equal(t, []byte("node-123"), got)
}

func TestSnapshotWritesToWriter(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("agent", "id", []byte("x")))

	var buf bytes.Buffer
	n, err := s.Snapshot(&buf)
	require.NoError(t, err)
	assert.EqualValues(t, buf.Len(), n)
	assert.Positive(t, n)
}

func TestSnapshotReturnsPartialByteCountOnWriterError(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("agent", "id", []byte("x")))

	w := &failAfterWriter{remaining: 1024}
	n, err := s.Snapshot(w)
	require.Error(t, err)
	assert.EqualValues(t, 1024, n)
}

func TestValidateSnapshotRejectsMissing(t *testing.T) {
	err := ValidateSnapshot(filepath.Join(t.TempDir(), "nope"))
	require.Error(t, err)
}

func TestValidateSnapshotRejectsNonBolt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "garbage")
	require.NoError(t, os.WriteFile(p, []byte("not a bolt db"), 0o600))
	err := ValidateSnapshot(p)
	require.Error(t, err)
}

func TestValidateSnapshotRejectsEmptyBolt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "empty.state")
	db, err := bbolt.Open(p, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	err = ValidateSnapshot(p)
	require.Error(t, err, "a bbolt DB with no buckets is not a real agent snapshot")
}

func TestValidateSnapshotAcceptsRealSnapshot(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "agent.state")
	seedStore(t, src)
	s, err := Open(src)
	require.NoError(t, err)
	snap := filepath.Join(dir, "snap")
	_, err = s.SnapshotToFile(snap)
	require.NoError(t, err)
	require.NoError(t, s.Close())

	require.NoError(t, ValidateSnapshot(snap))
}

func TestRestoreFileReplacesStateAndKeepsBackup(t *testing.T) {
	dir := t.TempDir()

	// Build a snapshot from a populated source store.
	srcPath := filepath.Join(dir, "source.state")
	seedStore(t, srcPath)
	s, err := Open(srcPath)
	require.NoError(t, err)
	snap := filepath.Join(dir, "good.snapshot")
	_, err = s.SnapshotToFile(snap)
	require.NoError(t, err)
	require.NoError(t, s.Close())

	// Pre-existing (stale) state at the destination.
	dst := filepath.Join(dir, "agent.state")
	stale, err := Open(dst)
	require.NoError(t, err)
	require.NoError(t, stale.Set("agent", "id", []byte("STALE")))
	require.NoError(t, stale.Close())

	res, err := RestoreFile(dst, snap)
	require.NoError(t, err)
	assert.NotEmpty(t, res.ReplacedPath, "prior state must be preserved for recovery")
	assert.FileExists(t, res.ReplacedPath)

	// Restored state carries the snapshot's data, not the stale value.
	restored, err := Open(dst)
	require.NoError(t, err)
	defer restored.Close()
	got, err := restored.Get("agent", "id")
	require.NoError(t, err)
	assert.Equal(t, []byte("node-123"), got)
}

func TestRestoreFileKeepsPreservedStatePrivate(t *testing.T) {
	dir := t.TempDir()

	srcPath := filepath.Join(dir, "source.state")
	seedStore(t, srcPath)
	s, err := Open(srcPath)
	require.NoError(t, err)
	snap := filepath.Join(dir, "good.snapshot")
	_, err = s.SnapshotToFile(snap)
	require.NoError(t, err)
	require.NoError(t, s.Close())

	dst := filepath.Join(dir, "agent.state")
	stale, err := Open(dst)
	require.NoError(t, err)
	require.NoError(t, stale.Set("agent", "id", []byte("STALE")))
	require.NoError(t, stale.Close())
	require.NoError(t, os.Chmod(dst, 0o644), "simulate an over-permissive state file from disk drift")

	res, err := RestoreFile(dst, snap)
	require.NoError(t, err)
	require.NotEmpty(t, res.ReplacedPath)

	info, err := os.Stat(res.ReplacedPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "preserved state contains secrets")

	preserved, err := Open(res.ReplacedPath)
	require.NoError(t, err)
	defer preserved.Close()
	got, err := preserved.Get("agent", "id")
	require.NoError(t, err)
	assert.Equal(t, []byte("STALE"), got)
}

func TestRestoreFileRejectsDirectoryStatePath(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "source.state")
	seedStore(t, srcPath)
	s, err := Open(srcPath)
	require.NoError(t, err)
	snap := filepath.Join(dir, "good.snapshot")
	_, err = s.SnapshotToFile(snap)
	require.NoError(t, err)
	require.NoError(t, s.Close())

	dst := filepath.Join(dir, "agent.state")
	require.NoError(t, os.Mkdir(dst, 0o700))
	marker := filepath.Join(dst, "marker")
	require.NoError(t, os.WriteFile(marker, []byte("keep"), 0o600))

	res, err := RestoreFile(dst, snap)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "directory")
	assert.Empty(t, res.ReplacedPath)
	assert.DirExists(t, dst)
	assert.FileExists(t, marker)
	assert.NoFileExists(t, dst+".replaced")
}

func TestRestoreFileRejectsSymlinkStatePath(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "source.state")
	seedStore(t, srcPath)
	s, err := Open(srcPath)
	require.NoError(t, err)
	snap := filepath.Join(dir, "good.snapshot")
	_, err = s.SnapshotToFile(snap)
	require.NoError(t, err)
	require.NoError(t, s.Close())

	realState := filepath.Join(dir, "real-agent.state")
	stale, err := Open(realState)
	require.NoError(t, err)
	require.NoError(t, stale.Set("agent", "id", []byte("STALE")))
	require.NoError(t, stale.Close())
	linkState := filepath.Join(dir, "agent.state")
	if err := os.Symlink(realState, linkState); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	res, err := RestoreFile(linkState, snap)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symlink")
	assert.Empty(t, res.ReplacedPath)
	linkTarget, err := os.Readlink(linkState)
	require.NoError(t, err)
	assert.Equal(t, realState, linkTarget)
	assert.NoFileExists(t, linkState+".replaced")
}

func TestRestoreFileIntoFreshPath(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "source.state")
	seedStore(t, srcPath)
	s, err := Open(srcPath)
	require.NoError(t, err)
	snap := filepath.Join(dir, "good.snapshot")
	_, err = s.SnapshotToFile(snap)
	require.NoError(t, err)
	require.NoError(t, s.Close())

	dst := filepath.Join(dir, "sub", "agent.state") // parent dir does not exist yet
	res, err := RestoreFile(dst, snap)
	require.NoError(t, err)
	assert.Empty(t, res.ReplacedPath, "nothing to preserve when destination was absent")
	assert.FileExists(t, dst)
}

func TestRestoreFileRefusesWhileAgentRunning(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "agent.state")

	// Simulate the running agent holding the exclusive bbolt lock.
	live, err := Open(dst)
	require.NoError(t, err)
	defer live.Close()

	snap := filepath.Join(dir, "snap")
	srcPath := filepath.Join(dir, "source.state")
	seedStore(t, srcPath)
	src, err := Open(srcPath)
	require.NoError(t, err)
	_, err = src.SnapshotToFile(snap)
	require.NoError(t, err)
	require.NoError(t, src.Close())

	_, err = RestoreFile(dst, snap)
	require.Error(t, err, "must refuse to restore over a running agent")
}

func TestStateLockedDetectsLiveLockAndIgnoresUnlockedFiles(t *testing.T) {
	dir := t.TempDir()

	cases := []struct {
		name  string
		setup func(t *testing.T, path string) func()
		want  bool
	}{
		{
			name: "missing",
			setup: func(t *testing.T, path string) func() {
				t.Helper()
				return func() {}
			},
			want: false,
		},
		{
			name: "unlocked",
			setup: func(t *testing.T, path string) func() {
				t.Helper()
				seedStore(t, path)
				return func() {}
			},
			want: false,
		},
		{
			name: "locked",
			setup: func(t *testing.T, path string) func() {
				t.Helper()
				live, err := Open(path)
				require.NoError(t, err)
				return func() { require.NoError(t, live.Close()) }
			},
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".state")
			cleanup := tc.setup(t, path)
			defer cleanup()

			got, err := stateLocked(path)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestRestoreFileRejectsBadSnapshot(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad")
	require.NoError(t, os.WriteFile(bad, []byte("junk"), 0o600))

	_, err := RestoreFile(filepath.Join(dir, "agent.state"), bad)
	require.Error(t, err)
}

func TestRunSnapshotterWritesPeriodically(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.Set("agent", "id", []byte("node-9")))

	snap := filepath.Join(dir, "agent.state.snapshot")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		RunSnapshotter(ctx, s, snap, 20*time.Millisecond)
		close(done)
	}()

	require.Eventually(t, func() bool {
		_, statErr := os.Stat(snap)
		return statErr == nil
	}, 2*time.Second, 10*time.Millisecond, "snapshotter must produce a snapshot file")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunSnapshotter did not return after ctx cancel")
	}

	require.NoError(t, ValidateSnapshot(snap))
}

func TestRunSnapshotterCancelAfterStoreCloseReturns(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	require.NoError(t, s.Set("agent", "id", []byte("node-9")))

	snap := filepath.Join(dir, "agent.state.snapshot")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		RunSnapshotter(ctx, s, snap, time.Hour)
		close(done)
	}()

	require.NoError(t, s.Close())
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunSnapshotter did not return after ctx cancel")
	}
}

// TestStartSnapshotterStopWritesFinalSnapshot: the agent closes its store on
// shutdown, so stop must not return until the final snapshot has read the
// store. A detached goroutine lost that race and logged "database not open"
// on every shutdown, leaving the last periodic copy as the only snapshot.
func TestStartSnapshotterStopWritesFinalSnapshot(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	require.NoError(t, s.Set("agent", "id", []byte("node-9")))

	snap := filepath.Join(dir, "agent.state.snapshot")
	stop := StartSnapshotter(context.Background(), s, snap, time.Hour)
	require.NoError(t, s.Set("agent", "written_before_stop", []byte("yes")))
	stop()
	require.NoError(t, s.Close())

	require.NoError(t, ValidateSnapshot(snap), "stop must leave the final snapshot on disk")
	copyStore, err := Open(snap)
	require.NoError(t, err)
	defer copyStore.Close()
	got, err := copyStore.Get("agent", "written_before_stop")
	require.NoError(t, err)
	assert.Equal(t, []byte("yes"), got, "the final snapshot must include writes made before stop")
	leftovers, err := filepath.Glob(filepath.Join(dir, ".agent-state-snapshot-*"))
	require.NoError(t, err)
	assert.Empty(t, leftovers, "no temporary snapshot file may be left behind")
	stop() // idempotent
}

func TestStartSnapshotterConcurrentStop(t *testing.T) {
	for _, tc := range []struct {
		name         string
		interval     time.Duration
		cancelParent bool
		blockRename  bool
		wantSnapshot bool
	}{
		{name: "enabled", interval: time.Hour, wantSnapshot: true},
		{name: "canceled parent", interval: time.Hour, cancelParent: true, wantSnapshot: true},
		{name: "disabled"},
		{name: "negative interval", interval: -time.Second},
		{name: "write failure", interval: time.Hour, blockRename: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s, err := Open(filepath.Join(dir, "agent.state"))
			require.NoError(t, err)
			defer s.Close()
			require.NoError(t, s.Set("agent", "id", []byte("node-9")))
			snap := filepath.Join(dir, "agent.snapshot")
			if tc.blockRename {
				require.NoError(t, os.Mkdir(snap, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(snap, "keep"), []byte("original"), 0o600))
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancelParent {
				cancel()
			}
			stop := StartSnapshotter(ctx, s, snap, tc.interval)
			defer stop()
			var callers sync.WaitGroup
			for range 16 {
				callers.Go(stop)
			}
			done := make(chan struct{})
			go func() {
				callers.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("concurrent stop calls did not return")
			}
			switch {
			case tc.wantSnapshot:
				require.NoError(t, ValidateSnapshot(snap))
			case tc.blockRename:
				got, err := os.ReadFile(filepath.Join(snap, "keep"))
				require.NoError(t, err)
				assert.Equal(t, "original", string(got))
			default:
				assert.NoFileExists(t, snap)
			}
			leftovers, err := filepath.Glob(filepath.Join(dir, ".agent-state-snapshot-*"))
			require.NoError(t, err)
			assert.Empty(t, leftovers)
		})
	}
}

// A filename and a lock on one database do not prove that a sibling file
// is disposable. In particular, key paths are configurable and another
// database in the directory can have an active snapshot writer.
func TestOpenPreservesTempLookalikes(t *testing.T) {
	for _, name := range []string{
		".agent-state-snapshot-123.tmp",
		".agent-state-restore-456.tmp",
		".agent-state-preserve-789.tmp",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			key := bytes.Repeat([]byte{7}, stateKeySize)
			require.NoError(t, os.WriteFile(path, key, 0o600))
			s, err := Open(filepath.Join(dir, "agent.state"))
			require.NoError(t, err)
			defer s.Close()
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, key, got)
		})
	}
}

func TestOpenPreservesOtherDatabaseFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".agent-state-snapshot-123.tmp")
	live, err := Open(path)
	require.NoError(t, err)
	defer live.Close()
	require.NoError(t, live.Set("agent", "id", []byte("live")))
	pending, err := os.CreateTemp(dir, snapshotTempPattern)
	require.NoError(t, err)
	defer pending.Close()
	require.NoError(t, live.db.View(func(tx *bbolt.Tx) error {
		_, err := tx.WriteTo(pending)
		return err
	}))

	other, err := Open(filepath.Join(dir, "other.state"))
	require.NoError(t, err)
	defer other.Close()
	assert.FileExists(t, path, "opening another database must not unlink the live database")
	require.NoError(t, pending.Close())
	snapshot := filepath.Join(dir, "live.snapshot")
	require.NoError(t, os.Rename(pending.Name(), snapshot), "the other database's writer must still be able to publish")
	require.NoError(t, ValidateSnapshot(snapshot))
}

func TestExclusiveSnapshotPreservesExistingRecoveryFile(t *testing.T) {
	for _, kind := range []string{"file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			s, err := Open(filepath.Join(dir, "agent.state"))
			require.NoError(t, err)
			defer s.Close()
			require.NoError(t, s.Set("agent", "id", []byte("current")))
			path := filepath.Join(dir, "recovery")
			if kind == "file" {
				require.NoError(t, os.WriteFile(path, []byte("earlier recovery"), 0o600))
			} else {
				require.NoError(t, os.Symlink("missing", path))
			}
			_, err = s.snapshotToFile(path, true)
			require.ErrorIs(t, err, os.ErrExist)
			if kind == "file" {
				got, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, "earlier recovery", string(got))
			} else {
				got, err := os.Readlink(path)
				require.NoError(t, err)
				assert.Equal(t, "missing", got)
			}
			for _, pattern := range []string{snapshotTempPattern, storeSnapshotTempPattern("agent.state")} {
				leftovers, err := filepath.Glob(filepath.Join(dir, pattern))
				require.NoError(t, err)
				assert.Empty(t, leftovers)
			}
		})
	}
}

// syncBuffer is a bytes.Buffer safe for the slog handler and the test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLogs routes the default logger to a buffer for one test.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	logs := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return logs
}

func TestSnapshotTempNameIsUniqueToTheStore(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	defer s.Close()

	assert.Equal(t, ".agent.state.snapshot-*.tmp", s.snapshotTempPattern(dir))
	assert.Equal(t, snapshotTempPattern, s.snapshotTempPattern(t.TempDir()),
		"a snapshot written to another directory must not take a name another store there would remove")
}

// An interrupted snapshot leaves only an incomplete copy of a database whose
// live file is intact, so Open removes this store's own leftovers. Other
// interrupted writers may have left the only copy of state: those files are
// reported for operator review and kept.
func TestOpenRemovesOnlyThisStoresIncompleteSnapshots(t *testing.T) {
	dir := t.TempDir()
	logs := captureLogs(t)
	own := []string{".agent.state.snapshot-123.tmp", ".agent.state.snapshot-4294967295.tmp"}
	review := []string{".agent-state-snapshot-1.tmp", ".agent-state-restore-2.tmp", ".agent-state-preserve-3.tmp"}
	unrelated := []string{
		".agent.state.snapshot-12a.tmp",
		".agent.state.snapshot-.tmp",
		".agent.state.snapshot-1.tmp.keep",
		".other.state.snapshot-5.tmp",
		"agent.state.snapshot",
		"agent.state.replaced",
	}
	for _, name := range append(append(append([]string{}, own...), review...), unrelated...) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600))
	}
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".agent.state.snapshot-7.tmp"), 0o700))
	target := filepath.Join(t.TempDir(), "target")
	require.NoError(t, os.WriteFile(target, []byte("target"), 0o600))
	link := filepath.Join(dir, ".agent.state.snapshot-8.tmp")
	require.NoError(t, os.Symlink(target, link))

	s, err := Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	defer s.Close()

	for _, name := range own {
		assert.NoFileExists(t, filepath.Join(dir, name))
	}
	for _, name := range append(append([]string{}, review...), unrelated...) {
		assert.FileExists(t, filepath.Join(dir, name))
	}
	assert.DirExists(t, filepath.Join(dir, ".agent.state.snapshot-7.tmp"))
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink, "a link is never followed or removed")
	assert.FileExists(t, target)

	out := logs.String()
	for _, name := range review {
		assert.Contains(t, out, filepath.Join(dir, name))
	}
	assert.Equal(t, len(review), strings.Count(out, "needs operator review"), out)
	for _, name := range unrelated {
		assert.NotContains(t, out, filepath.Join(dir, name))
	}
}

func TestOpenRemovesIncompleteSnapshotsOnlyAfterTakingTheLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.state")
	live, err := Open(path)
	require.NoError(t, err)
	// The store holding the lock may still be writing this snapshot.
	inUse := filepath.Join(dir, ".agent.state.snapshot-1.tmp")
	require.NoError(t, os.WriteFile(inUse, []byte("in use"), 0o600))

	opened := make(chan *Store, 1)
	go func() {
		s, err := Open(path)
		assert.NoError(t, err)
		opened <- s
	}()
	select {
	case s := <-opened:
		if s != nil {
			_ = s.Close()
		}
		t.Fatal("second Open returned while the first store held the lock")
	case <-time.After(200 * time.Millisecond):
	}
	assert.FileExists(t, inUse)

	require.NoError(t, live.Close())
	s := <-opened
	require.NotNil(t, s)
	defer s.Close()
	assert.NoFileExists(t, inUse)
}
