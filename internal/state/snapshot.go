package state

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

// lockProbeTimeout bounds how long a restore waits to learn whether the
// agent still holds the state DB's exclusive lock. bbolt grants the file
// lock to a single process; a live agent therefore makes this probe
// time out, which is exactly how we detect "agent still running".
const lockProbeTimeout = 250 * time.Millisecond

// Temporary files the snapshot, restore and preserve writers create beside
// their destination. A writer killed before its rename or cleanup can leave
// one behind. These names are not unique to one store and a restore or
// preserve leftover can hold the only copy of state, so Open only reports
// them. snapshotTempPattern is also what older agents used for every
// snapshot; snapshots into the store's own directory now use
// storeSnapshotTempPattern.
const (
	snapshotTempPattern = ".agent-state-snapshot-*.tmp"
	restoreTempPattern  = ".agent-state-restore-*.tmp"
	preserveTempPattern = ".agent-state-preserve-*.tmp"
)

// storeSnapshotTempPattern names the temp file of a snapshot of the
// database dbBase written into that database's own directory. Only the
// store at that path creates such names there, and it holds bbolt's
// exclusive lock while the file exists.
func storeSnapshotTempPattern(dbBase string) string {
	return "." + dbBase + ".snapshot-*.tmp"
}

// snapshotTempPattern returns the temp file pattern for a snapshot written
// into dir. A snapshot elsewhere keeps the shared name, which no store
// removes: a database there with the same file name is another store.
func (s *Store) snapshotTempPattern(dir string) string {
	dbDir, dbBase := filepath.Split(s.db.Path())
	if filepath.Clean(dir) == filepath.Clean(dbDir) {
		return storeSnapshotTempPattern(dbBase)
	}
	return snapshotTempPattern
}

// Snapshot writes a consistent point-in-time copy of the state database
// to w and returns the number of bytes written. It runs inside a bbolt
// read transaction, so it is safe to call while the agent is live:
// tx.WriteTo captures a stable view of the DB without blocking writers
// beyond the duration of the copy. Only the process that owns the open
// Store can do this — bbolt's exclusive file lock prevents a second
// process from opening the same DB to copy it.
func (s *Store) Snapshot(w io.Writer) (int64, error) {
	var n int64
	err := s.db.View(func(tx *bbolt.Tx) error {
		written, werr := tx.WriteTo(w)
		n = written
		return werr
	})
	if err != nil {
		return n, fmt.Errorf("snapshot state db: %w", err)
	}
	return n, nil
}

// SnapshotToFile writes a consistent snapshot to path atomically: the
// copy is first written to a sibling temp file, fsync'd, then renamed
// into place, so a crash mid-snapshot can never leave a torn file where
// a good one used to be. The resulting file is mode 0600. Unlike copying
// the live agent.state with a generic file backup (which can capture a
// half-written page), this artifact is always internally consistent and
// safe for node-level backup tooling to ship offsite.
func (s *Store) SnapshotToFile(path string) (int64, error) {
	return s.snapshotToFile(path, false)
}

// exclusive publishes a recovery copy only if its destination is still free.
// A preflight stat alone cannot prevent overwriting a newly placed copy.
func (s *Store) snapshotToFile(path string, exclusive bool) (int64, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("create snapshot directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, s.snapshotTempPattern(dir))
	if err != nil {
		return 0, fmt.Errorf("create snapshot temp file: %w", err)
	}
	tmpName := tmp.Name()
	// Clean up the temp file on any error path; harmless no-op once the
	// rename below has consumed it.
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return 0, fmt.Errorf("chmod snapshot temp file: %w", err)
	}
	n, err := s.Snapshot(tmp)
	if err != nil {
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		return 0, fmt.Errorf("fsync snapshot temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("close snapshot temp file: %w", err)
	}
	if exclusive {
		if err := os.Link(tmpName, path); err != nil {
			return 0, fmt.Errorf("publish recovery snapshot: %w", err)
		}
		if err := os.Remove(tmpName); err != nil {
			return 0, fmt.Errorf("remove recovery snapshot temp file: %w", err)
		}
	} else {
		if err := os.Rename(tmpName, path); err != nil {
			return 0, fmt.Errorf("commit snapshot file: %w", err)
		}
	}
	cleanup = false
	syncDir(dir)
	return n, nil
}

// StartSnapshotter runs RunSnapshotter in the background and returns a stop
// function that cancels it and waits for its final snapshot. Call stop before
// closing the store: a snapshot that starts after Close fails with "database
// not open". stop is safe to call more than once.
func StartSnapshotter(ctx context.Context, s *Store, path string, interval time.Duration) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunSnapshotter(ctx, s, path, interval)
	}()
	return func() {
		cancel()
		<-done
	}
}

// RunSnapshotter writes a consistent snapshot to path every interval
// until ctx is cancelled, then attempts one final best-effort snapshot
// on the way out. Snapshot failures are logged and the loop continues —
// a transient failure must not take the agent down. A non-positive
// interval disables the loop entirely (it returns immediately without
// writing).
func RunSnapshotter(ctx context.Context, s *Store, path string, interval time.Duration) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// Best-effort final snapshot using a background context so a
			// cancelled ctx does not abort the write itself.
			if _, err := s.SnapshotToFile(path); err != nil {
				slog.Warn("final state snapshot failed", "path", path, "error", err)
			}
			return
		case <-ticker.C:
			if _, err := s.SnapshotToFile(path); err != nil {
				slog.Warn("periodic state snapshot failed", "path", path, "error", err)
			}
		}
	}
}

// ValidateSnapshot rejects anything that is not a usable agent state
// snapshot: a missing file, a non-bbolt file, or a bbolt database that
// carries no buckets (and therefore none of the agent's state). It opens
// the file read-only so it never mutates the candidate.
func ValidateSnapshot(path string) error {
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("snapshot file: %w", err)
	}
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true, Timeout: lockProbeTimeout})
	if err != nil {
		return fmt.Errorf("snapshot is not a valid bbolt database: %w", err)
	}
	defer func() { _ = db.Close() }()

	buckets := 0
	if err := db.View(func(tx *bbolt.Tx) error {
		return tx.ForEach(func(_ []byte, _ *bbolt.Bucket) error {
			buckets++
			return nil
		})
	}); err != nil {
		return fmt.Errorf("read snapshot buckets: %w", err)
	}
	if buckets == 0 {
		return errors.New("snapshot contains no buckets; refusing to restore an empty database")
	}
	return nil
}

// RestoreResult reports the outcome of a RestoreFile call.
type RestoreResult struct {
	// ReplacedPath is the location the previous state file was copied to
	// before the restore overwrote it, or "" when no prior state existed.
	// Kept so an operator can recover from a mistaken restore.
	ReplacedPath string
}

// RestoreFile replaces the state database at statePath with the contents
// of snapshotPath. It is an offline operation: it refuses to run while
// the agent still holds the state DB lock, validates the snapshot before
// touching anything, preserves any prior state file, and installs the
// restored copy atomically. The agent must be stopped first.
func RestoreFile(statePath, snapshotPath string) (RestoreResult, error) {
	if err := ValidateSnapshot(snapshotPath); err != nil {
		return RestoreResult{}, err
	}

	dir := filepath.Dir(statePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return RestoreResult{}, fmt.Errorf("create state directory: %w", err)
	}
	hasExisting, err := restorableStateFile(statePath)
	if err != nil {
		return RestoreResult{}, err
	}
	lockDB, locked, err := openStateLockProbe(statePath)
	if err != nil {
		return RestoreResult{}, err
	}
	if locked {
		return RestoreResult{}, fmt.Errorf("state database %s is locked; stop the agent before restoring", statePath)
	}
	if lockDB != nil {
		defer func() { _ = lockDB.Close() }()
	}

	// Stage the restored copy beside the destination so the final rename
	// is atomic and same-filesystem.
	tmp, err := os.CreateTemp(dir, restoreTempPattern)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("create restore temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return RestoreResult{}, fmt.Errorf("chmod restore temp file: %w", err)
	}
	if err := copyFileInto(tmp, snapshotPath, "snapshot"); err != nil {
		return RestoreResult{}, err
	}
	if err := tmp.Sync(); err != nil {
		return RestoreResult{}, fmt.Errorf("fsync restore temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return RestoreResult{}, fmt.Errorf("close restore temp file: %w", err)
	}

	// Preserve a private copy of the existing state before overwriting it.
	// Keep the original file in place until the final rename succeeds, so
	// a failed install never leaves statePath missing.
	replaced := ""
	if hasExisting {
		replaced = statePath + ".replaced"
		if err := copyFileToPath(statePath, replaced); err != nil {
			return RestoreResult{}, fmt.Errorf("preserve current state file: %w", err)
		}
	}

	if err := os.Rename(tmpName, statePath); err != nil {
		return RestoreResult{}, fmt.Errorf("install restored state file: %w", err)
	}
	cleanup = false
	syncDir(dir)
	return RestoreResult{ReplacedPath: replaced}, nil
}

func restorableStateFile(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat current state file: %w", err)
	}
	if info.IsDir() {
		return false, fmt.Errorf("state path %s is a directory; refusing to restore over it", path)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("state path %s is a symlink; refusing to restore over it", path)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("state path %s is not a regular file; refusing to restore over it", path)
	}
	return true, nil
}

// stateLocked reports whether another process (the running agent) holds
// the bbolt lock on path. A missing or unreadable-but-unlocked file is
// not "locked" — only a lock-acquisition timeout counts, since the
// restore is going to overwrite the file regardless.
func stateLocked(path string) (bool, error) {
	db, locked, err := openStateLockProbe(path)
	if db != nil {
		_ = db.Close()
	}
	return locked, err
}

func openStateLockProbe(path string) (*bbolt.DB, bool, error) {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat state file: %w", err)
	}
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true, Timeout: lockProbeTimeout})
	if err != nil {
		if errors.Is(err, bolterrors.ErrTimeout) {
			return nil, true, nil
		}
		// Corrupt or non-bbolt file that is not locked: the restore will
		// replace it, so treat as unlocked.
		return nil, false, nil
	}
	return db, false, nil
}

func copyFileToPath(srcPath, dstPath string) error {
	dir := filepath.Dir(dstPath)
	tmp, err := os.CreateTemp(dir, preserveTempPattern)
	if err != nil {
		return fmt.Errorf("create preserved state temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod preserved state temp file: %w", err)
	}
	if err := copyFileInto(tmp, srcPath, "current state"); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("fsync preserved state temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close preserved state temp file: %w", err)
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return fmt.Errorf("commit preserved state file: %w", err)
	}
	cleanup = false
	syncDir(dir)
	return nil
}

func copyFileInto(dst io.Writer, srcPath, label string) error {
	src, err := os.Open(srcPath) // #nosec G304 -- restore paths are validated by caller before copying
	if err != nil {
		return fmt.Errorf("open %s: %w", label, err)
	}
	defer func() { _ = src.Close() }()
	if _, err := io.Copy(dst, src); err != nil {
		return fmt.Errorf("copy %s: %w", label, err)
	}
	return nil
}

// cleanTempFiles looks at the regular files in dir whose names have the
// form os.CreateTemp gives them. It deletes those matching remove and logs
// those matching review for the operator, keeping them. The caller must
// hold the lock that every writer of a remove name holds while its file
// exists. Links and other non-regular entries are never touched, and
// os.Remove unlinks a name without following it.
func cleanTempFiles(dir, remove string, review ...string) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		slog.Warn("list directory for state temp files", "dir", dir, "error", err)
		return
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		path := filepath.Join(dir, name)
		switch {
		case matchesTempPattern(name, remove):
			if err := os.Remove(path); err != nil {
				slog.Warn("remove incomplete state snapshot", "path", path, "error", err)
				continue
			}
			slog.Info("removed incomplete state snapshot", "path", path)
		case slices.ContainsFunc(review, func(pattern string) bool { return matchesTempPattern(name, pattern) }):
			slog.Warn("temporary file left by an interrupted state or key writer needs operator review; it can hold the only copy of state or key data", "path", path)
		}
	}
}

// matchesTempPattern reports whether name is one os.CreateTemp makes from
// pattern: the text before the "*", a decimal random number, then the text
// after it.
func matchesTempPattern(name, pattern string) bool {
	prefix, suffix, ok := strings.Cut(pattern, "*")
	if !ok || len(name) <= len(prefix)+len(suffix) || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
		return false
	}
	for _, c := range name[len(prefix) : len(name)-len(suffix)] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// syncDir best-effort fsyncs a directory so a rename is durable across a
// power loss. Failure is non-fatal: the rename has already happened and
// most filesystems make it durable without this.
func syncDir(dir string) {
	d, err := os.Open(dir) // #nosec G304 -- internal state directory path
	if err != nil {
		return
	}
	defer func() { _ = d.Close() }()
	_ = d.Sync()
}
