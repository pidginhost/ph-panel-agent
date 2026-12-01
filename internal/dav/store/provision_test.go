package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestEnsureDAVRootConcurrentHistoryHandoffPreservesData(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for the tenant ownership handoff")
	}
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprint("existing=", existing), func(t *testing.T) {
			home := t.TempDir()
			id := newProvisionIdentity(t, home)
			paths, err := PathsFor(home)
			require.NoError(t, err)
			if existing {
				require.NoError(t, os.MkdirAll(paths.DAVRoot, 0o700))
				require.NoError(t, os.WriteFile(paths.RecipientHistoryFile, nil, 0o600))
			}
			creatorOpened := make(chan struct{})
			observerOpened := make(chan struct{})
			releaseCreator := make(chan struct{})
			written := make(chan struct{})
			var calls atomic.Int32
			beforeReconcile = func(path string) {
				if filepath.Clean(path) != paths.RecipientHistoryFile {
					return
				}
				switch calls.Add(1) {
				case 1:
					close(creatorOpened)
					<-releaseCreator
				case 2:
					close(observerOpened)
					<-written
				}
			}
			t.Cleanup(func() { beforeReconcile = nil })
			ensure := func(done chan<- error) {
				_, err := EnsureDAVRoot(context.Background(), id)
				done <- err
			}
			creatorDone := make(chan error, 1)
			observerDone := make(chan error, 1)
			go ensure(creatorDone)
			<-creatorOpened
			go ensure(observerDone)
			// Before the fix the observer sees the creator's root-owned inode.
			// With serialization it cannot inspect it until ownership is set.
			select {
			case <-observerOpened:
			case <-time.After(100 * time.Millisecond):
			}
			close(releaseCreator)
			createErr := <-creatorDone
			body := []byte("{\"email_lower\":\"bob@example.org\",\"hit_count\":1}\n")
			writeErr := os.WriteFile(paths.RecipientHistoryFile, body, 0o600)
			close(written)
			observeErr := <-observerDone
			require.NoError(t, createErr)
			require.NoError(t, writeErr)
			require.NoError(t, observeErr)
			got, err := os.ReadFile(paths.RecipientHistoryFile)
			require.NoError(t, err)
			assert.Equal(t, body, got, "a stale owner check must not erase history after a successful provision")
		})
	}
}

func TestEnsureDAVRootRefusesUnsafeHistoryLock(t *testing.T) {
	for _, entry := range []string{"symlink", "fifo", "directory"} {
		t.Run(entry, func(t *testing.T) {
			home := t.TempDir()
			id := newProvisionIdentity(t, home)
			paths, err := PathsFor(home)
			require.NoError(t, err)
			require.NoError(t, os.MkdirAll(paths.DAVRoot, 0o700))
			lock := paths.RecipientHistoryFile + ".lock"
			outside := filepath.Join(t.TempDir(), "must-not-create")
			switch entry {
			case "symlink":
				require.NoError(t, os.Symlink(outside, lock))
			case "fifo":
				require.NoError(t, syscall.Mkfifo(lock, 0o600))
			case "directory":
				require.NoError(t, os.Mkdir(lock, 0o700))
			}
			err = returnsWithin(t, "EnsureDAVRoot", func() error {
				_, err := EnsureDAVRoot(context.Background(), id)
				return err
			})
			require.Error(t, err)
			assert.NoFileExists(t, outside)
			assert.NoFileExists(t, paths.RecipientHistoryFile)
		})
	}
}

func newProvisionIdentity(t *testing.T, home string) state.TenantIdentity {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		uid = 1
	}
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	return state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice",
		HomeDir:    home,
		UID:        uid,
		GID:        gid,
		ResolvedAt: time.Now().UTC(),
	}
}

func TestEnsureDAVRootCreatesEveryDir(t *testing.T) {
	home := t.TempDir()
	paths, err := EnsureDAVRoot(context.Background(), newProvisionIdentity(t, home))
	require.NoError(t, err)

	for _, p := range []string{paths.DAVRoot, paths.CalendarsDir, paths.AddressbooksDir, paths.MetaDir, paths.DraftBlobsDir} {
		fi, err := os.Stat(p)
		require.NoError(t, err)
		assert.True(t, fi.IsDir(), p)
		assert.Equal(t, os.FileMode(0700), fi.Mode().Perm())
	}

	defaultCal := filepath.Join(paths.CalendarsDir, DefaultCalendarSlug)
	defaultBook := filepath.Join(paths.AddressbooksDir, DefaultAddressbookSlug)
	for _, p := range []string{defaultCal, defaultBook} {
		fi, err := os.Stat(p)
		require.NoError(t, err)
		assert.True(t, fi.IsDir(), p)
	}

	fi, err := os.Stat(paths.RecipientHistoryFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), fi.Mode().Perm())
}

func TestEnsureDAVRootIsIdempotent(t *testing.T) {
	home := t.TempDir()
	id := newProvisionIdentity(t, home)
	_, err := EnsureDAVRoot(context.Background(), id)
	require.NoError(t, err)
	_, err = EnsureDAVRoot(context.Background(), id)
	require.NoError(t, err)
}

func TestEnsureDAVRootRepairsExistingPrivateModes(t *testing.T) {
	home := t.TempDir()
	paths, err := PathsFor(home)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(paths.CalendarsDir, 0755))
	require.NoError(t, os.MkdirAll(paths.AddressbooksDir, 0755))
	require.NoError(t, os.MkdirAll(paths.MetaDir, 0755))
	require.NoError(t, os.MkdirAll(paths.DraftBlobsDir, 0755))
	require.NoError(t, os.WriteFile(paths.RecipientHistoryFile, []byte("existing\n"), 0644))

	paths, err = EnsureDAVRoot(context.Background(), newProvisionIdentity(t, home))
	require.NoError(t, err)

	for _, p := range []string{paths.DAVRoot, paths.CalendarsDir, paths.AddressbooksDir, paths.MetaDir, paths.DraftBlobsDir} {
		fi, err := os.Stat(p)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0700), fi.Mode().Perm(), p)
	}
	fi, err := os.Stat(paths.RecipientHistoryFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), fi.Mode().Perm())
}

func TestEnsureDAVRootConcurrentConverges(t *testing.T) {
	home := t.TempDir()
	id := newProvisionIdentity(t, home)
	const goroutines = 64
	var wg sync.WaitGroup
	var errs atomic.Int32
	ready := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ready
			if _, err := EnsureDAVRoot(context.Background(), id); err != nil {
				errs.Add(1)
			}
		}()
	}
	close(ready)
	wg.Wait()
	assert.Equal(t, int32(0), errs.Load())

	// Default collections exist once each.
	paths, _ := PathsFor(home)
	fi, err := os.Stat(filepath.Join(paths.CalendarsDir, DefaultCalendarSlug))
	require.NoError(t, err)
	assert.True(t, fi.IsDir())
}

func TestSeedCollectionCreatesCollectionWhenStaleMarkerExists(t *testing.T) {
	home := t.TempDir()
	id := newProvisionIdentity(t, home)
	paths, err := PathsFor(home)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(paths.CalendarsDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(paths.CalendarsDir, DefaultCalendarSlug+".seeded"), nil, 0600))

	calendars, err := OpenCollections(paths, CalendarsSubdir)
	require.NoError(t, err)
	defer func() { require.NoError(t, calendars.Close()) }()
	require.NoError(t, SeedCollection(calendars, DefaultCalendarSlug, id))

	fi, err := os.Stat(filepath.Join(paths.CalendarsDir, DefaultCalendarSlug))
	require.NoError(t, err)
	assert.True(t, fi.IsDir())
}

func TestEnsureDAVRootRejectsSymlinkDAVRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on some Windows hosts")
	}
	home := t.TempDir()
	outside := t.TempDir()
	paths, err := PathsFor(home)
	require.NoError(t, err)
	require.NoError(t, os.Symlink(outside, paths.DAVRoot))

	_, err = EnsureDAVRoot(context.Background(), newProvisionIdentity(t, home))
	require.Error(t, err)
	assert.NoDirExists(t, filepath.Join(outside, CalendarsSubdir))
}

func TestEnsureDAVRootRejectsSymlinkRecipientHistory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on some Windows hosts")
	}
	home := t.TempDir()
	outside := t.TempDir()
	paths, err := PathsFor(home)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(paths.DAVRoot, 0700))
	target := filepath.Join(outside, "history")
	require.NoError(t, os.WriteFile(target, []byte("outside\n"), 0600))
	require.NoError(t, os.Symlink(target, paths.RecipientHistoryFile))

	_, err = EnsureDAVRoot(context.Background(), newProvisionIdentity(t, home))
	require.Error(t, err)
}

func TestEnsureDAVRootRejectsZeroUID(t *testing.T) {
	id := state.TenantIdentity{TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 0, GID: 1001}
	_, err := EnsureDAVRoot(context.Background(), id)
	require.Error(t, err)
}

func TestEnsureDAVRootRejectsRelativeHome(t *testing.T) {
	id := state.TenantIdentity{TenantID: "t1", Username: "alice", HomeDir: "home/alice", UID: 1001, GID: 1001}
	_, err := EnsureDAVRoot(context.Background(), id)
	require.Error(t, err)
}

func TestEnsureDAVRootContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := EnsureDAVRoot(ctx, newProvisionIdentity(t, t.TempDir()))
	require.Error(t, err)
}
