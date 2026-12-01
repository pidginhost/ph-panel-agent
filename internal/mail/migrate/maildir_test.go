package migrate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

type fakeReloader struct {
	dovecotCalls int
	postfixCalls int
	dovecotErr   error
	postfixErr   error
}

func (f *fakeReloader) ReloadDovecot(_ context.Context) error {
	f.dovecotCalls++
	return f.dovecotErr
}

func (f *fakeReloader) ReloadPostfix(_ context.Context) error {
	f.postfixCalls++
	return f.postfixErr
}

func newIdentity(t *testing.T, home string) state.TenantIdentity {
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

func seedLegacyMaildir(t *testing.T, root, domain, local string, files map[string]string) {
	t.Helper()
	for _, sub := range []string{"cur", "new", "tmp"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, domain, local, "Maildir", sub), 0700))
	}
	for name, body := range files {
		require.NoError(t, os.WriteFile(filepath.Join(root, domain, local, "Maildir", name), []byte(body), 0600))
	}
}

func TestMigrateMovesLegacyMaildirIntoTenantHome(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{
		"cur/123.eml": "From: bob\nSubject: hi\n\nhello\n",
		"new/456.eml": "From: carol\n\nworld\n",
	})

	rel := &fakeReloader{}
	r := New(rel).WithLegacyRoot(legacy)

	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeMigrated, res.Outcome)
	assert.Len(t, res.Moved, 1)

	// New tree exists with files
	cur := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur", "123.eml")
	body, err := os.ReadFile(cur)
	require.NoError(t, err)
	assert.Contains(t, string(body), "hello")

	// Legacy tree gone
	_, err = os.Stat(filepath.Join(legacy, "example.com", "alice", "Maildir"))
	assert.True(t, os.IsNotExist(err), "legacy maildir should be removed after migration")

	// Reloader fired
	assert.Equal(t, 1, rel.dovecotCalls)
	assert.Equal(t, 1, rel.postfixCalls)
}

func TestMigrateMergesLingeringLegacyWhenDestinationExists(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/m.eml": "x"})
	require.NoError(t, os.MkdirAll(filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur"), 0700))

	rel := &fakeReloader{}
	r := New(rel).WithLegacyRoot(legacy)
	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeMigrated, res.Outcome)
	assert.Len(t, res.Moved, 1)
	assert.Equal(t, 1, rel.dovecotCalls)

	body, err := os.ReadFile(filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur", "m.eml"))
	require.NoError(t, err)
	assert.Equal(t, "x", string(body))
}

func TestMigrateNoLegacyMaildir(t *testing.T) {
	legacy := t.TempDir() // empty
	home := t.TempDir()
	rel := &fakeReloader{}
	r := New(rel).WithLegacyRoot(legacy)
	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeNoLegacyMaildir, res.Outcome)
}

func TestMigrateAlreadyMigratedWithoutLegacyIsNoOp(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur"), 0700))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "new"), 0700))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "tmp"), 0700))

	rel := &fakeReloader{}
	r := New(rel).WithLegacyRoot(legacy)
	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeAlreadyMigrated, res.Outcome)
	assert.Empty(t, res.Moved)
	assert.Equal(t, 0, rel.dovecotCalls, "no-op migration should not reload services")
}

func TestMigrateRejectsInvalidIdentity(t *testing.T) {
	r := New(nil)
	tests := []struct {
		name string
		id   state.TenantIdentity
	}{
		{
			name: "zero owner",
			id:   state.TenantIdentity{TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: 0, GID: 1001},
		},
		{
			name: "negative owner",
			id:   state.TenantIdentity{TenantID: "t1", Username: "alice", HomeDir: "/home/alice", UID: -1, GID: 1001},
		},
		{
			name: "relative home",
			id:   state.TenantIdentity{TenantID: "t1", Username: "alice", HomeDir: "home/alice", UID: 1001, GID: 1001},
		},
		{
			name: "root home",
			id:   state.TenantIdentity{TenantID: "t1", Username: "alice", HomeDir: "/", UID: 1001, GID: 1001},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := r.Migrate(context.Background(), tt.id, []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
			require.Error(t, res.Err)
			assert.Equal(t, OutcomeFailed, res.Outcome)
		})
	}
}

func TestMigratePropagatesReloaderError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows uid/gid")
	}
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/m.eml": "x"})

	rel := &fakeReloader{dovecotErr: errors.New("dovecot down")}
	r := New(rel).WithLegacyRoot(legacy)
	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	// Reload failure is non-fatal; migration still reports migrated.
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeMigrated, res.Outcome)
}

func TestMigrateContextCancel(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/m.eml": "x"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	r := New(nil).WithLegacyRoot(legacy)
	res := r.Migrate(ctx, newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.Error(t, res.Err)
	assert.Equal(t, OutcomeFailed, res.Outcome)
}

func TestMigrateRejectsInvalidMailboxRef(t *testing.T) {
	r := New(nil).WithLegacyRoot(t.TempDir())
	tests := []struct {
		name string
		ref  MailboxRef
	}{
		{name: "domain traversal", ref: MailboxRef{Domain: "..", LocalPart: "alice"}},
		{name: "local slash", ref: MailboxRef{Domain: "example.com", LocalPart: "a/b"}},
		{name: "local control", ref: MailboxRef{Domain: "example.com", LocalPart: "bad\nname"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := r.Migrate(context.Background(), newIdentity(t, t.TempDir()), []MailboxRef{tt.ref})
			require.Error(t, res.Err)
			assert.Equal(t, OutcomeFailed, res.Outcome)
		})
	}
}

func TestListLegacyMaildirsReturnsEveryCandidateForCallerFiltering(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/alice.eml": "alice"})
	seedLegacyMaildir(t, legacy, "example.net", "bob", map[string]string{"cur/bob.eml": "bob"})

	r := New(nil).WithLegacyRoot(legacy)
	candidates, err := r.ListLegacyMaildirs(context.Background())
	require.NoError(t, err)
	require.Len(t, candidates, 2)

	got := []string{
		candidates[0].Domain + "/" + candidates[0].LocalPart,
		candidates[1].Domain + "/" + candidates[1].LocalPart,
	}
	sort.Strings(got)
	assert.Equal(t, []string{"example.com/alice", "example.net/bob"}, got)

	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeMigrated, res.Outcome)
	assert.Len(t, res.Moved, 1)

	_, err = os.Stat(filepath.Join(legacy, "example.net", "bob", "Maildir", "cur", "bob.eml"))
	require.NoError(t, err, "unselected candidate must remain for the owning tenant's reconciler pass")
	assert.NoFileExists(t, filepath.Join(home, "Maildir", "example.net", "bob", "Maildir", "cur", "bob.eml"))
}

func TestMigrateMergesIntoExistingMailboxHome(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/legacy.eml": "legacy"})

	base := filepath.Join(home, "Maildir", "example.com", "alice")
	require.NoError(t, os.MkdirAll(filepath.Join(base, "Maildir", "cur"), 0700))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "Maildir", "new"), 0700))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "Maildir", "tmp"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(base, ".phpanel-autoresponder.sieve"), []byte("keep"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(base, "Maildir", "cur", "live.eml"), []byte("live"), 0600))

	r := New(nil).WithLegacyRoot(legacy)
	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeMigrated, res.Outcome)

	for _, name := range []string{"legacy.eml", "live.eml"} {
		_, err := os.Stat(filepath.Join(base, "Maildir", "cur", name))
		require.NoError(t, err)
	}
	body, err := os.ReadFile(filepath.Join(base, ".phpanel-autoresponder.sieve"))
	require.NoError(t, err)
	assert.Equal(t, "keep", string(body))
}

func TestMigrateFailsOnDestinationFileConflict(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/conflict.eml": "legacy"})

	base := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(base, "cur"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(base, "cur", "conflict.eml"), []byte("live"), 0600))

	r := New(nil).WithLegacyRoot(legacy)
	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.Error(t, res.Err)
	assert.Equal(t, OutcomeFailed, res.Outcome)

	body, err := os.ReadFile(filepath.Join(base, "cur", "conflict.eml"))
	require.NoError(t, err)
	assert.Equal(t, "live", string(body))
	assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "conflict.eml"))
}

func TestMigrateRejectsSymlinkedMailboxRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink behavior differs on windows")
	}
	legacy := t.TempDir()
	home := t.TempDir()
	outside := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/message.eml": "body"})
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "Maildir")))

	r := New(nil).WithLegacyRoot(legacy)
	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.Error(t, res.Err)
	assert.Equal(t, OutcomeFailed, res.Outcome)

	assert.NoDirExists(t, filepath.Join(outside, "example.com"))
	assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "message.eml"))
}

func TestMigrateExistingDestinationConflictDoesNotExposePartialLegacyFiles(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{
		"cur/001-new.eml":      "new",
		"cur/999-conflict.eml": "legacy",
	})

	base := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(base, "cur"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(base, "cur", "999-conflict.eml"), []byte("live"), 0600))

	r := New(nil).WithLegacyRoot(legacy)
	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.Error(t, res.Err)
	assert.Equal(t, OutcomeFailed, res.Outcome)

	assert.NoFileExists(t, filepath.Join(base, "cur", "001-new.eml"))
	body, err := os.ReadFile(filepath.Join(base, "cur", "999-conflict.eml"))
	require.NoError(t, err)
	assert.Equal(t, "live", string(body))
	assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "001-new.eml"))
	assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "999-conflict.eml"))
}

func TestMigrateCleansStaleTempFromCrashedRun(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/current.eml": "current"})

	stale := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir.migrating", "cur")
	require.NoError(t, os.MkdirAll(stale, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(stale, "stale.eml"), []byte("stale"), 0600))

	r := New(nil).WithLegacyRoot(legacy)
	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeMigrated, res.Outcome)

	assert.NoFileExists(t, filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur", "stale.eml"))
	body, err := os.ReadFile(filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur", "current.eml"))
	require.NoError(t, err)
	assert.Equal(t, "current", string(body))
}

func TestMigrateSurfacesUnsupportedSymlinkWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink behavior differs on windows")
	}
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/message.eml": "message"})
	require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "passwd-link")))

	r := New(nil).WithLegacyRoot(legacy)
	res := r.Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeMigrated, res.Outcome)
	require.NotEmpty(t, res.Warnings)
	assert.Contains(t, res.Warnings[0].Message, "symlink")
	assert.NoFileExists(t, filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur", "passwd-link"))
	assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "passwd-link"), "legacy is retained when unsupported entries were skipped")
}

func setTestHook(t *testing.T, hook func(stage, path string)) {
	t.Helper()
	testHook = hook
	t.Cleanup(func() { testHook = nil })
}

// The temp tree sits in the tenant-owned mailbox home, so the tenant can move
// it aside and put its own in place, with a link where the agent is about to
// write a message. Root must keep writing into the tree it created, never
// through the tenant's link, and must not commit the substitute.
func TestMigrateWritesTheTempTreeThroughItsDescriptor(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/msg.eml": "legacy mail"})
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.WriteFile(victim, []byte("victim"), 0o600))
	setTestHook(t, func(stage, path string) {
		if stage != stageTempReady {
			return
		}
		temp := filepath.Join(path, "Maildir.migrating")
		if _, err := os.Lstat(temp); err == nil {
			require.NoError(t, os.Rename(temp, filepath.Join(path, "moved-aside")))
		}
		require.NoError(t, os.MkdirAll(filepath.Join(temp, "cur"), 0o700))
		require.NoError(t, os.Symlink(victim, filepath.Join(temp, "cur", "msg.eml")))
	})

	res := New(nil).WithLegacyRoot(legacy).Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	body, err := os.ReadFile(victim)
	require.NoError(t, err)
	assert.Equal(t, "victim", string(body), "root wrote through a link in the tenant's substitute temp tree")
	assert.Error(t, res.Err, "a temp tree the tenant replaced must not be committed")
	assert.Equal(t, OutcomeFailed, res.Outcome)
	assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "msg.eml"))
}

// A destination file the tenant swaps for a FIFO after it was checked must
// fail the comparison at once. The migration runs at agent startup before
// gRPC is served, so an open that blocks would keep the agent down.
func TestMigrateComparesWithoutBlockingOnAFIFO(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/empty.eml": ""})
	base := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(base, "cur"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(base, "cur", "empty.eml"), nil, 0o600))
	fifo := filepath.Join(base, "cur", "empty.eml")
	setTestHook(t, func(stage, path string) {
		if stage != stageCompare || path != fifo {
			return
		}
		require.NoError(t, os.Remove(path))
		require.NoError(t, syscall.Mkfifo(path, 0o600))
	})

	done := make(chan Result, 1)
	go func() {
		done <- New(nil).WithLegacyRoot(legacy).Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	}()
	select {
	case res := <-done:
		require.Error(t, res.Err)
		assert.Equal(t, OutcomeFailed, res.Outcome)
	case <-time.After(10 * time.Second):
		// Release the blocked reader so the goroutine can finish.
		if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			require.NoError(t, w.Close())
		}
		<-done
		t.Fatal("the migration blocked opening a FIFO in the tenant Maildir")
	}
	assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "empty.eml"))
}

// After the temp tree is renamed into place the tenant can swap the Maildir
// entry for its own directory holding a hard link to a root-owned file. The
// ownership handover must reach only the directories the agent created.
func TestMigrateHandsOverOnlyTheTreeItWrote(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to observe ownership changes; covered by the Linux root container")
	}
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/msg.eml": "mail"})
	victim := filepath.Join(t.TempDir(), "shadow")
	require.NoError(t, os.WriteFile(victim, []byte("root only"), 0o600))
	setTestHook(t, func(stage, path string) {
		if stage != stageCommitted {
			return
		}
		maildir := filepath.Join(path, "Maildir")
		require.NoError(t, os.Rename(maildir, filepath.Join(path, "moved-aside")))
		require.NoError(t, os.MkdirAll(filepath.Join(maildir, "cur"), 0o700))
		require.NoError(t, os.Link(victim, filepath.Join(maildir, "cur", "shadow")))
	})

	res := New(nil).WithLegacyRoot(legacy).Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	assert.Error(t, res.Err, "a Maildir the tenant replaced after the commit must not be handed over")

	info, err := os.Stat(victim)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, uint32(0), st.Uid, "root chowned a file the tenant hard-linked into the Maildir")
	assert.Equal(t, uint32(0), st.Gid)
	assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "msg.eml"))
}

// Merging into an existing Maildir moves each message into the destination
// directory the agent opened. A tenant that swaps that directory for a link
// between two messages must not steer root's rename out of its tree.
func TestMigrateMergesThroughTheDestinationDescriptor(t *testing.T) {
	legacy := t.TempDir()
	home := t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/new.eml": "new"})
	base := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(base, "cur"), 0o700))
	outside := t.TempDir()
	swapped := false
	setTestHook(t, func(stage, path string) {
		if stage != stageMove || path != filepath.Join(base, "cur") || swapped {
			return
		}
		swapped = true
		require.NoError(t, os.Rename(path, filepath.Join(base, "cur-aside")))
		require.NoError(t, os.Symlink(outside, path))
	})

	New(nil).WithLegacyRoot(legacy).Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.True(t, swapped, "the merge never reached the destination directory")
	assert.NoFileExists(t, filepath.Join(outside, "new.eml"), "root moved a message through the tenant's link")
}

// A tenant whose home is missing still gets its mail: the home is created in
// its existing parent, as the system provisioner would, and handed to the
// tenant so Dovecot can reach the Maildir as that user.
func TestMigrateCreatesAMissingHomeForTheTenant(t *testing.T) {
	legacy := t.TempDir()
	home := filepath.Join(t.TempDir(), "alice")
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/msg.eml": "mail"})
	id := newIdentity(t, home)

	res := New(nil).WithLegacyRoot(legacy).Migrate(context.Background(), id, []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeMigrated, res.Outcome)
	assert.FileExists(t, filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur", "msg.eml"))
	info, err := os.Stat(home)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, uint32(id.UID), st.Uid) // #nosec G115 -- test uid from os.Getuid or 1
	assert.Equal(t, uint32(id.GID), st.Gid) // #nosec G115 -- test gid from os.Getgid or 1
}

func TestCopyTreeRejectsUntrustedStaging(t *testing.T) {
	for _, kind := range []string{"tenant owned", "public", "nonempty"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "tenant owned" && os.Geteuid() != 0 {
				t.Skip("requires root to distinguish agent and tenant ownership")
			}
			source, staging := t.TempDir(), t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(source, "message"), []byte("mail"), 0o600))
			require.NoError(t, os.Chmod(staging, 0o700))
			switch kind {
			case "tenant owned":
				require.NoError(t, os.Chown(staging, 1000, 1000))
			case "public":
				require.NoError(t, os.Chmod(staging, 0o755))
			case "nonempty":
				require.NoError(t, os.WriteFile(filepath.Join(staging, "injected"), []byte("unrelated"), 0o600))
			}
			src, err := tenantfs.OpenRoot(source)
			require.NoError(t, err)
			defer func() { require.NoError(t, src.Close()) }()
			dst, err := tenantfs.OpenRoot(staging)
			require.NoError(t, err)
			defer func() { require.NoError(t, dst.Close()) }()
			_, _, err = copyTree(context.Background(), src, dst, newIdentity(t, t.TempDir()))
			require.Error(t, err)
			assert.NoFileExists(t, filepath.Join(staging, "message"))
		})
	}
}

func TestMigrateMergePreservesConcurrentDelivery(t *testing.T) {
	for _, body := range []string{"different mail", "legacy mail"} {
		t.Run(body, func(t *testing.T) {
			legacy, home := t.TempDir(), t.TempDir()
			seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/msg": "legacy mail"})
			cur := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur")
			require.NoError(t, os.MkdirAll(cur, 0o700))
			var delivered os.FileInfo
			setTestHook(t, func(stage, path string) {
				if stage == stageMove && path == cur {
					require.NoError(t, os.WriteFile(filepath.Join(cur, "msg"), []byte(body), 0o600))
					var err error
					delivered, err = os.Stat(filepath.Join(cur, "msg"))
					require.NoError(t, err)
				}
			})
			res := New(nil).WithLegacyRoot(legacy).Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
			require.NotNil(t, delivered)
			after, err := os.Stat(filepath.Join(cur, "msg"))
			require.NoError(t, err)
			assert.True(t, os.SameFile(delivered, after), "a concurrent delivery must never be overwritten")
			if body == "different mail" {
				assert.Error(t, res.Err)
				assert.Equal(t, OutcomeFailed, res.Outcome)
				assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "msg"))
			} else {
				require.NoError(t, res.Err)
			}
		})
	}
}

func TestMigrateRetainsLegacyWhenDestinationMoves(t *testing.T) {
	for _, tc := range []struct {
		name, stage, relative string
		merge                 bool
	}{
		{"merge folder", stageMove, "Maildir/example.com/alice/Maildir/cur", true},
		{"merge mailbox", stageMove, "Maildir/example.com/alice/Maildir", true},
		{"merge ancestor", stageMove, "Maildir/example.com", true},
		{"fresh ancestor", stageCommitted, "Maildir/example.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacy, home := t.TempDir(), t.TempDir()
			seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/msg": "mail"})
			if tc.merge {
				require.NoError(t, os.MkdirAll(filepath.Join(home, "Maildir/example.com/alice/Maildir/cur"), 0o700))
			}
			swapped := false
			setTestHook(t, func(stage, _ string) {
				if stage == tc.stage && !swapped {
					swapped = true
					path := filepath.Join(home, tc.relative)
					require.NoError(t, os.Rename(path, path+"-aside"))
					require.NoError(t, os.Mkdir(path, 0o700))
				}
			})
			res := New(nil).WithLegacyRoot(legacy).Migrate(context.Background(), newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
			require.True(t, swapped)
			assert.Error(t, res.Err)
			assert.Equal(t, OutcomeFailed, res.Outcome)
			assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "msg"))
		})
	}
}

func TestMigrateCancelsDuringMerge(t *testing.T) {
	legacy, home := t.TempDir(), t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/msg": "mail"})
	cur := filepath.Join(home, "Maildir/example.com/alice/Maildir/cur")
	require.NoError(t, os.MkdirAll(cur, 0o700))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	setTestHook(t, func(stage, _ string) {
		if stage == stageMove {
			cancel()
		}
	})
	res := New(nil).WithLegacyRoot(legacy).Migrate(ctx, newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
	assert.ErrorIs(t, res.Err, context.Canceled)
	assert.NoFileExists(t, filepath.Join(cur, "msg"))
	assert.FileExists(t, filepath.Join(legacy, "example.com", "alice", "Maildir", "cur", "msg"))
}

func TestMigrateRetainsLegacyWhenCopyChanges(t *testing.T) {
	for _, kind := range []string{"growing", "truncated", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			legacy, home := t.TempDir(), t.TempDir()
			seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/msg": "mail"})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			setTestHook(t, func(stage, path string) {
				if stage != stageRead {
					return
				}
				switch kind {
				case "growing":
					f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
					require.NoError(t, err)
					_, err = f.WriteString("arrived during copy")
					require.NoError(t, err)
					require.NoError(t, f.Close())
				case "truncated":
					require.NoError(t, os.Truncate(path, 0))
				case "canceled":
					cancel()
				}
			})
			res := New(nil).WithLegacyRoot(legacy).Migrate(ctx, newIdentity(t, home), []MailboxRef{{Domain: "example.com", LocalPart: "alice"}})
			assert.Error(t, res.Err)
			assert.Equal(t, OutcomeFailed, res.Outcome)
			if kind == "canceled" {
				assert.ErrorIs(t, res.Err, context.Canceled)
			}
			assert.FileExists(t, filepath.Join(legacy, "example.com/alice/Maildir/cur/msg"))
			assert.NoFileExists(t, filepath.Join(home, "Maildir/example.com/alice/Maildir/cur/msg"))
		})
	}
}

func TestPreflightComparisonHonorsCancellation(t *testing.T) {
	source, target := t.TempDir(), t.TempDir()
	for _, path := range []string{source, target} {
		require.NoError(t, os.WriteFile(filepath.Join(path, "msg"), []byte(strings.Repeat("mail", 20000)), 0o600))
	}
	src, err := tenantfs.OpenRoot(source)
	require.NoError(t, err)
	defer func() { require.NoError(t, src.Close()) }()
	dst, err := tenantfs.OpenRoot(target)
	require.NoError(t, err)
	defer func() { require.NoError(t, dst.Close()) }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	setTestHook(t, func(stage, _ string) {
		if stage == stageCompare {
			cancel()
		}
	})
	require.ErrorIs(t, preflightMerge(ctx, src, dst), context.Canceled)
}

func TestMigrateRetriesAPartialMerge(t *testing.T) {
	legacy, home := t.TempDir(), t.TempDir()
	seedLegacyMaildir(t, legacy, "example.com", "alice", map[string]string{"cur/a": "first", "cur/b": "second"})
	cur := filepath.Join(home, "Maildir/example.com/alice/Maildir/cur")
	require.NoError(t, os.MkdirAll(cur, 0o700))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	moves := 0
	setTestHook(t, func(stage, _ string) {
		if stage == stageMove {
			moves++
			if moves == 2 {
				cancel()
			}
		}
	})
	runner := New(nil).WithLegacyRoot(legacy)
	id := newIdentity(t, home)
	refs := []MailboxRef{{Domain: "example.com", LocalPart: "alice"}}
	res := runner.Migrate(ctx, id, refs)
	require.ErrorIs(t, res.Err, context.Canceled)
	assert.FileExists(t, filepath.Join(cur, "a"))
	assert.NoFileExists(t, filepath.Join(cur, "b"))
	assert.DirExists(t, filepath.Join(legacy, "example.com/alice/Maildir"))
	setTestHook(t, nil)
	res = runner.Migrate(context.Background(), id, refs)
	require.NoError(t, res.Err)
	assert.Equal(t, OutcomeMigrated, res.Outcome)
	for name, want := range map[string]string{"a": "first", "b": "second"} {
		body, err := os.ReadFile(filepath.Join(cur, name))
		require.NoError(t, err)
		assert.Equal(t, want, string(body))
	}
	assert.NoDirExists(t, filepath.Join(legacy, "example.com/alice/Maildir"))
}
