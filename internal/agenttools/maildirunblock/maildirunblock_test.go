package maildirunblock

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

func TestRunRequiresTenant(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Run([]string{"--mode", "dry-run"}, &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
	assert.Contains(t, errBuf.String(), "--tenant is required")
}

func TestRunRejectsUnknownMode(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Run([]string{"--tenant", "alpha", "--mode", "wipe"}, &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
	assert.Contains(t, errBuf.String(), "--mode must be")
}

func TestRunApplyRequiresArchiveRoot(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Run([]string{"--tenant", "alpha", "--mode", "apply"}, &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
	assert.Contains(t, errBuf.String(), "--archive-root is required")
}

func TestRunRejectsPositionalArgs(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Run([]string{"--tenant", "alpha", "extra"}, &out, &errBuf)
	assert.Equal(t, exitValidationErr, code)
}

func TestIsUnder(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "sub")
	assert.True(t, isUnder(child, root))
	assert.True(t, isUnder(root, root))
	assert.False(t, isUnder(t.TempDir(), root))
}

func TestBuildPlanDiscoversPerMailboxMigratingTree(t *testing.T) {
	home := t.TempDir()
	liveCur := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur")
	migratingCur := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir.migrating", "cur")
	require.NoError(t, os.MkdirAll(liveCur, 0o700))
	require.NoError(t, os.MkdirAll(migratingCur, 0o700))
	require.NoError(t, os.Chmod(migratingCur, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(migratingCur, "new.eml"), []byte("body"), 0o600))

	cfg := writeToolConfig(t, home, "tenant-1")

	plan, err := buildPlan(runConfig{tenant: "tenant-1", configPath: cfg})

	require.NoError(t, err)
	require.Len(t, plan.mailboxes, 1)
	assert.Equal(t, "alice@example.com", plan.mailboxes[0].address)
	require.Len(t, plan.mailboxes[0].mergeFiles, 1)
	assert.Equal(t, filepath.Join("cur", "new.eml"), plan.mailboxes[0].mergeFiles[0].rel)
}

func TestBuildPlanRejectsSymlinkEntries(t *testing.T) {
	home := t.TempDir()
	liveCur := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur")
	migratingCur := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir.migrating", "cur")
	require.NoError(t, os.MkdirAll(liveCur, 0o700))
	require.NoError(t, os.MkdirAll(migratingCur, 0o700))
	require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(migratingCur, "passwd-link")))

	cfg := writeToolConfig(t, home, "tenant-1")

	plan, err := buildPlan(runConfig{tenant: "tenant-1", configPath: cfg})

	require.NoError(t, err)
	require.Len(t, plan.mailboxes, 1)
	require.Len(t, plan.mailboxes[0].conflicts, 1)
	assert.Equal(t, filepath.Join("cur", "passwd-link"), plan.mailboxes[0].conflicts[0].rel)
	assert.Contains(t, plan.mailboxes[0].conflicts[0].reason, "symlink")
}

func TestValidateArchiveRootRejectsTenantHomeAndSymlinkIntoTenantHome(t *testing.T) {
	home := t.TempDir()
	assert.ErrorContains(t, validateArchiveRoot(home, home), "outside tenant home")

	parent := t.TempDir()
	link := filepath.Join(parent, "archive-link")
	require.NoError(t, os.Symlink(home, link))

	err := validateArchiveRoot(filepath.Join(link, "nested"), home)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "must not resolve inside tenant home")
}

func TestRunApplyStartsDovecotOnceAndForceResyncsMailbox(t *testing.T) {
	home := t.TempDir()
	liveCur := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur")
	migratingCur := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir.migrating", "cur")
	require.NoError(t, os.MkdirAll(liveCur, 0o700))
	require.NoError(t, os.MkdirAll(migratingCur, 0o700))
	require.NoError(t, os.Chmod(migratingCur, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(migratingCur, "new.eml"), []byte("body"), 0o600))
	cfg := writeToolConfig(t, home, "tenant-1")
	archiveRoot := filepath.Join(t.TempDir(), "archive")
	auditPath := filepath.Join(t.TempDir(), "audit.log")

	oldRunner := runExternalCommand
	oldNow := nowUTC
	t.Cleanup(func() {
		runExternalCommand = oldRunner
		nowUTC = oldNow
	})
	nowUTC = func() time.Time { return time.Date(2026, 5, 26, 12, 0, 0, 0, time.UTC) }
	var commands []string
	runExternalCommand = func(_ context.Context, command string, args ...string) error {
		commands = append(commands, command+" "+joinArgs(args))
		return nil
	}

	var out, errBuf bytes.Buffer
	code := Run([]string{
		"--tenant", "tenant-1",
		"--mode", "apply",
		"--archive-root", archiveRoot,
		"--audit-log", auditPath,
		"--config", cfg,
	}, &out, &errBuf)

	require.Equal(t, exitOK, code, errBuf.String())
	assert.Equal(t, []string{
		"systemctl stop dovecot",
		"systemctl start dovecot",
		"doveadm force-resync -u alice@example.com *",
	}, commands)
	assert.FileExists(t, filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur", "new.eml"))
	assert.NoDirExists(t, filepath.Join(home, "Maildir", "example.com", "alice", "Maildir.migrating"))
	archiveCur := filepath.Join(archiveRoot, "tenant-1", "20260526T120000Z", "example.com", "alice", "Maildir.migrating", "cur")
	assert.FileExists(t, filepath.Join(archiveCur, "new.eml"))
	info, statErr := os.Stat(archiveCur)
	require.NoError(t, statErr)
	assert.Equal(t, fs.FileMode(0o750), info.Mode().Perm())
}

func joinArgs(args []string) string {
	var out string
	for i, arg := range args {
		if i > 0 {
			out += " "
		}
		out += arg
	}
	return out
}

func writeToolConfig(t *testing.T, home, tenantID string) string {
	t.Helper()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "agent.state")
	store, err := state.Open(statePath)
	require.NoError(t, err)
	require.NoError(t, store.SaveTenantIdentity(state.TenantIdentity{
		TenantID:   tenantID,
		Username:   "alice",
		HomeDir:    home,
		UID:        testUID(),
		GID:        testGID(),
		ResolvedAt: time.Now().UTC(),
	}))
	require.NoError(t, store.Close())
	configPath := filepath.Join(dir, "agent.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte("state:\n  path: "+statePath+"\n"), 0o600))
	return configPath
}

func testUID() int {
	uid := os.Getuid()
	if uid == 0 {
		return 1
	}
	return uid
}

func testGID() int {
	gid := os.Getgid()
	if gid == 0 {
		return 1
	}
	return gid
}

func setTestHook(t *testing.T, hook func(stage, path string)) {
	t.Helper()
	testHook = hook
	t.Cleanup(func() { testHook = nil })
}

// seedUnblockMailbox lays out a live Maildir and a leftover migrating tree for
// alice@example.com under home, the migrating tree holding cur/new.eml.
func seedUnblockMailbox(t *testing.T, home string) (live, migrating string) {
	t.Helper()
	mailbox := filepath.Join(home, "Maildir", "example.com", "alice")
	live = filepath.Join(mailbox, "Maildir")
	migrating = filepath.Join(mailbox, "Maildir.migrating")
	require.NoError(t, os.MkdirAll(filepath.Join(live, "cur"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(migrating, "cur"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(migrating, "cur", "new.eml"), []byte("body"), 0o600))
	return live, migrating
}

// runStubbedApply runs apply mode with systemctl and doveadm stubbed out.
func runStubbedApply(t *testing.T, home string) (int, string) {
	t.Helper()
	cfg := writeToolConfig(t, home, "tenant-1")
	oldRunner := runExternalCommand
	t.Cleanup(func() { runExternalCommand = oldRunner })
	runExternalCommand = func(context.Context, string, ...string) error { return nil }
	var out, errBuf bytes.Buffer
	code := Run([]string{
		"--tenant", "tenant-1",
		"--mode", "apply",
		"--archive-root", filepath.Join(t.TempDir(), "archive"),
		"--audit-log", filepath.Join(t.TempDir(), "audit.log"),
		"--config", cfg,
	}, &out, &errBuf)
	return code, errBuf.String()
}

// A live file the tenant swaps for a FIFO after it was classified must fail
// the comparison at once instead of blocking the operator's tool.
func TestBuildPlanComparesWithoutBlockingOnAFIFO(t *testing.T) {
	home := t.TempDir()
	live, migrating := seedUnblockMailbox(t, home)
	require.NoError(t, os.WriteFile(filepath.Join(migrating, "cur", "same.eml"), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(live, "cur", "same.eml"), nil, 0o600))
	cfg := writeToolConfig(t, home, "tenant-1")
	var fifo string
	setTestHook(t, func(stage, path string) {
		if stage != stageCompare || !strings.HasSuffix(path, filepath.Join("cur", "same.eml")) {
			return
		}
		fifo = path
		require.NoError(t, os.Remove(path))
		require.NoError(t, syscall.Mkfifo(path, 0o600))
	})

	done := make(chan error, 1)
	go func() {
		_, err := buildPlan(runConfig{tenant: "tenant-1", configPath: cfg})
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(10 * time.Second):
		if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			require.NoError(t, w.Close())
		}
		_ = <-done
		t.Fatal("planning blocked opening a FIFO in the live Maildir")
	}
}

// Before a live directory gets its owner and mode, the tenant swaps it for a
// link to a directory outside the tree. Ownership and mode must go to the
// directory the tool created, through its descriptor, never through the link.
func TestApplyOwnsMergedDirsThroughTheirDescriptor(t *testing.T) {
	home := t.TempDir()
	_, migrating := seedUnblockMailbox(t, home)
	require.NoError(t, os.MkdirAll(filepath.Join(migrating, "extra"), 0o700))
	require.NoError(t, os.Chmod(filepath.Join(migrating, "extra"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(migrating, "extra", "x.eml"), []byte("x"), 0o600))
	victim := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.Mkdir(victim, 0o711))
	require.NoError(t, os.Chmod(victim, 0o711))
	swapped := false
	setTestHook(t, func(stage, path string) {
		if stage != stageOwnDir || swapped || !strings.HasSuffix(path, filepath.Join("alice", "Maildir", "extra")) {
			return
		}
		swapped = true
		require.NoError(t, os.Rename(path, path+"-aside"))
		require.NoError(t, os.Symlink(victim, path))
	})

	runStubbedApply(t, home)
	require.True(t, swapped, "apply never reached the merged directory")
	info, err := os.Stat(victim)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o711), info.Mode().Perm(), "root changed the mode of a directory through the tenant's link")
	if os.Geteuid() == 0 {
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, uint32(0), st.Uid, "root chowned a directory through the tenant's link")
	}
}

// Between preparing a live directory and writing a merged file into it, the
// tenant swaps the directory for a link. The file must land in the directory
// the tool holds open, not behind the link.
func TestApplyWritesMergedFilesThroughTheLiveDescriptor(t *testing.T) {
	home := t.TempDir()
	seedUnblockMailbox(t, home)
	outside := t.TempDir()
	swapped := false
	setTestHook(t, func(stage, path string) {
		if stage != stageMergeFile || swapped || !strings.HasSuffix(path, filepath.Join("alice", "Maildir", "cur")) {
			return
		}
		swapped = true
		require.NoError(t, os.Rename(path, path+"-aside"))
		require.NoError(t, os.Symlink(outside, path))
	})

	runStubbedApply(t, home)
	require.True(t, swapped, "apply never reached the merge")
	assert.NoFileExists(t, filepath.Join(outside, "new.eml"), "root wrote a merged file through the tenant's link")
}

// The tenant swaps its mailbox directory for a link to a tree it built
// elsewhere, holding a Maildir.migrating around a file it cannot read. The
// archive must not copy that file, and removal must not reach that tree.
func TestApplyArchivesAndRemovesOnlyTheTenantTree(t *testing.T) {
	home := t.TempDir()
	seedUnblockMailbox(t, home)
	elsewhere := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(elsewhere, "Maildir.migrating", "cur"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(elsewhere, "Maildir.migrating", "cur", "secret"), []byte("root only"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(elsewhere, "Maildir", "cur"), 0o700))
	swap := func(path string) {
		if _, err := os.Lstat(path + "-aside"); err == nil {
			return
		}
		require.NoError(t, os.Rename(path, path+"-aside"))
		require.NoError(t, os.Symlink(elsewhere, path))
	}
	setTestHook(t, func(stage, path string) {
		if (stage == stageArchive || stage == stageRemove) && strings.HasSuffix(path, filepath.Join("example.com", "alice")) {
			swap(path)
		}
	})

	cfg := writeToolConfig(t, home, "tenant-1")
	oldRunner := runExternalCommand
	t.Cleanup(func() { runExternalCommand = oldRunner })
	runExternalCommand = func(context.Context, string, ...string) error { return nil }
	archiveRoot := filepath.Join(t.TempDir(), "archive")
	var out, errBuf bytes.Buffer
	Run([]string{
		"--tenant", "tenant-1",
		"--mode", "apply",
		"--archive-root", archiveRoot,
		"--audit-log", filepath.Join(t.TempDir(), "audit.log"),
		"--config", cfg,
	}, &out, &errBuf)

	secrets := 0
	require.NoError(t, filepath.WalkDir(archiveRoot, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err == nil && d.Name() == "secret" {
			secrets++
		}
		return err
	}))
	assert.Zero(t, secrets, "the archive copied a file from outside the tenant tree")
	assert.FileExists(t, filepath.Join(elsewhere, "Maildir.migrating", "cur", "secret"), "removal followed the tenant's link")
}

func TestApplyPreservesMigratingTreeWhenDirectoriesChange(t *testing.T) {
	for _, target := range []string{"mailbox", "live", "migrating"} {
		t.Run(target, func(t *testing.T) {
			home := t.TempDir()
			live, migrating := seedUnblockMailbox(t, home)
			var replacement string
			setTestHook(t, func(stage, path string) {
				if stage != stageRemove {
					return
				}
				replacement = path
				switch target {
				case "live":
					replacement = live
				case "migrating":
					replacement = migrating
				}
				require.NoError(t, os.Rename(replacement, replacement+"-aside"))
				require.NoError(t, os.Mkdir(replacement, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(replacement, "uncopied.eml"), []byte("keep"), 0o600))
			})
			code, diagnostic := runStubbedApply(t, home)
			require.NotEmpty(t, replacement)
			assert.Equal(t, exitRuntimeErr, code, diagnostic)
			assert.FileExists(t, filepath.Join(replacement, "uncopied.eml"))
			source := migrating
			switch target {
			case "mailbox":
				source = filepath.Join(replacement+"-aside", migratingMaildir)
			case "migrating":
				source = migrating + "-aside"
			}
			assert.FileExists(t, filepath.Join(source, "cur", "new.eml"))
		})
	}
}

func TestApplyPreservesUnarchivedOrUnmergedMail(t *testing.T) {
	for _, change := range []string{"added source", "changed source", "removed live", "changed both copies"} {
		t.Run(change, func(t *testing.T) {
			home := t.TempDir()
			live, migrating := seedUnblockMailbox(t, home)
			setTestHook(t, func(stage, _ string) {
				if stage != stageRemove {
					return
				}
				switch change {
				case "added source":
					require.NoError(t, os.WriteFile(filepath.Join(migrating, "cur", "late.eml"), []byte("late"), 0o600))
				case "changed source":
					require.NoError(t, os.WriteFile(filepath.Join(migrating, "cur", "new.eml"), []byte("changed"), 0o600))
				case "removed live":
					require.NoError(t, os.Remove(filepath.Join(live, "cur", "new.eml")))
				case "changed both copies":
					for _, dir := range []string{live, migrating} {
						require.NoError(t, os.WriteFile(filepath.Join(dir, "cur", "new.eml"), []byte("changed"), 0o600))
					}
				}
			})
			code, diagnostic := runStubbedApply(t, home)
			assert.Equal(t, exitRuntimeErr, code, diagnostic)
			assert.FileExists(t, filepath.Join(migrating, "cur", "new.eml"))
			if change == "added source" || change == "removed live" {
				testHook = nil
				code, diagnostic = runStubbedApply(t, home)
				assert.Equal(t, exitOK, code, diagnostic)
				assert.NoDirExists(t, migrating)
				assert.FileExists(t, filepath.Join(live, "cur", "new.eml"))
			}
		})
	}
}

func TestCopyEntryRejectsSourceChangedDuringCopy(t *testing.T) {
	for _, change := range []string{"grow", "shrink"} {
		t.Run(change, func(t *testing.T) {
			srcPath, dstPath := t.TempDir(), t.TempDir()
			source := filepath.Join(srcPath, "msg")
			require.NoError(t, os.WriteFile(source, []byte("message"), 0o600))
			src, err := tenantfs.OpenRoot(srcPath)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, src.Close()) })
			dst, err := tenantfs.OpenRoot(dstPath)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, dst.Close()) })
			setTestHook(t, func(stage, _ string) {
				if stage == stageRead {
					body := ""
					if change == "grow" {
						body = "message plus appended content"
					}
					require.NoError(t, os.WriteFile(source, []byte(body), 0o600))
				}
			})
			require.Error(t, copyEntry(src, "msg", dst, nil))
			entries, err := os.ReadDir(dstPath)
			require.NoError(t, err)
			assert.Empty(t, entries, "a changed source must not publish a partial copy")
		})
	}
}

func TestHashEntryBoundsReadsToOpenedSize(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "msg")
	require.NoError(t, os.WriteFile(source, []byte("message"), 0o600))
	root, err := tenantfs.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	setTestHook(t, func(stage, _ string) {
		if stage == stageRead {
			f, err := os.OpenFile(source, os.O_WRONLY|os.O_APPEND, 0)
			require.NoError(t, err)
			_, err = io.WriteString(f, " appended")
			require.NoError(t, err)
			require.NoError(t, f.Close())
		}
	})
	_, err = sha256Entry(root, "msg")
	require.Error(t, err)
}

type growingSourceWriter struct {
	source string
	read   int
}

func (w *growingSourceWriter) Write(p []byte) (int, error) {
	w.read += len(p)
	if w.read > len("message") {
		return 0, errors.New("read beyond opening size")
	}
	f, err := os.OpenFile(w.source, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return 0, err
	}
	_, writeErr := io.WriteString(f, "added while reading")
	return len(p), errors.Join(writeErr, f.Close())
}

func TestReadSnapshotDoesNotConsumeAppendedBytes(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "msg")
	require.NoError(t, os.WriteFile(source, []byte("message"), 0o600))
	root, err := tenantfs.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	in, info, err := root.OpenFile("msg")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, in.Close()) })
	w := &growingSourceWriter{source: source}
	require.Error(t, readSnapshot(w, in, info))
	assert.Equal(t, len("message"), w.read, "a growing file must not extend the copy")
}
