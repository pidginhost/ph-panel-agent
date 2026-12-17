package backup_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/backup"
	"github.com/pidginhost/ph-panel-agent/internal/backupcfg"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

// The live backup source tests run real restic against a local repository as
// root. They create a system account and a directory under /home, so run them
// only on a disposable Linux system or container:
//
//	PHPANEL_BACKUP_VIEW_E2E=1 go test -race ./internal/backup -run Live -count=1
const viewE2EEnv = "PHPANEL_BACKUP_VIEW_E2E"

func requireViewE2E(t *testing.T) {
	t.Helper()
	if os.Getenv(viewE2EEnv) != "1" {
		t.Skipf("set %s=1 as root on a disposable Linux system with restic installed", viewE2EEnv)
	}
	if os.Geteuid() != 0 {
		t.Fatalf("%s needs root", viewE2EEnv)
	}
	_, err := exec.LookPath("restic")
	require.NoError(t, err, "restic must be installed")
}

type liveRepo struct {
	runner *backup.Runner
	env    []string
}

// newLiveRepo builds a runner with the real executor over a fresh local
// restic repository.
func newLiveRepo(t *testing.T) liveRepo {
	t.Helper()
	cfg, _, stage := fixture(t)
	repo := filepath.Join(t.TempDir(), "repo")
	pass := randomHex(t)
	require.NoError(t, cfg.Set(backupcfg.Settings{Enabled: true, RepoURL: repo, RepoPassphrase: pass}))
	r := backup.NewRunner(cfg, platform.NewRealExecutor(), stage)
	_, err := r.InitRepo(t.Context())
	require.NoError(t, err)
	return liveRepo{runner: r, env: []string{"RESTIC_REPOSITORY=" + repo, "RESTIC_PASSWORD=" + pass}}
}

func (l liveRepo) restic(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("restic", args...)
	cmd.Env = l.env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, "restic %v: %s", args, stderr.String())
	return out
}

type liveSnapshot struct {
	ID    string   `json:"id"`
	Paths []string `json:"paths"`
}

func (l liveRepo) snapshots(t *testing.T) []liveSnapshot {
	t.Helper()
	var out []liveSnapshot
	require.NoError(t, json.Unmarshal(l.restic(t, "snapshots", "--json"), &out))
	return out
}

// filesHolding lists the regular files in a snapshot whose content holds
// needle. It reads the snapshot as a tar stream: restoring it would apply
// metadata the test host may refuse.
func (l liveRepo) filesHolding(t *testing.T, id, needle string) []string {
	t.Helper()
	var found []string
	archive := tar.NewReader(bytes.NewReader(l.restic(t, "dump", "--archive", "tar", id, "/")))
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return found
		}
		require.NoError(t, err)
		if header.Typeflag != tar.TypeReg {
			continue
		}
		body, err := io.ReadAll(archive)
		require.NoError(t, err)
		if bytes.Contains(body, []byte(needle)) {
			found = append(found, header.Name)
		}
	}
}

// restore materialises a snapshot in a root-only temporary directory.
func (l liveRepo) restore(t *testing.T, id string) string {
	t.Helper()
	target := t.TempDir()
	l.restic(t, "restore", id, "--target", target)
	return target
}

type liveTenant struct {
	name, home string
	uid, gid   int
}

// newLiveTenant creates a system account that owns a fresh home under /home.
func newLiveTenant(t *testing.T) liveTenant {
	t.Helper()
	name := "phx-e2e-" + randomHex(t)[:8]
	home := filepath.Join("/home", name)
	out, err := exec.Command("useradd", "-M", "-U", "-d", home, "-s", "/usr/sbin/nologin", name).CombinedOutput()
	require.NoError(t, err, "useradd: %s", out)
	t.Cleanup(func() {
		if out, err := exec.Command("userdel", name).CombinedOutput(); err != nil {
			t.Errorf("userdel %s: %v: %s", name, err, out)
		}
	})
	account, err := user.Lookup(name)
	require.NoError(t, err)
	uid, err := strconv.Atoi(account.Uid)
	require.NoError(t, err)
	gid, err := strconv.Atoi(account.Gid)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(home, 0o750))
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(home)) })
	require.NoError(t, os.Chown(home, uid, gid))
	return liveTenant{name: name, home: home, uid: uid, gid: gid}
}

func (lt liveTenant) spec() backup.TenantSpec {
	return backup.TenantSpec{ID: "tenant-" + lt.name, Username: lt.name, HomeDir: lt.home, RetentionClass: "daily"}
}

// writeTenantFile creates a file in the tenant home owned by the tenant.
func (lt liveTenant) writeFile(t *testing.T, rel, body string) {
	t.Helper()
	path := filepath.Join(lt.home, rel)
	require.NoError(t, os.WriteFile(path, []byte(body), 0o640))
	require.NoError(t, os.Lchown(path, lt.uid, lt.gid))
}

func (lt liveTenant) mkdir(t *testing.T, rel string) {
	t.Helper()
	path := filepath.Join(lt.home, rel)
	require.NoError(t, os.Mkdir(path, 0o750))
	require.NoError(t, os.Lchown(path, lt.uid, lt.gid))
}

func (lt liveTenant) symlink(t *testing.T, target, rel string) {
	t.Helper()
	path := filepath.Join(lt.home, rel)
	require.NoError(t, os.Symlink(target, path))
	require.NoError(t, os.Lchown(path, lt.uid, lt.gid))
}

// newRootSecret creates a root-only directory outside every home whose files
// hold a value no tenant may read.
func newRootSecret(t *testing.T, names ...string) (dir, secret string) {
	t.Helper()
	dir, err := os.MkdirTemp("/", "phx-e2e-secret-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	require.NoError(t, os.Chmod(dir, 0o700))
	secret = "root-only-" + randomHex(t)
	for _, name := range names {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(secret), 0o600))
	}
	return dir, secret
}

func randomHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// startRacer runs this test binary as the tenant, swapping home/d and home/l
// until the test ends. The binary is copied where the tenant can execute it.
func startRacer(t *testing.T, lt liveTenant) {
	t.Helper()
	self, err := os.Executable()
	require.NoError(t, err)
	body, err := os.ReadFile(self) // #nosec G304 -- the running test binary
	require.NoError(t, err)
	dir, err := os.MkdirTemp("", "phx-e2e-racer-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	require.NoError(t, os.Chmod(dir, 0o755))
	racer := filepath.Join(dir, "racer")
	require.NoError(t, os.WriteFile(racer, body, 0o755)) // #nosec G306 -- the tenant must execute it

	cmd := exec.Command(racer) // #nosec G204 -- the test's own binary
	cmd.Env = []string{racerEnv + "=" + lt.home}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(lt.uid), Gid: uint32(lt.gid)}} // #nosec G115 -- useradd ids
	require.NoError(t, cmd.Start())
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		t.Fatalf("racer exited early: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	// Only the running case still owes a receive. A racer that dies during
	// the backups invalidates the run even if all snapshots look clean.
	t.Cleanup(func() {
		err := cmd.Process.Kill()
		if err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Fatalf("stop racer: %v", err)
		}
		waitErr := <-exited
		if err != nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Errorf("racer exited during backup: %v", waitErr)
		}
	})
}

// A tenant that swaps a directory in its home for a link to a root-only
// directory while restic walks the home must not get that directory's files
// into its own snapshot. Restic itself guards only the last path component,
// so without the source view this test fails within a few runs.
func TestBackupSymlinkSwapLive(t *testing.T) {
	requireViewE2E(t)
	repo := newLiveRepo(t)
	lt := newLiveTenant(t)

	const files = 200
	names := make([]string, files)
	for i := range names {
		names[i] = fmt.Sprintf("f%03d", i)
	}
	secretDir, secret := newRootSecret(t, names...)
	lt.mkdir(t, "d")
	for _, name := range names {
		lt.writeFile(t, filepath.Join("d", name), "tenant data")
	}
	lt.symlink(t, secretDir, "l")
	startRacer(t, lt)

	for run := range 20 {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		// A backup that meets a swapped entry may fail; either way the
		// repository must not hold the secret.
		_, step, err := repo.runner.Backup(ctx, lt.spec())
		cancel()
		t.Logf("run %d: step=%q err=%v", run, step, err)
	}

	snapshots := repo.snapshots(t)
	require.NotEmpty(t, snapshots, "restic must have written snapshots")
	leaked := 0
	for _, snapshot := range snapshots {
		if found := repo.filesHolding(t, snapshot.ID, secret); len(found) > 0 {
			leaked++
			t.Logf("snapshot %s holds %d root-only files, first %s", snapshot.ID, len(found), found[0])
		}
	}
	assert.Zero(t, leaked, "%d of %d snapshots hold root-only files", leaked, len(snapshots))
}

// Legitimate content backs up exactly as before: links stay links, whatever
// they point at, and unreadable modes do not stop a root reader.
func TestBackupKeepsLinksAndModesLive(t *testing.T) {
	requireViewE2E(t)
	repo := newLiveRepo(t)
	lt := newLiveTenant(t)

	lt.writeFile(t, "a.txt", "hello")
	lt.symlink(t, "/etc/hostname", "absolute")
	lt.symlink(t, "a.txt", "relative")
	lt.symlink(t, "missing", "dangling")
	require.NoError(t, os.Link(filepath.Join(lt.home, "a.txt"), filepath.Join(lt.home, "hard")))
	lt.mkdir(t, "locked")
	lt.writeFile(t, filepath.Join("locked", "inner.txt"), "inner")
	require.NoError(t, os.Chmod(filepath.Join(lt.home, "locked"), 0))

	result, step, err := repo.runner.Backup(t.Context(), lt.spec())
	require.NoError(t, err, "step=%s", step)

	snapshots := repo.snapshots(t)
	require.Len(t, snapshots, 1)
	assert.Contains(t, snapshots[0].Paths, lt.home, "the snapshot must record the home under its own path")
	assert.Equal(t, result.SnapshotID, snapshots[0].ID)

	restored := filepath.Join(repo.restore(t, snapshots[0].ID), lt.home)
	for link, target := range map[string]string{"absolute": "/etc/hostname", "relative": "a.txt", "dangling": "missing"} {
		got, err := os.Readlink(filepath.Join(restored, link))
		require.NoError(t, err, "%s must be restored as a link", link)
		assert.Equal(t, target, got)
	}
	for name, want := range map[string]string{"a.txt": "hello", "hard": "hello", "locked/inner.txt": "inner"} {
		got, err := os.ReadFile(filepath.Join(restored, name)) // #nosec G304 -- the test's own restore target
		require.NoError(t, err)
		assert.Equal(t, want, string(got), name)
	}
}

// Inside the view the kernel refuses a link at any component of a path below
// the home; outside it the same path leads to the root-only file. The view's
// mount never reaches the host's mount table.
func TestSourceViewRefusesLinksLive(t *testing.T) {
	requireViewE2E(t)
	repo := newLiveRepo(t)
	lt := newLiveTenant(t)
	secretDir, secret := newRootSecret(t, "marker")
	lt.symlink(t, secretDir, "l")
	through := filepath.Join(lt.home, "l", "marker")

	// Ask restic to stat the single target for its device before building
	// the archive. Otherwise restic 0.18 can panic while collecting parent
	// metadata before it reports ELOOP. Use the same probe outside the view.
	probe := []string{"backup", "--json", "--one-file-system", through}
	self, err := os.Executable()
	require.NoError(t, err)
	args := append([]string{backup.SourceViewFlag, lt.home, "--"}, probe...)
	view := exec.Command(self, args...) // #nosec G204 -- the test's own binary
	view.Env = repo.env
	out, err := view.CombinedOutput()
	require.Error(t, err, "restic must fail to read through the link: %s", out)
	assert.Contains(t, string(out), "too many levels of symbolic links")
	assert.NotContains(t, string(out), "panic:")
	assert.NotContains(t, string(out), secret)

	repo.restic(t, probe...)
	snapshots := repo.snapshots(t)
	require.Len(t, snapshots, 1, "only the direct read may produce a snapshot")
	assert.NotEmpty(t, repo.filesHolding(t, snapshots[0].ID, secret),
		"outside the view the link leads to the secret, so the test would notice a view that does nothing")

	mountinfo, err := os.ReadFile("/proc/self/mountinfo")
	require.NoError(t, err)
	assert.NotContains(t, string(mountinfo), " "+lt.home+" ", "the view's bind must stay in its own namespace")
}

// The view refuses to start on anything but a real directory at the home.
func TestSourceViewRefusesLinkedHomeLive(t *testing.T) {
	requireViewE2E(t)
	repo := newLiveRepo(t)
	target := t.TempDir()
	home := filepath.Join("/home", "phx-e2e-"+randomHex(t)[:8])
	require.NoError(t, os.Symlink(target, home))
	t.Cleanup(func() { require.NoError(t, os.Remove(home)) })

	_, step, err := repo.runner.Backup(t.Context(), backup.TenantSpec{ID: "tenant-x", Username: filepath.Base(home), HomeDir: home, RetentionClass: "daily"})
	require.Error(t, err)
	assert.Equal(t, "restic_backup", step)
	assert.Contains(t, err.Error(), "is not a directory")
	assert.Empty(t, repo.snapshots(t))
}
