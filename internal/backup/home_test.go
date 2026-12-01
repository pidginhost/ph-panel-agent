package backup_test

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/backup"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// homeRestore records what the runner hands the tenant's file worker.
type homeRestore struct {
	cred    *tenantcmd.Credential
	homeDir string
	entries map[string]tar.Header
	bodies  map[string]string
	calls   int
	checks  int
}

func (h *homeRestore) check(_ context.Context, cred *tenantcmd.Credential, homeDir string) error {
	h.checks++
	h.cred, h.homeDir = cred, homeDir
	return nil
}

func (h *homeRestore) restore(_ context.Context, cred *tenantcmd.Credential, homeDir string, archive io.Reader) error {
	h.calls++
	h.cred, h.homeDir = cred, homeDir
	h.entries, h.bodies = map[string]tar.Header{}, map[string]string{}
	tr := tar.NewReader(archive)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return err
		}
		h.entries[hdr.Name] = *hdr
		h.bodies[hdr.Name] = string(body)
	}
}

// TestRestoreHandsTheHomeToTheTenantsWorker: the old restore ran
// `rm -rf && mkdir -p && cp -a` as root into the live home, where the tenant
// can swap any entry for a symlink mid-copy. Root now only reads its own
// root-only restore tree and streams it; the tenant's worker writes the home.
func TestRestoreHandsTheHomeToTheTenantsWorker(t *testing.T) {
	r, mock, _, stage := newRecordingRunner(t)
	home := &homeRestore{}
	r.WithHomeRestorerForTest(home.restore).WithHomeCheckerForTest(home.check)
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "restore" {
			target := resticTarget(t, args)
			writeRestoredDump(t, target, stage, "alice", "mariadb", "alice_wp", []byte("-- dump\n"))
			restored := filepath.Join(target, "home", "alice")
			require.NoError(t, os.MkdirAll(filepath.Join(restored, "public_html"), 0o711))
			require.NoError(t, os.WriteFile(filepath.Join(restored, "public_html", "index.php"), []byte("<?php"), 0o640))
			require.NoError(t, os.Link(filepath.Join(restored, "public_html", "index.php"), filepath.Join(restored, "public_html", "same.php")))
			require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(restored, "passwd-link")))
		}
		return platform.CmdResult{}, nil
	}))
	mock.Register("mariadb", platform.CmdResult{}, nil)

	step, err := r.Restore(context.Background(), backup.TenantSpec{
		ID:        "tenant-1",
		Username:  "alice",
		HomeDir:   "/home/alice",
		Databases: []backup.DatabaseRef{{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "tenant-secret"}},
	}, "snap-1")
	require.NoError(t, err, "step=%s", step)

	require.Equal(t, 1, home.checks)
	require.Equal(t, 1, home.calls)
	assert.Equal(t, tenantAccount, home.cred, "the home is written as the tenant, never as root")
	assert.Equal(t, "/home/alice", home.homeDir)
	assert.Equal(t, byte(tar.TypeDir), home.entries["public_html/"].Typeflag)
	assert.Equal(t, int64(0o711), home.entries["public_html/"].Mode)
	assert.Equal(t, "<?php", home.bodies["public_html/index.php"])
	assert.Equal(t, int64(0o640), home.entries["public_html/index.php"].Mode)
	assert.Equal(t, byte(tar.TypeLink), home.entries["public_html/same.php"].Typeflag, "hard links travel as links")
	assert.Equal(t, "public_html/index.php", home.entries["public_html/same.php"].Linkname)
	assert.Equal(t, byte(tar.TypeSymlink), home.entries["passwd-link"].Typeflag, "a snapshot's symlink travels as a link and is never followed by root")
	assert.Equal(t, "/etc/passwd", home.entries["passwd-link"].Linkname)
	for _, c := range mock.History() {
		assert.NotEqual(t, "sh", c.Command, "root must not write into the tenant home")
		assert.NotContains(t, strings.Join(c.Args, " "), "/home/alice", "no root command may name the tenant home")
	}
}

// TestRestoreChecksTheHomeBeforeChangingAnything: the home is written as the
// tenant, so an unresolved account must stop the restore before any database
// is dropped, not after.
func TestRestoreChecksTheHomeBeforeChangingAnything(t *testing.T) {
	for _, tc := range []struct {
		name         string
		account      func(string) (*tenantcmd.Credential, error)
		home         string
		snapshotHome bool
		wantErr      string
	}{
		{"account unresolved", func(string) (*tenantcmd.Credential, error) { return nil, errors.New("unknown user alice") }, "/home/alice", true, "unknown user alice"},
		{"home outside /home", resolveAlice, "/etc", true, "unsafe tenant home dir"},
		{"home missing from the snapshot", resolveAlice, "/home/alice", false, "restored home"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, mock, clients, stage := newRecordingRunner(t)
			r.WithDatabaseClientsForTest(tc.account, nil)
			home := &homeRestore{}
			r.WithHomeRestorerForTest(home.restore).WithHomeCheckerForTest(home.check)
			mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
				if len(args) > 0 && args[0] == "restore" {
					writeRestoredDump(t, resticTarget(t, args), stage, "alice", "mariadb", "alice_wp", []byte("-- dump\n"))
					if tc.snapshotHome {
						require.NoError(t, os.MkdirAll(filepath.Join(resticTarget(t, args), "home", "alice"), 0o750))
					}
				}
				return platform.CmdResult{}, nil
			}))
			mock.Register("mariadb", platform.CmdResult{}, nil)

			step, err := r.Restore(context.Background(), backup.TenantSpec{
				ID:        "tenant-1",
				Username:  "alice",
				HomeDir:   tc.home,
				Databases: []backup.DatabaseRef{{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "p"}},
			}, "snap-1")
			require.Error(t, err)
			assert.Equal(t, "home_apply", step)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Zero(t, home.calls)
			assert.Empty(t, filterPrefix(rootCommands(mock), "mariadb "), "no database may be dropped before the home is checked")
			for _, call := range clients.snapshot() {
				assert.False(t, call.has("--binary-mode"), "no dump may load before the home is checked")
			}
		})
	}
}

func TestRestoreChecksLiveHomeBeforeDatabaseDrop(t *testing.T) {
	for _, cause := range []error{os.ErrNotExist, os.ErrPermission} {
		t.Run(cause.Error(), func(t *testing.T) {
			r, mock, clients, stage := newRecordingRunner(t)
			home := &homeRestore{}
			r.WithHomeRestorerForTest(home.restore).WithHomeCheckerForTest(func(_ context.Context, cred *tenantcmd.Credential, homeDir string) error {
				assert.Equal(t, tenantAccount, cred)
				assert.Equal(t, "/home/alice", homeDir)
				return cause
			})
			mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
				if len(args) > 0 && args[0] == "restore" {
					target := resticTarget(t, args)
					writeRestoredDump(t, target, stage, "alice", "mariadb", "alice_wp", []byte("-- dump\n"))
					require.NoError(t, os.MkdirAll(filepath.Join(target, "home", "alice"), 0o750))
				}
				return platform.CmdResult{}, nil
			}))
			mock.Register("mariadb", platform.CmdResult{}, nil)
			step, err := r.Restore(t.Context(), backup.TenantSpec{
				ID: "tenant-1", Username: "alice", HomeDir: "/home/alice",
				Databases: []backup.DatabaseRef{{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "p"}},
			}, "snap-1")
			require.ErrorIs(t, err, cause)
			assert.Equal(t, "home_apply", step)
			assert.Zero(t, home.calls)
			assert.Empty(t, filterPrefix(rootCommands(mock), "mariadb "), "no database may be dropped when the home cannot be restored")
			assert.Empty(t, clients.snapshot())
		})
	}
}
