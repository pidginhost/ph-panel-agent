package quota

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func aliceRef(homeDir ...string) TenantRef {
	home := "/home/alice"
	if len(homeDir) > 0 {
		home = homeDir[0]
	}
	return TenantRef{Username: "alice", UID: 0, GID: 0, HomeDir: home}
}

func TestZFSQuota_EnsureReady(t *testing.T) {
	t.Run("parent present", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
			return platform.CmdResult{Stdout: "filesystem\ttank/home\n", ExitCode: 0}, nil
		})
		z := NewZFSQuota(exec, "tank/home")
		require.NoError(t, z.EnsureReady(context.Background()))
	})
	t.Run("parent missing surfaces error", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
			return platform.CmdResult{ExitCode: 1, Stderr: "cannot open 'tank/home': dataset does not exist"}, nil
		})
		z := NewZFSQuota(exec, "tank/home")
		require.Error(t, z.EnsureReady(context.Background()))
	})
	t.Run("empty parent", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		z := NewZFSQuota(exec, "")
		require.Error(t, z.EnsureReady(context.Background()))
		assert.Empty(t, exec.History())
	})
	t.Run("parent volume rejected", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
			return platform.CmdResult{Stdout: "volume\ttank/home\n", ExitCode: 0}, nil
		})
		z := NewZFSQuota(exec, "tank/home")
		err := z.EnsureReady(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a filesystem")
	})
}

func TestZFSQuota_EnsureTenant_CreatesMissingDataset(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		if args[0] == "list" { // existence probe: not found
			return platform.CmdResult{ExitCode: 1, Stderr: "dataset does not exist"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	z := NewZFSQuota(exec, "tank/home")
	require.NoError(t, z.EnsureTenant(context.Background(), aliceRef(home)))

	create := findZfsCall(exec.History(), "create")
	require.NotNil(t, create)
	assert.Equal(t, []string{"create", "-o", "mountpoint=" + home, "-o", "snapdir=hidden", "tank/home/alice"}, create)
	assert.Nil(t, findZfsCall(exec.History(), "set"), "create path must not also run set")
}

func TestZFSQuota_EnsureTenant_IdempotentOnExisting(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		switch args[0] {
		case "list": // existence probe: found
			return platform.CmdResult{Stdout: "tank/home/alice\n", ExitCode: 0}, nil
		case "get":
			return platform.CmdResult{Stdout: "mountpoint\t/home/alice\nsnapdir\thidden\nmounted\tyes\n", ExitCode: 0}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	z := NewZFSQuota(exec, "tank/home")
	require.NoError(t, z.EnsureTenant(context.Background(), aliceRef()))

	assert.Nil(t, findZfsCall(exec.History(), "create"), "existing dataset must not be recreated")
	assert.Equal(t, []string{"get", "-H", "-p", "-o", "property,value", "mountpoint,snapdir,mounted", "tank/home/alice"},
		findZfsCall(exec.History(), "get"))
	// A mountpoint set remounts the dataset even when the value is unchanged,
	// and fails while the tenant runtime holds files in the home.
	assert.Empty(t, findZfsCalls(exec.History(), "set"), "a converged dataset must not be remounted")
}

func TestZFSQuota_EnsureTenant_PropertyReadFailureStops(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		switch args[0] {
		case "list":
			return platform.CmdResult{Stdout: "tank/home/alice\n", ExitCode: 0}, nil
		case "get":
			return platform.CmdResult{ExitCode: 1, Stderr: "permission denied"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	z := NewZFSQuota(exec, "tank/home")
	err := z.EnsureTenant(context.Background(), aliceRef())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "read properties")
	assert.Empty(t, findZfsCalls(exec.History(), "set"))
}

func TestZFSQuota_EnsureTenant_RejectsUnsafeUsername(t *testing.T) {
	for _, name := range []string{"../evil", "a@b", "a/b", "a b", "", "-leading", "a#b", "a.b"} {
		t.Run(name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			z := NewZFSQuota(exec, "tank/home")
			err := z.EnsureTenant(context.Background(), TenantRef{Username: name, UID: 1001, GID: 1001, HomeDir: "/home/x"})
			require.Error(t, err)
			assert.Empty(t, exec.History(), "no zfs command may run for an unsafe username")
		})
	}
}

func TestZFSQuota_EnsureTenant_RejectsUnsafeHomeDir(t *testing.T) {
	for _, home := range []string{"", "relative/alice", "/"} {
		t.Run(fmt.Sprintf("%q", home), func(t *testing.T) {
			exec := platform.NewMockExecutor()
			z := NewZFSQuota(exec, "tank/home")
			err := z.EnsureTenant(context.Background(), TenantRef{Username: "alice", UID: 1001, GID: 1001, HomeDir: home})
			require.Error(t, err)
			assert.Empty(t, exec.History(), "no zfs command may run for an unsafe home dir")
		})
	}
}

func TestZFSQuota_EnsureTenant_RepairsMountpointSnapdirAndOwner(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		switch args[0] {
		case "list":
			return platform.CmdResult{Stdout: "tank/home/_system\n", ExitCode: 0}, nil
		case "get": // moved dataset with visible snapshots
			return platform.CmdResult{Stdout: "mountpoint\t/srv/old/_system\nsnapdir\tvisible\nmounted\tyes\n", ExitCode: 0}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	z := NewZFSQuota(exec, "tank/home")
	var chowned []string
	z.chown = func(path string, uid, gid int) error {
		chowned = append(chowned, fmt.Sprintf("%s:%d:%d", path, uid, gid))
		return nil
	}

	require.NoError(t, z.EnsureTenant(context.Background(), TenantRef{
		Username: "_system",
		UID:      1001,
		GID:      1002,
		HomeDir:  "/home/_system",
	}))

	assert.Equal(t, [][]string{
		{"set", "mountpoint=/home/_system", "tank/home/_system"},
		{"set", "snapdir=hidden", "tank/home/_system"},
	}, findZfsCalls(exec.History(), "set"))
	assert.Equal(t, []string{"/home/_system:1001:1002"}, chowned)
}

func TestZFSQuota_EnsureTenant_RefusesToMountOverNonEmptyHome(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(home, "index.html"), []byte("live data"), 0o644))
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 1, Stderr: "dataset does not exist"}, nil
	})
	z := NewZFSQuota(exec, "tank/home")

	err := z.EnsureTenant(context.Background(), TenantRef{Username: "alice", HomeDir: home})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "non-empty")
	assert.Nil(t, findZfsCall(exec.History(), "create"))
}

func TestZFSQuota_SetQuota(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 0}, nil
	})
	z := NewZFSQuota(exec, "tank/home")

	const twoGiB = uint64(2) * 1024 * 1024 * 1024
	// Inode limits are passed but ZFS has no inode quota: they must be
	// ignored and only the refquota set must run.
	_, err := z.SetQuota(context.Background(), aliceRef(), twoGiB, 5000, 10000)
	require.NoError(t, err)
	set := findZfsCall(exec.History(), "set")
	require.NotNil(t, set)
	assert.Equal(t, []string{"set", "refquota=2147483648", "tank/home/alice"}, set)
}

func TestZFSQuota_SetQuota_ZeroClearsCap(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 0}, nil
	})
	z := NewZFSQuota(exec, "tank/home")
	_, err := z.SetQuota(context.Background(), aliceRef(), 0, 0, 0)
	require.NoError(t, err)
	set := findZfsCall(exec.History(), "set")
	require.NotNil(t, set)
	assert.Equal(t, []string{"set", "refquota=none", "tank/home/alice"}, set)
}

func TestZFSQuota_Usage(t *testing.T) {
	const out = "tank/home\t8192\n" +
		"tank/home/alice\t2147483648\n" +
		"tank/home/bob\t524288\n" +
		"tank/home/alice/sub\t100\n" // grandchild: must be ignored
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{Stdout: out, ExitCode: 0}, nil
	})
	z := NewZFSQuota(exec, "tank/home")

	usage, err := z.Usage(context.Background())
	require.NoError(t, err)
	assert.Equal(t, uint64(2147483648), usage["alice"])
	assert.Equal(t, uint64(524288), usage["bob"])
	assert.Len(t, usage, 2)
}

func TestZFSQuota_UsageRejectsUnsafeParent(t *testing.T) {
	exec := platform.NewMockExecutor()
	z := NewZFSQuota(exec, "/tank/home")

	_, err := z.Usage(context.Background())
	require.Error(t, err)
	assert.Empty(t, exec.History(), "no zfs command may run for an unsafe parent dataset")
}

func TestZFSQuota_RemoveTenant(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 0}, nil
	})
	z := NewZFSQuota(exec, "tank/home")
	require.NoError(t, z.RemoveTenant(context.Background(), aliceRef(filepath.Join(t.TempDir(), "alice"))))
	destroy := findZfsCall(exec.History(), "destroy")
	require.NotNil(t, destroy)
	assert.Equal(t, []string{"destroy", "-r", "tank/home/alice"}, destroy)
}

func TestZFSQuota_RemoveTenant_IdempotentWhenAbsent(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 1, Stderr: "could not find any dataset to destroy"}, nil
	})
	z := NewZFSQuota(exec, "tank/home")
	require.NoError(t, z.RemoveTenant(context.Background(), aliceRef(filepath.Join(t.TempDir(), "alice"))), "absent dataset is a benign no-op")
}

func TestZFSQuota_RemoveTenant_RemovesEmptyMountpoint(t *testing.T) {
	// zfs destroy leaves the empty root-owned mountpoint; userdel -r then
	// refuses a home the user does not own and the teardown fails.
	for _, tc := range []struct {
		name    string
		destroy platform.CmdResult
	}{
		{name: "destroyed", destroy: platform.CmdResult{}},
		{name: "already absent", destroy: platform.CmdResult{ExitCode: 1, Stderr: "dataset does not exist"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "alice")
			require.NoError(t, os.Mkdir(home, 0o755))
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("zfs", func(_ []string) (platform.CmdResult, error) { return tc.destroy, nil })
			z := NewZFSQuota(exec, "tank/home")
			require.NoError(t, z.RemoveTenant(context.Background(), aliceRef(home)))
			assert.NoDirExists(t, home)
		})
	}
}

func TestZFSQuota_RemoveTenant_KeepsNonEmptyMountpoint(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	require.NoError(t, os.Mkdir(home, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(home, "left.txt"), []byte("data"), 0o600))
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(_ []string) (platform.CmdResult, error) { return platform.CmdResult{}, nil })
	z := NewZFSQuota(exec, "tank/home")
	require.Error(t, z.RemoveTenant(context.Background(), aliceRef(home)))
	assert.FileExists(t, filepath.Join(home, "left.txt"))
}

func TestZFSQuota_RemoveTenant_SurfacesRealError(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 1, Stderr: "cannot destroy 'tank/home/alice': dataset is busy"}, nil
	})
	z := NewZFSQuota(exec, "tank/home")
	err := z.RemoveTenant(context.Background(), aliceRef())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "busy")
}

// findZfsCall returns the args of the first recorded `zfs` invocation
// whose subcommand (args[0]) equals sub, or nil if none.
func findZfsCall(h []platform.CmdRecord, sub string) []string {
	for _, r := range h {
		if r.Command == "zfs" && len(r.Args) > 0 && r.Args[0] == sub {
			return r.Args
		}
	}
	return nil
}

func findZfsCalls(h []platform.CmdRecord, sub string) [][]string {
	var out [][]string
	for _, r := range h {
		if r.Command == "zfs" && len(r.Args) > 0 && r.Args[0] == sub {
			out = append(out, r.Args)
		}
	}
	return out
}

func TestValidDatasetComponent(t *testing.T) {
	ok := []string{"alice", "a", "user_1", "web-app", "_system", "tenant123"}
	bad := []string{"", "-x", "A1", "a/b", "a@s", "a#b", "a b", "..", ".", "a.b", strings.Repeat("a", 33)}
	for _, s := range ok {
		assert.True(t, validDatasetComponent(s), "want valid: %q", s)
	}
	for _, s := range bad {
		assert.False(t, validDatasetComponent(s), "want invalid: %q", s)
	}
}

// The reconciler re-applies the plan's cap on every tick. Reporting an
// unchanged refquota as a change makes the system provisioner emit a
// drift event every reconcile interval on a converged node.
func TestZFSQuota_SetQuotaReportsWhetherTheCapChanged(t *testing.T) {
	t.Run("unchanged cap is a no-op", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
			if len(args) > 0 && args[0] == "get" {
				return platform.CmdResult{ExitCode: 0, Stdout: "1073741824\n"}, nil
			}
			return platform.CmdResult{ExitCode: 0}, nil
		})

		q := NewZFSQuota(exec, "tank/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", HomeDir: "/home/alice"}, 1073741824, 0, 0)
		require.NoError(t, err)
		assert.False(t, changed)
		for _, rec := range exec.History() {
			assert.NotEqual(t, "set", rec.Args[0], "an unchanged cap must not be re-applied")
		}
	})

	t.Run("different cap is applied and reported", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
			if len(args) > 0 && args[0] == "get" {
				return platform.CmdResult{ExitCode: 0, Stdout: "1073741824\n"}, nil
			}
			return platform.CmdResult{ExitCode: 0}, nil
		})

		q := NewZFSQuota(exec, "tank/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", HomeDir: "/home/alice"}, 2147483648, 0, 0)
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Contains(t, cmdArgsJoined(exec.History()), "set refquota=2147483648")
	})

	t.Run("unreadable current cap applies unconditionally", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
			if len(args) > 0 && args[0] == "get" {
				return platform.CmdResult{ExitCode: 1, Stderr: "dataset does not exist"}, nil
			}
			return platform.CmdResult{ExitCode: 0}, nil
		})

		q := NewZFSQuota(exec, "tank/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", HomeDir: "/home/alice"}, 1073741824, 0, 0)
		require.NoError(t, err)
		assert.True(t, changed, "an unknown current cap must fall back to applying it")
	})

	t.Run("clearing an already-unlimited cap is a no-op", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
			if len(args) > 0 && args[0] == "get" {
				return platform.CmdResult{ExitCode: 0, Stdout: "none\n"}, nil
			}
			return platform.CmdResult{ExitCode: 0}, nil
		})

		q := NewZFSQuota(exec, "tank/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", HomeDir: "/home/alice"}, 0, 0, 0)
		require.NoError(t, err)
		assert.False(t, changed)
	})
}

func cmdArgsJoined(history []platform.CmdRecord) string {
	var b strings.Builder
	for _, rec := range history {
		b.WriteString(rec.Command)
		for _, arg := range rec.Args {
			b.WriteString(" ")
			b.WriteString(arg)
		}
		b.WriteString("\n")
	}
	return b.String()
}
