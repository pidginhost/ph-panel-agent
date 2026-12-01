package quota

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// errExec is a sentinel for exec-failure (binary-not-found) paths.
var errExec = errors.New("repquota exec failed")

const sampleRepquota = `*** Report for user quotas on device /dev/sda1
Block grace time: 7days; Inode grace time: 7days
                        Block limits                File limits
User            used    soft    hard  grace    used  soft  hard  grace
----------------------------------------------------------------------
root      --   12345       0       0          1234     0     0
daemon    --   4096        0       0            12     0     0
alice     --   2048000  10240000  10240000     500     0     0
bob       --   512       2097152  2097152      100     0     0
`

// cmdNames returns the ordered command binaries recorded by the mock.
func cmdNames(h []platform.CmdRecord) []string {
	out := make([]string, len(h))
	for i, r := range h {
		out[i] = r.Command
	}
	return out
}

// recordFor returns the first recorded invocation of command.
func recordFor(h []platform.CmdRecord, command string) (platform.CmdRecord, bool) {
	for _, r := range h {
		if r.Command == command {
			return r, true
		}
	}
	return platform.CmdRecord{}, false
}

func TestVFSQuota_SetQuota(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

	q := NewVFSQuota(exec, "/home")
	q.mountinfoPath = writeMountinfo(t, mountLine("/home", "rw,usrquota", "ext4", "/dev/sda1"))

	const twoGiB = uint64(2) * 1024 * 1024 * 1024
	_, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, twoGiB, 0, 0)
	require.NoError(t, err)

	rec, ok := recordFor(exec.History(), "setquota")
	require.True(t, ok)
	// setquota -u 1001 0 <hardKB> 0 0 /home — inode soft/hard stay 0 (unlimited).
	assert.Equal(t, []string{"-u", "1001", "0", "2097152", "0", "0", "/home"}, rec.Args)
}

func TestVFSQuota_SetQuota_CarriesInodeLimits(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

	q := NewVFSQuota(exec, "/home")
	q.mountinfoPath = writeMountinfo(t, mountLine("/home", "rw,usrquota", "ext4", "/dev/sda1"))

	const twoGiB = uint64(2) * 1024 * 1024 * 1024
	_, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, twoGiB, 5000, 10000)
	require.NoError(t, err)

	rec, ok := recordFor(exec.History(), "setquota")
	require.True(t, ok)
	// block-soft=0 block-hard=2097152 inode-soft=5000 inode-hard=10000.
	assert.Equal(t, []string{"-u", "1001", "0", "2097152", "5000", "10000", "/home"}, rec.Args)
}

func TestVFSQuota_SetQuota_InodesOnlyLeavesBlocksUnlimited(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

	q := NewVFSQuota(exec, "/home")
	q.mountinfoPath = writeMountinfo(t, mountLine("/home", "rw,usrquota", "ext4", "/dev/sda1"))

	// hardBytes 0 (unlimited blocks) but inode caps set.
	_, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 0, 5000, 10000)
	require.NoError(t, err)

	rec, ok := recordFor(exec.History(), "setquota")
	require.True(t, ok)
	assert.Equal(t, []string{"-u", "1001", "0", "0", "5000", "10000", "/home"}, rec.Args)
}

func TestVFSQuota_SetQuota_RejectsInvalidUID(t *testing.T) {
	exec := platform.NewMockExecutor()
	q := NewVFSQuota(exec, "/home")
	_, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 0}, 1<<30, 0, 0)
	require.Error(t, err)
	assert.Empty(t, exec.History(), "no command should run for an invalid uid")
}

func TestVFSQuota_SetQuota_FallsBackToHomeBaseFS(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

	q := NewVFSQuota(exec, "/srv/tenants")
	q.mountinfoPath = filepath.Join(t.TempDir(), "missing") // unreadable -> fallback

	_, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 1<<30, 0, 0)
	require.NoError(t, err)
	rec, ok := recordFor(exec.History(), "setquota")
	require.True(t, ok)
	assert.Equal(t, "/srv/tenants", rec.Args[len(rec.Args)-1])
}

func TestVFSQuota_SetQuota_PropagatesExitError(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("setquota", platform.CmdResult{ExitCode: 1, Stderr: "no quota on /home"}, nil)
	q := NewVFSQuota(exec, "/home")
	q.mountinfoPath = writeMountinfo(t, mountLine("/home", "rw,usrquota", "ext4", "/dev/sda1"))
	_, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 1<<30, 0, 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no quota on /home")
}

func TestVFSQuota_Usage(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("repquota", platform.CmdResult{Stdout: sampleRepquota, ExitCode: 0}, nil)

	q := NewVFSQuota(exec, "/home")
	usage, err := q.Usage(context.Background())
	require.NoError(t, err)

	assert.Equal(t, uint64(2048000)*1024, usage["alice"])
	assert.Equal(t, uint64(512)*1024, usage["bob"])
	assert.Equal(t, uint64(4096)*1024, usage["daemon"],
		"the root-filesystem report includes system rows; the reporter filters them by tenant identity")
	_, hasRoot := usage["root"]
	assert.False(t, hasRoot)
	assert.Len(t, usage, 3)
}

func TestVFSQuota_Usage_ErrorPaths(t *testing.T) {
	t.Run("exec error", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.Register("repquota", platform.CmdResult{}, errExec)
		q := NewVFSQuota(exec, "/home")
		_, err := q.Usage(context.Background())
		require.Error(t, err)
	})
	t.Run("non-zero exit", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.Register("repquota", platform.CmdResult{ExitCode: 1, Stderr: "quota not on"}, nil)
		q := NewVFSQuota(exec, "/home")
		_, err := q.Usage(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "quota not on")
	})
}

func TestVFSQuota_UsageRejectsByteOverflow(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("repquota", platform.CmdResult{ExitCode: 0, Stdout: `User used soft hard
alice -- ` + fmt.Sprint(uint64(math.MaxUint64/1024)+1) + ` 0 0
`}, nil)

	q := NewVFSQuota(exec, "/home")
	_, err := q.Usage(context.Background())
	require.Error(t, err)
	assert.ErrorContains(t, err, "overflows bytes")
}

func TestVFSQuota_EnsureTenantAndRemoveAreNoOps(t *testing.T) {
	exec := platform.NewMockExecutor()
	q := NewVFSQuota(exec, "/home")
	require.NoError(t, q.EnsureTenant(context.Background(), TenantRef{Username: "alice", UID: 1001, HomeDir: "/home/alice"}))
	require.NoError(t, q.RemoveTenant(context.Background(), TenantRef{Username: "alice", UID: 1001, HomeDir: "/home/alice"}))
	assert.Empty(t, exec.History(), "VFS tenant lifecycle must not run any command")
}

func TestVFSQuota_EnsureReady_FreshMountEnablesQuota(t *testing.T) {
	mount := t.TempDir() // aquota.user is absent here -> quotacheck must run
	exec := platform.NewMockExecutor()
	exec.Register("mount", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("quotacheck", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("quotaon", platform.CmdResult{ExitCode: 0}, nil)

	q := NewVFSQuota(exec, mount)
	q.mountinfoPath = writeMountinfo(t, mountLine(mount, "rw,relatime", "ext4", "/dev/sda1"))
	q.fstabPath = writeFstab(t, "UUID=abc "+mount+" ext4 defaults 0 2")
	before, err := os.Stat(q.fstabPath)
	require.NoError(t, err)

	require.NoError(t, q.EnsureReady(context.Background()))

	assert.Equal(t, []string{"mount", "quotacheck", "quotaon"}, cmdNames(exec.History()))
	after, err := os.Stat(q.fstabPath)
	require.NoError(t, err)
	assert.False(t, os.SameFile(before, after), "fstab must be replaced by rename; a crash mid-write must not leave a truncated fstab")

	rec, _ := recordFor(exec.History(), "mount")
	assert.Equal(t, []string{"-o", "remount,usrquota", mount}, rec.Args)

	patched, err := os.ReadFile(q.fstabPath)
	require.NoError(t, err)
	assert.Contains(t, string(patched), "usrquota", "fstab must be patched so usrquota survives reboot")
}

func TestVFSQuota_EnsureReady_SkipsWhenAlreadyEnabled(t *testing.T) {
	mount := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mount, "aquota.user"), []byte("x"), 0o600))

	exec := platform.NewMockExecutor()
	exec.Register("quotaon", platform.CmdResult{ExitCode: 0}, nil)

	q := NewVFSQuota(exec, mount)
	q.mountinfoPath = writeMountinfo(t, mountLine(mount, "rw,usrquota", "ext4", "/dev/sda1"))
	q.fstabPath = writeFstab(t, "UUID=abc "+mount+" ext4 usrquota 0 2")

	require.NoError(t, q.EnsureReady(context.Background()))
	// usrquota already present and aquota.user exists: only quotaon runs.
	assert.Equal(t, []string{"quotaon"}, cmdNames(exec.History()))
}

func TestVFSQuota_EnsureReady_ToleratesQuotaonAlreadyOn(t *testing.T) {
	mount := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mount, "aquota.user"), []byte("x"), 0o600))

	exec := platform.NewMockExecutor()
	exec.Register("quotaon", platform.CmdResult{ExitCode: 1, Stderr: "quotaon: Enforcing user quota already on /home"}, nil)

	q := NewVFSQuota(exec, mount)
	q.mountinfoPath = writeMountinfo(t, mountLine(mount, "rw,usrquota", "ext4", "/dev/sda1"))

	require.NoError(t, q.EnsureReady(context.Background()), "an already-on quotaon is success")
}

func TestVFSQuota_EnsureReady_SurfacesRealQuotaonError(t *testing.T) {
	mount := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mount, "aquota.user"), []byte("x"), 0o600))

	exec := platform.NewMockExecutor()
	exec.Register("quotaon", platform.CmdResult{ExitCode: 1, Stderr: "quotaon: Mountpoint not found"}, nil)

	q := NewVFSQuota(exec, mount)
	q.mountinfoPath = writeMountinfo(t, mountLine(mount, "rw,usrquota", "ext4", "/dev/sda1"))

	err := q.EnsureReady(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Mountpoint not found")
}

// writeFstab writes the given fstab lines to a temp file.
func writeFstab(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fstab")
	body := ""
	for _, l := range lines {
		body += l + "\n"
	}
	require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
	return p
}

// Same convergence contract as the ZFS backend: an unchanged cap must
// not be reported as drift, or the reconciler emits a drift event on
// every tick for a tenant whose quota is already correct.
func TestVFSQuota_SetQuotaReportsWhetherTheCapChanged(t *testing.T) {
	const csvHeader = "User,BlockStatus,FileStatus,BlockUsed,BlockSoftLimit,BlockHardLimit,BlockGrace,FileUsed,FileSoftLimit,FileHardLimit,FileGrace\n"

	t.Run("unchanged cap is a no-op", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("repquota", func(_ []string) (platform.CmdResult, error) {
			return platform.CmdResult{ExitCode: 0, Stdout: csvHeader + "alice,ok,ok,2048,0,10240,,500,0,0,\n"}, nil
		})
		exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

		q := NewVFSQuota(exec, "/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 10240*1024, 0, 0)
		require.NoError(t, err)
		assert.False(t, changed)
		assert.NotContains(t, cmdNames(exec.History()), "setquota", "an unchanged cap must not be re-applied")
		repquota, ok := recordFor(exec.History(), "repquota")
		require.True(t, ok)
		assert.Equal(t, []string{"LC_ALL=C"}, repquota.Env,
			"CSV column names must not depend on the host locale")
	})

	t.Run("zero usage tenant is included by verbose report", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("repquota", func(args []string) (platform.CmdResult, error) {
			for _, arg := range args {
				if arg == "-v" {
					return platform.CmdResult{ExitCode: 0, Stdout: csvHeader + "alice,ok,ok,0,0,10240,,0,0,0,\n"}, nil
				}
			}
			return platform.CmdResult{ExitCode: 0, Stdout: csvHeader}, nil
		})
		exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

		q := NewVFSQuota(exec, "/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 10240*1024, 0, 0)
		require.NoError(t, err)
		assert.False(t, changed)
		assert.NotContains(t, cmdNames(exec.History()), "setquota",
			"repquota must include an unused tenant whose cap is already correct")
	})

	t.Run("reordered columns cannot change their meaning", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.Register("repquota", platform.CmdResult{ExitCode: 0, Stdout: "FileHardLimit,BlockSoftLimit,User,BlockHardLimit,FileSoftLimit\n0,0,alice,10240,0\n"}, nil)
		exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

		q := NewVFSQuota(exec, "/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 10240*1024, 0, 0)
		require.NoError(t, err)
		assert.False(t, changed)
		assert.NotContains(t, cmdNames(exec.History()), "setquota")
	})

	t.Run("different block cap is applied and reported", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("repquota", func(_ []string) (platform.CmdResult, error) {
			return platform.CmdResult{ExitCode: 0, Stdout: csvHeader + "alice,ok,ok,2048,0,10240,,500,0,0,\n"}, nil
		})
		exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

		q := NewVFSQuota(exec, "/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 20480*1024, 0, 0)
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Contains(t, cmdNames(exec.History()), "setquota")
	})

	t.Run("different inode cap is applied and reported", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("repquota", func(_ []string) (platform.CmdResult, error) {
			return platform.CmdResult{ExitCode: 0, Stdout: csvHeader + "alice,ok,ok,2048,0,10240,,500,0,0,\n"}, nil
		})
		exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

		q := NewVFSQuota(exec, "/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 10240*1024, 100, 200)
		require.NoError(t, err)
		assert.True(t, changed)
	})

	t.Run("nonzero block soft limit is cleared", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.Register("repquota", platform.CmdResult{ExitCode: 0, Stdout: csvHeader + "alice,ok,ok,2048,5120,10240,,500,0,0,\n"}, nil)
		exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

		q := NewVFSQuota(exec, "/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 10240*1024, 0, 0)
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Contains(t, cmdNames(exec.History()), "setquota",
			"SetQuota writes block-soft=0, so a nonzero current value is drift")
	})

	t.Run("unreadable current limits apply unconditionally", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("repquota", func(_ []string) (platform.CmdResult, error) {
			return platform.CmdResult{ExitCode: 1, Stderr: "quota not on"}, nil
		})
		exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

		q := NewVFSQuota(exec, "/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 10240*1024, 0, 0)
		require.NoError(t, err)
		assert.True(t, changed, "an unknown current cap must fall back to applying it")
		assert.Contains(t, cmdNames(exec.History()), "setquota")
	})

	t.Run("tenant absent from the report applies unconditionally", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.RegisterFunc("repquota", func(_ []string) (platform.CmdResult, error) {
			return platform.CmdResult{ExitCode: 0, Stdout: csvHeader + "bob,ok,ok,10,0,0,,1,0,0,\n"}, nil
		})
		exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

		q := NewVFSQuota(exec, "/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 10240*1024, 0, 0)
		require.NoError(t, err)
		assert.True(t, changed)
	})

	t.Run("numeric uid row is not accepted as the tenant", func(t *testing.T) {
		exec := platform.NewMockExecutor()
		exec.Register("repquota", platform.CmdResult{ExitCode: 0, Stdout: csvHeader + "#1001,ok,ok,2048,0,10240,,500,0,0,\n"}, nil)
		exec.Register("setquota", platform.CmdResult{ExitCode: 0}, nil)

		q := NewVFSQuota(exec, "/home")
		changed, err := q.SetQuota(context.Background(), TenantRef{Username: "alice", UID: 1001}, 10240*1024, 0, 0)
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Contains(t, cmdNames(exec.History()), "setquota",
			"an unresolved numeric uid is unknown, not proof that alice's cap matches")
	})
}

// Usage must target the same filesystem as SetQuota. On a single-disk host
// /home is a directory on /, while a dedicated /home mount must remain
// unchanged. If mountinfo is unavailable, retaining the old home-base target
// is the only safe compatibility fallback.
func TestVFSQuota_UsageFilesystemTarget(t *testing.T) {
	const csv = `*** Report for user quotas on device /dev/vda1
Block grace time: 7days; Inode grace time: 7days
                        Block limits                File limits
User            used    soft    hard  grace    used  soft  hard  grace
----------------------------------------------------------------------
alice     --   119136       0  20971520          4317     0     0
`

	for _, tc := range []struct {
		name       string
		homeBase   string
		mountinfo  func(*testing.T) string
		wantTarget string
	}{
		{
			name:     "directory on root filesystem",
			homeBase: "/home",
			mountinfo: func(t *testing.T) string {
				return writeMountinfo(t, mountLine("/", "rw,usrquota", "ext4", "/dev/vda1"))
			},
			wantTarget: "/",
		},
		{
			name:     "dedicated home mount",
			homeBase: "/home",
			mountinfo: func(t *testing.T) string {
				return writeMountinfo(t,
					mountLine("/", "rw,usrquota", "ext4", "/dev/vda1"),
					mountLine("/home", "rw,usrquota", "ext4", "/dev/vdb1"),
				)
			},
			wantTarget: "/home",
		},
		{
			name:     "unreadable mountinfo",
			homeBase: "/srv/tenants",
			mountinfo: func(t *testing.T) string {
				return filepath.Join(t.TempDir(), "missing")
			},
			wantTarget: "/srv/tenants",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("repquota", platform.CmdResult{ExitCode: 0, Stdout: csv}, nil)
			q := NewVFSQuota(exec, tc.homeBase)
			q.mountinfoPath = tc.mountinfo(t)

			usage, err := q.Usage(context.Background())
			require.NoError(t, err)
			assert.Equal(t, uint64(119136)*1024, usage["alice"])

			rec, ok := recordFor(exec.History(), "repquota")
			require.True(t, ok)
			assert.Equal(t, tc.wantTarget, rec.Args[len(rec.Args)-1])
		})
	}
}
