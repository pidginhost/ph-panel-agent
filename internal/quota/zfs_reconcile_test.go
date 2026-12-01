package quota

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestZFSQuotaExistingDatasetMountState(t *testing.T) {
	for _, tc := range []struct {
		name             string
		mounted          bool
		moved            bool
		mountOnSet       bool
		visibleSnapshots bool
		mountResult      platform.CmdResult
		mountNoOp        bool
		nonemptyHome     bool
		wantMount        bool
		wantError        bool
	}{
		{name: "already mounted", mounted: true},
		{name: "unmounted", wantMount: true},
		{name: "unmounted with parent filesystem data", nonemptyHome: true, wantError: true},
		{name: "mount fails", mountResult: platform.CmdResult{ExitCode: 1, Stderr: "key unavailable"}, wantMount: true, wantError: true},
		{name: "mount does not mount", mountNoOp: true, wantMount: true, wantError: true},
		{name: "mountpoint repair mounts dataset", moved: true, mountOnSet: true},
		{name: "mountpoint repair leaves dataset unmounted", moved: true, wantMount: true},
		{name: "snapshot visibility only", mounted: true, visibleSnapshots: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "alice")
			if tc.nonemptyHome {
				require.NoError(t, os.Mkdir(home, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(home, "keep"), []byte("data"), 0o600))
			}
			mounted := tc.mounted
			mountpoint := home
			if tc.moved {
				mountpoint = "/old/alice"
			}
			snapdir := "hidden"
			if tc.visibleSnapshots {
				snapdir = "visible"
			}
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
				switch args[0] {
				case "list":
					return platform.CmdResult{Stdout: "tank/home/alice\n"}, nil
				case "get":
					value := "no"
					if mounted {
						value = "yes"
					}
					if args[len(args)-2] == "mounted" {
						return platform.CmdResult{Stdout: "mounted\t" + value + "\n"}, nil
					}
					return platform.CmdResult{Stdout: fmt.Sprintf("mountpoint\t%s\nsnapdir\t%s\nmounted\t%s\n", mountpoint, snapdir, value)}, nil
				case "set":
					if args[1] == "mountpoint="+home {
						mountpoint = home
						mounted = tc.mountOnSet
					}
					if args[1] == "snapdir=hidden" {
						snapdir = "hidden"
					}
				case "mount":
					assert.Equal(t, []string{"mount", "tank/home/alice"}, args)
					mounted = tc.mountResult.ExitCode == 0 && !tc.mountNoOp
					return tc.mountResult, nil
				}
				return platform.CmdResult{}, nil
			})
			z := NewZFSQuota(exec, "tank/home")
			chowned := false
			z.chown = func(string, int, int) error {
				assert.True(t, mounted, "never hand the parent filesystem to the tenant")
				chowned = true
				return nil
			}
			ref := aliceRef(home)
			ref.UID, ref.GID = 1001, 1001
			err := z.EnsureTenant(context.Background(), ref)
			if tc.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, !tc.wantError, chowned)
			assert.Equal(t, tc.wantMount, findZfsCall(exec.History(), "mount") != nil)
			var expectedSets [][]string
			if tc.moved {
				expectedSets = append(expectedSets, []string{"set", "mountpoint=" + home, "tank/home/alice"})
			}
			if tc.visibleSnapshots {
				expectedSets = append(expectedSets, []string{"set", "snapdir=hidden", "tank/home/alice"})
			}
			assert.Equal(t, expectedSets, findZfsCalls(exec.History(), "set"))
		})
	}
}

func TestZFSQuotaRejectsIncompleteProperties(t *testing.T) {
	for _, output := range []string{
		"",
		"snapdir\thidden\nmounted\tyes\n",
		"mountpoint\t/home/alice\nmounted\tyes\n",
		"mountpoint\t/home/alice\nsnapdir\thidden\n",
		"mountpoint\t/home/alice\nsnapdir\thidden\nmounted\tunknown\n",
		"mountpoint\t/home/alice\nsnapdir\thidden\nmounted\tyes\nmounted\tno\n",
	} {
		t.Run(fmt.Sprintf("output=%q", output), func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("zfs", func(args []string) (platform.CmdResult, error) {
				if args[0] == "get" {
					return platform.CmdResult{Stdout: output}, nil
				}
				return platform.CmdResult{}, nil
			})
			z := NewZFSQuota(exec, "tank/home")
			require.Error(t, z.EnsureTenant(context.Background(), aliceRef()))
			assert.Empty(t, findZfsCalls(exec.History(), "set"))
			assert.Empty(t, findZfsCalls(exec.History(), "mount"))
		})
	}
}

func TestZFSQuotaRemoveValidatesHomeBeforeDestroy(t *testing.T) {
	for _, home := range []string{"", "/", "relative", "/home/../alice", "/home/alice/"} {
		t.Run(home, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("zfs", platform.CmdResult{}, nil)
			z := NewZFSQuota(exec, "tank/home")
			require.Error(t, z.RemoveTenant(context.Background(), aliceRef(home)))
			assert.Empty(t, exec.History(), "invalid cleanup paths must fail before destroying data")
		})
	}
}

func TestZFSQuotaRemovePreservesUnexpectedHomeEntries(t *testing.T) {
	for _, kind := range []string{"file", "symlink", "nonempty directory"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			home := filepath.Join(base, "alice")
			switch kind {
			case "file":
				require.NoError(t, os.WriteFile(home, []byte("keep"), 0o600))
			case "symlink":
				require.NoError(t, os.Symlink(filepath.Join(base, "absent"), home))
			case "nonempty directory":
				require.NoError(t, os.Mkdir(home, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(home, "keep"), []byte("keep"), 0o600))
			}
			exec := platform.NewMockExecutor()
			exec.Register("zfs", platform.CmdResult{}, nil)
			z := NewZFSQuota(exec, "tank/home")
			require.Error(t, z.RemoveTenant(context.Background(), aliceRef(home)))
			_, err := os.Lstat(home)
			require.NoError(t, err)
		})
	}
}
