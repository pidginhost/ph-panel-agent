package domlogs_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/domlogs"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestLogTreeRejectsUntrustedAncestors(t *testing.T) {
	for _, operation := range []string{"ensure", "require", "remove"} {
		t.Run(operation, func(t *testing.T) {
			parent := t.TempDir()
			base := filepath.Join(parent, "domlogs")
			dir, err := domlogs.EnsureTenantDir(base, "alice", -1)
			require.NoError(t, err)
			sentinel := filepath.Join(dir, "keep.log")
			require.NoError(t, os.WriteFile(sentinel, []byte("keep"), 0600))
			require.NoError(t, os.Chmod(parent, 0777))
			switch operation {
			case "ensure":
				_, err = domlogs.EnsureTenantDir(base, "alice", -1)
			case "require":
				err = domlogs.RequireTenantDir(base, "alice")
			case "remove":
				err = domlogs.RemoveTenantDir(base, "alice")
			}
			require.Error(t, err, "a tenant can rename the entire base beneath a writable ancestor")
			assert.FileExists(t, sentinel)
		})
	}
}

func TestLogTreeRejectsPlantedLogEntries(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "directory"} {
		for _, operation := range []string{"ensure", "require"} {
			t.Run(kind+"/"+operation, func(t *testing.T) {
				base := filepath.Join(t.TempDir(), "domlogs")
				dir, err := domlogs.EnsureTenantDir(base, "alice", -1)
				require.NoError(t, err)
				victim := filepath.Join(t.TempDir(), "victim")
				require.NoError(t, os.WriteFile(victim, []byte("untouched"), 0600))
				logPath := filepath.Join(dir, "example.com-access.log")
				switch kind {
				case "symlink":
					require.NoError(t, os.Symlink(victim, logPath))
				case "hardlink":
					require.NoError(t, os.Link(victim, logPath))
				case "directory":
					require.NoError(t, os.Mkdir(logPath, 0700))
				}
				if operation == "ensure" {
					_, err = domlogs.EnsureTenantDir(base, "alice", -1)
				} else {
					err = domlogs.RequireTenantDir(base, "alice")
				}
				require.Error(t, err, "nginx must never open an unverified entry as root")
				data, readErr := os.ReadFile(victim)
				require.NoError(t, readErr)
				assert.Equal(t, "untouched", string(data))
			})
		}
	}
}

func TestRequireTenantDirRejectsWritableDirectories(t *testing.T) {
	for _, component := range []string{"base", "tenant"} {
		for _, mode := range []os.FileMode{0o775, 0o777, 0o775 | os.ModeSticky, 0o777 | os.ModeSticky} {
			t.Run(fmt.Sprintf("%s/%o", component, mode), func(t *testing.T) {
				base := filepath.Join(t.TempDir(), "domlogs")
				dir, err := domlogs.EnsureTenantDir(base, "alice", -1)
				require.NoError(t, err)
				if component == "base" {
					dir = base
				}
				require.NoError(t, os.Chmod(dir, mode))
				restore := domlogs.SetTenantIDFloor(platform.TenantIDFloor{UID: 1000, GID: os.Getegid() + 1}, nil)
				t.Cleanup(restore)
				require.Error(t, domlogs.RequireTenantDir(base, "alice"))
			})
		}
	}
}

func TestLogTreeRejectsTenantOwnedDirectories(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires chown; covered by Linux root container")
	}
	for _, component := range []string{"parent", "base", "tenant"} {
		for _, operation := range []string{"ensure", "require"} {
			t.Run(component+"/"+operation, func(t *testing.T) {
				parent := t.TempDir()
				base := filepath.Join(parent, "domlogs")
				dir, err := domlogs.EnsureTenantDir(base, "alice", -1)
				require.NoError(t, err)
				switch component {
				case "parent":
					dir = parent
				case "base":
					dir = base
				}
				require.NoError(t, os.Chown(dir, 1001, 1001))
				if operation == "ensure" {
					_, err = domlogs.EnsureTenantDir(base, "alice", -1)
				} else {
					err = domlogs.RequireTenantDir(base, "alice")
				}
				require.Error(t, err)
				uid, _, _ := statOwner(t, dir)
				assert.Equal(t, uint32(1001), uid, "do not adopt an untrusted directory")
			})
		}
	}
}

// Ubuntu ships /var/log as root:syslog 0775. A group-writable ancestor is
// safe when only system accounts can be in its group: tenants get ids at or
// above the tenant floor and the agent never adds them to system groups. A
// group in the tenant range, or a world-writable directory, is refused.
func TestLogTreeGroupWritableAncestor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned ancestors; covered by Linux root container")
	}
	for _, tc := range []struct {
		name     string
		mode     os.FileMode
		gid      int
		floor    platform.TenantIDFloor
		floorErr error
		wantErr  bool
	}{
		{"system group", 0o775, 100, platform.TenantIDFloor{UID: 50, GID: 1000}, nil, false},
		{"root group", 0o775, 0, platform.TenantIDFloor{UID: 1000, GID: 1000}, nil, false},
		{"at tenant floor", 0o775, 1000, platform.TenantIDFloor{UID: 2000, GID: 1000}, nil, true},
		{"above tenant floor", 0o775, 1001, platform.TenantIDFloor{UID: 2000, GID: 1000}, nil, true},
		{"world writable", 0o777, 100, platform.TenantIDFloor{UID: 1000, GID: 1000}, nil, true},
		{"unreadable floor", 0o775, 100, platform.TenantIDFloor{UID: 1000, GID: 1000}, os.ErrPermission, true},
		{"malformed floor", 0o775, 100, platform.TenantIDFloor{}, errors.New("invalid GID_MIN"), true},
		{"sticky temporary ancestor", 0o777 | os.ModeSticky, 1000, platform.TenantIDFloor{}, os.ErrPermission, false},
	} {
		for _, operation := range []string{"create", "ensure", "require", "remove"} {
			t.Run(tc.name+"/"+operation, func(t *testing.T) {
				parent := t.TempDir()
				base := filepath.Join(parent, "phpanel", "domlogs")
				dir, err := domlogs.TenantDir(base, "alice")
				require.NoError(t, err)
				sentinel := filepath.Join(parent, "keep.log")
				if operation != "create" {
					_, err = domlogs.EnsureTenantDir(base, "alice", -1)
					require.NoError(t, err)
					sentinel = filepath.Join(dir, "keep.log")
				}
				require.NoError(t, os.WriteFile(sentinel, []byte("keep"), 0600))
				restore := domlogs.SetTenantIDFloor(tc.floor, tc.floorErr)
				t.Cleanup(restore)
				require.NoError(t, os.Chown(parent, 0, tc.gid))
				require.NoError(t, os.Chmod(parent, tc.mode))
				switch operation {
				case "create", "ensure":
					_, err = domlogs.EnsureTenantDir(base, "alice", -1)
				case "require":
					err = domlogs.RequireTenantDir(base, "alice")
				case "remove":
					err = domlogs.RemoveTenantDir(base, "alice")
				}
				if tc.wantErr {
					require.Error(t, err)
					assert.FileExists(t, sentinel)
					if operation == "create" {
						assert.NoDirExists(t, filepath.Join(parent, "phpanel"), "refuse unsafe ancestors before creating any directory")
					}
					return
				}
				require.NoError(t, err)
				if operation == "remove" {
					assert.NoDirExists(t, dir)
				} else {
					assert.DirExists(t, dir)
					assert.FileExists(t, sentinel)
				}
			})
		}
	}
}

func TestLogTreeRejectsGroupWritableDeveloperAncestor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged development agent")
	}
	for _, operation := range []string{"ensure", "require", "remove"} {
		t.Run(operation, func(t *testing.T) {
			parent := t.TempDir()
			base := filepath.Join(parent, "domlogs")
			dir, err := domlogs.EnsureTenantDir(base, "alice", -1)
			require.NoError(t, err)
			sentinel := filepath.Join(dir, "keep.log")
			require.NoError(t, os.WriteFile(sentinel, []byte("keep"), 0600))
			info, err := os.Stat(parent)
			require.NoError(t, err)
			gid := int(info.Sys().(*syscall.Stat_t).Gid)
			restore := domlogs.SetTenantIDFloor(platform.TenantIDFloor{UID: 1000, GID: gid + 1}, nil)
			t.Cleanup(restore)
			require.NoError(t, os.Chmod(parent, 0o775))
			switch operation {
			case "ensure":
				_, err = domlogs.EnsureTenantDir(base, "alice", -1)
			case "require":
				err = domlogs.RequireTenantDir(base, "alice")
			case "remove":
				err = domlogs.RemoveTenantDir(base, "alice")
			}
			require.Error(t, err, "the system-group exception requires a root-owned ancestor")
			assert.FileExists(t, sentinel)
		})
	}
}
