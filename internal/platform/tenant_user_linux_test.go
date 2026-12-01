package platform_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// Exercise the actual useradd arguments against isolated account databases.
// --prefix keeps all account and home writes under the temporary directory;
// no host account is created and no host defaults are changed.
func TestCreateUserIgnoresHostGroupDefaults(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires Linux root for useradd --prefix")
	}
	useradd, err := exec.LookPath("useradd")
	if err != nil {
		t.Skip("useradd is not installed")
	}
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	for _, provider := range []struct {
		name string
		new  func(platform.Executor) platform.Platform
	}{
		{"debian", func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("debian", "13", e) }},
		{"rhel", func(e platform.Executor) platform.Platform { return platform.NewRHELProvider("almalinux", "10", e) }},
	} {
		for _, tc := range []struct {
			name       string
			userGroups string
			existing   bool
			explicit   bool
		}{
			{"private group disabled", "no", false, false},
			{"default supplementary groups", "yes", false, false},
			{"existing tenant group", "no", true, false},
			{"explicit tenant group", "no", true, true},
		} {
			t.Run(provider.name+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				require.NoError(t, os.MkdirAll(filepath.Join(root, "etc/default"), 0o755))
				groups := "root:x:0:\nadm:x:4:\nusers:x:100:\n"
				groupEntry := fmt.Sprintf("alice:x:%d:\n", floor.GID+1)
				if tc.existing {
					groups += groupEntry
				}
				for name, content := range map[string]string{
					"passwd":  "root:x:0:0:root:/root:/bin/sh\n",
					"shadow":  "root:!:19000:0:99999:7:::\n",
					"group":   groups,
					"gshadow": "",
					"login.defs": fmt.Sprintf("UID_MIN %d\nUID_MAX %d\nGID_MIN %d\nGID_MAX %d\nUSERGROUPS_ENAB %s\n",
						floor.UID, floor.UID+100, floor.GID, floor.GID+100, tc.userGroups),
					"default/useradd": "GROUP=100\nGROUPS=adm\nCREATE_MAIL_SPOOL=no\n",
				} {
					require.NoError(t, os.WriteFile(filepath.Join(root, "etc", name), []byte(content), 0o600))
				}
				commands := platform.NewMockExecutor()
				groupResult := platform.CmdResult{ExitCode: 2}
				if tc.existing {
					groupResult = platform.CmdResult{Stdout: groupEntry}
				}
				commands.Register("getent", groupResult, nil)
				commands.Register("useradd", platform.CmdResult{}, nil)
				commands.Register("chmod", platform.CmdResult{}, nil)
				gid := 0
				if tc.explicit {
					gid = floor.GID + 1
				}
				require.NoError(t, provider.new(commands).CreateUser(context.Background(), "alice", "/home/alice", 0, gid))
				var args []string
				for _, command := range commands.History() {
					if command.Command == "useradd" {
						args = command.Args
					}
				}
				require.NotEmpty(t, args)
				output, err := exec.CommandContext(t.Context(), useradd, append([]string{"--prefix", root}, args...)...).CombinedOutput()
				require.NoError(t, err, "%s", output)
				passwd, err := os.ReadFile(filepath.Join(root, "etc/passwd"))
				require.NoError(t, err)
				var account []string
				for _, line := range strings.Split(string(passwd), "\n") {
					if strings.HasPrefix(line, "alice:") {
						account = strings.Split(line, ":")
					}
				}
				require.Len(t, account, 7)
				uid, err := strconv.Atoi(account[2])
				require.NoError(t, err)
				actualGID, err := strconv.Atoi(account[3])
				require.NoError(t, err)
				assert.NoError(t, floor.Check(uid, actualGID), "host defaults must not assign a system primary group")
				if tc.existing {
					assert.Equal(t, floor.GID+1, actualGID)
				}
				groupFile, err := os.ReadFile(filepath.Join(root, "etc/group"))
				require.NoError(t, err)
				for _, line := range strings.Split(strings.TrimSpace(string(groupFile)), "\n") {
					fields := strings.Split(line, ":")
					require.Len(t, fields, 4)
					assert.NotContains(t, strings.Split(fields[3], ","), "alice", "tenant must not inherit supplementary groups")
				}
			})
		}
	}
}
