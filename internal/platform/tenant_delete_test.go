package platform_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestDeleteUserRejectsUnverifiedPrimaryGroup(t *testing.T) {
	for _, family := range []string{"debian", "rhel"} {
		for _, tc := range []struct {
			name   string
			result platform.CmdResult
			err    error
		}{
			{name: "lookup execution failure", err: errors.New("lookup failed")},
			{name: "lookup exit failure", result: platform.CmdResult{ExitCode: 1}},
			{name: "unsupported database", result: platform.CmdResult{ExitCode: 3}},
			{name: "empty response"},
			{name: "wrong account", result: platform.CmdResult{Stdout: "bob:x:1001:1001::/home/bob:/bin/sh\n"}},
			{name: "malformed entry", result: platform.CmdResult{Stdout: "alice:x:1001:1001\n"}},
			{name: "malformed gid", result: platform.CmdResult{Stdout: "alice:x:1001:bad::/home/alice:/bin/sh\n"}},
			{name: "system gid", result: platform.CmdResult{Stdout: "alice:x:1001:0::/home/alice:/bin/sh\n"}},
			{name: "negative gid", result: platform.CmdResult{Stdout: "alice:x:1001:-1::/home/alice:/bin/sh\n"}},
			{name: "out of range gid", result: platform.CmdResult{Stdout: "alice:x:1001:4294967295::/home/alice:/bin/sh\n"}},
		} {
			t.Run(family+"/"+tc.name, func(t *testing.T) {
				exec := platform.NewMockExecutor()
				exec.Register("getent", tc.result, tc.err)
				exec.Register("userdel", platform.CmdResult{}, nil)
				var p platform.Platform = platform.NewDebianProvider("debian", "12", exec)
				if family == "rhel" {
					p = platform.NewRHELProvider("almalinux", "10", exec)
				}
				require.Error(t, p.DeleteUser(context.Background(), "alice"))
				for _, call := range exec.History() {
					assert.Equal(t, "getent", call.Command, "identity failure must precede destructive commands")
				}
			})
		}
	}
}

func TestDeleteUserAbsentAccountIsNoOp(t *testing.T) {
	for _, family := range []string{"debian", "rhel"} {
		t.Run(family, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("getent", platform.CmdResult{ExitCode: 2}, nil)
			exec.Register("userdel", platform.CmdResult{ExitCode: 6}, nil)
			var p platform.Platform = platform.NewDebianProvider("debian", "12", exec)
			if family == "rhel" {
				p = platform.NewRHELProvider("almalinux", "10", exec)
			}
			require.NoError(t, p.DeleteUser(context.Background(), "alice"))
			require.Len(t, exec.History(), 1)
		})
	}
}

func TestDeleteTenantGroupChecksPersistedGID(t *testing.T) {
	for _, family := range []string{"debian", "rhel"} {
		for _, tc := range []struct {
			name       string
			gid        int
			group      platform.CmdResult
			wantDelete bool
			wantError  bool
		}{
			{name: "matching group", gid: 1001, group: platform.CmdResult{Stdout: "alice:x:1001:www-data\n"}, wantDelete: true},
			{name: "reassigned group", gid: 1001, group: platform.CmdResult{Stdout: "alice:x:2002:www-data\n"}},
			{name: "already absent", gid: 1001, group: platform.CmdResult{ExitCode: 2}},
			{name: "lookup failed", gid: 1001, group: platform.CmdResult{ExitCode: 1}, wantError: true},
			{name: "invalid identity", gid: 0, group: platform.CmdResult{Stdout: "alice:x:0:www-data\n"}, wantError: true},
		} {
			t.Run(family+"/"+tc.name, func(t *testing.T) {
				exec := platform.NewMockExecutor()
				exec.Register("getent", tc.group, nil)
				exec.Register("groupdel", platform.CmdResult{}, nil)
				var p platform.Platform = platform.NewDebianProvider("debian", "12", exec)
				if family == "rhel" {
					p = platform.NewRHELProvider("almalinux", "10", exec)
				}
				cleaner, ok := p.(interface {
					DeleteTenantGroup(context.Context, string, int) error
				})
				require.True(t, ok, "provider must support group cleanup after account deletion")
				err := cleaner.DeleteTenantGroup(context.Background(), "alice", tc.gid)
				if tc.wantError {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
				deleted := false
				for _, call := range exec.History() {
					assert.NotEqual(t, "userdel", call.Command)
					if call.Command == "groupdel" {
						deleted = true
						assert.Equal(t, []string{"alice"}, call.Args)
					}
				}
				assert.Equal(t, tc.wantDelete, deleted)
			})
		}
	}
}
