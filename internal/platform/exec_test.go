package platform_test

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

// ---------------------------------------------------------------------------
// MockExecutor tests
// ---------------------------------------------------------------------------

func TestMockExecutor_Run_registered(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("useradd", platform.CmdResult{ExitCode: 0, Stdout: "ok"}, nil)

	ctx := context.Background()
	res, err := mock.Run(ctx, "useradd", "-m", "alice")

	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, "ok", res.Stdout)
}

func TestMockExecutor_Run_unexpected(t *testing.T) {
	mock := platform.NewMockExecutor()

	_, err := mock.Run(context.Background(), "unknown-cmd")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected command")
}

func TestMockExecutor_History(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("useradd", platform.CmdResult{}, nil)
	mock.Register("userdel", platform.CmdResult{}, nil)

	ctx := context.Background()
	_, _ = mock.Run(ctx, "useradd", "-m", "alice")
	_, _ = mock.Run(ctx, "userdel", "-r", "alice")

	history := mock.History()
	require.Len(t, history, 2)

	assert.Equal(t, "useradd", history[0].Command)
	assert.Equal(t, []string{"-m", "alice"}, history[0].Args)

	assert.Equal(t, "userdel", history[1].Command)
	assert.Equal(t, []string{"-r", "alice"}, history[1].Args)
}

// ---------------------------------------------------------------------------
// DebianProvider with MockExecutor
// ---------------------------------------------------------------------------

func TestProviders_CreateUserMarksManagedTenant(t *testing.T) {
	for _, tc := range []struct {
		name string
		new  func(platform.Executor) platform.Platform
	}{
		{
			name: "debian",
			new: func(exec platform.Executor) platform.Platform {
				return platform.NewDebianProvider("debian", "13", exec)
			},
		},
		{
			name: "rhel",
			new: func(exec platform.Executor) platform.Platform {
				return platform.NewRHELProvider("almalinux", "10", exec)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("useradd", platform.CmdResult{ExitCode: 0}, nil)
			exec.Register("chmod", platform.CmdResult{ExitCode: 0}, nil)

			err := tc.new(exec).CreateUser(context.Background(), "alice", "/home/alice", 1001, 1001)
			require.NoError(t, err)

			history := exec.History()
			require.Len(t, history, 2,
				"CreateUser must run useradd then chmod 0750 — without the chmod, useradd's default 0700 home blocks nginx")
			assert.Equal(t, "useradd", history[0].Command)
			assert.Equal(t, []string{"-m", "-d", "/home/alice", "-G", "", "-u", "1001", "-g", "1001", "-c", "PHPanel managed tenant", "-s", "/usr/sbin/nologin", "alice"}, history[0].Args)
			assert.Equal(t, "chmod", history[1].Command)
			assert.Equal(t, []string{"0750", "/home/alice"}, history[1].Args)
		})
	}
}

func TestDebianProvider_CreateUser_ZeroUIDOmitsFlag(t *testing.T) {
	// uid <= 0 means "let the distro auto-allocate". Forcing -u 0
	// on useradd would refuse with "UID 0 is not unique" because
	// root already owns it — confirmed during the first
	// live provision.
	mock := platform.NewMockExecutor()
	// getent returns exit 2 when the group doesn't exist, so CreateUser
	// requests a private group (no -g, no -N).
	mock.Register("getent", platform.CmdResult{ExitCode: 2}, nil)
	mock.Register("useradd", platform.CmdResult{ExitCode: 0}, nil)
	mock.Register("chmod", platform.CmdResult{ExitCode: 0}, nil)

	p := platform.NewDebianProvider("debian", "13", mock)
	require.NoError(t, p.CreateUser(context.Background(), "alice", "/home/alice", 0, 0))

	history := mock.History()
	require.Len(t, history, 3, "getent group check + useradd + chmod")
	assert.Equal(t, "getent", history[0].Command)
	args := history[1].Args
	for _, a := range args {
		assert.NotEqual(t, "-u", a, "uid=0 must omit -u so useradd auto-allocates")
		assert.NotEqual(t, "-g", a, "gid=0 must omit -g so the user gets the auto-created group")
		assert.NotEqual(t, "-N", a, "no orphan group means no -N either")
	}
	assert.Contains(t, args, "alice")
	assert.Contains(t, args, "-m")
	assert.Contains(t, args, "-U", "private groups must not depend on host defaults")
}

func TestDebianProvider_CreateUser_ReusesOrphanGroup(t *testing.T) {
	// Simulates the "panel hard-deleted the account but the agent's
	// matching system group is still in /etc/group" path. Without the
	// fallback, useradd would abort with exit 9 (group exists).
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	mock := platform.NewMockExecutor()
	// getent prints the group entry; the gid is what CreateUser checks
	// before adopting it.
	mock.Register("getent", platform.CmdResult{Stdout: fmt.Sprintf("alice:x:%d:\n", floor.GID+1)}, nil)
	mock.Register("useradd", platform.CmdResult{ExitCode: 0}, nil)
	mock.Register("chmod", platform.CmdResult{ExitCode: 0}, nil)

	p := platform.NewDebianProvider("debian", "13", mock)
	require.NoError(t, p.CreateUser(context.Background(), "alice", "/home/alice", 0, 0))

	history := mock.History()
	require.Len(t, history, 3)
	args := history[1].Args
	assert.Contains(t, args, "-N", "orphan group must skip auto-group creation")
	assert.Contains(t, args, "-g", "and pin the new user to the existing group")
	gIdx := indexOf(args, "-g")
	require.GreaterOrEqual(t, gIdx, 0)
	assert.Equal(t, "alice", args[gIdx+1])
}

// An existing group that shares the tenant's name is adopted as the new
// account's primary group. A group below GID_MIN belongs to the host (shadow,
// disk, staff, sudo, ...): adopting one would hand every tenant process that
// group's privileges, so CreateUser must refuse before useradd runs.
func TestProviders_CreateUserRefusesSystemGroupAdoption(t *testing.T) {
	for _, tc := range []struct {
		name string
		new  func(platform.Executor) platform.Platform
	}{
		{name: "debian", new: func(exec platform.Executor) platform.Platform {
			return platform.NewDebianProvider("debian", "13", exec)
		}},
		{name: "rhel", new: func(exec platform.Executor) platform.Platform {
			return platform.NewRHELProvider("almalinux", "10", exec)
		}},
	} {
		for _, entry := range []string{
			"alice:x:42:\n",
			"alice:x:0:\n",
			"alice:x:notanumber:\n",
			"",
		} {
			t.Run(tc.name+"/"+strings.TrimSpace(entry), func(t *testing.T) {
				exec := platform.NewMockExecutor()
				exec.Register("getent", platform.CmdResult{Stdout: entry}, nil)
				exec.Register("useradd", platform.CmdResult{ExitCode: 0}, nil)
				exec.Register("chmod", platform.CmdResult{ExitCode: 0}, nil)

				err := tc.new(exec).CreateUser(context.Background(), "alice", "/home/alice", 0, 0)
				require.Error(t, err)
				for _, rec := range exec.History() {
					assert.NotEqual(t, "useradd", rec.Command, "no account may be created on a system group")
				}
			})
		}
	}
}

// An explicit uid/gid below the tenant floor would create the account inside
// the system range; refuse it rather than pass it to useradd.
func TestProviders_CreateUserRefusesExplicitSystemIDs(t *testing.T) {
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	for _, ids := range [][2]int{{33, 0}, {0, 42}, {floor.UID - 1, floor.GID - 1}} {
		exec := platform.NewMockExecutor()
		exec.Register("getent", platform.CmdResult{ExitCode: 2}, nil)
		exec.Register("useradd", platform.CmdResult{ExitCode: 0}, nil)
		exec.Register("chmod", platform.CmdResult{ExitCode: 0}, nil)

		err := platform.NewDebianProvider("debian", "13", exec).CreateUser(context.Background(), "alice", "/home/alice", ids[0], ids[1])
		require.Error(t, err, "uid=%d gid=%d", ids[0], ids[1])
		for _, rec := range exec.History() {
			assert.NotEqual(t, "useradd", rec.Command)
		}
	}
}

// Every account operation acts on the host account database as root; a
// reserved system name must be refused before any command runs.
func TestProvidersRefuseReservedAccountNames(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		new  func(platform.Executor) platform.Platform
	}{
		{name: "debian", new: func(exec platform.Executor) platform.Platform {
			return platform.NewDebianProvider("debian", "13", exec)
		}},
		{name: "rhel", new: func(exec platform.Executor) platform.Platform {
			return platform.NewRHELProvider("almalinux", "10", exec)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			p := tc.new(exec)
			require.Error(t, p.CreateUser(ctx, "root", "/home/root", 0, 0))
			require.Error(t, p.DeleteUser(ctx, "mysql"))
			require.Error(t, p.LockUser(ctx, "www-data"))
			require.Error(t, p.UnlockUser(ctx, "postfix"))
			require.Error(t, p.AddUserToGroup(ctx, p.WebServerUser(), "shadow"))
			assert.Empty(t, exec.History())
		})
	}
}

func TestProvidersAddWebServerUserToTenantGroup(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("usermod", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("getent", platform.CmdResult{Stdout: "alice:x:1001:"}, nil)
	p := platform.NewRHELProvider("almalinux", "10", exec)
	require.NoError(t, p.AddUserToGroup(context.Background(), p.WebServerUser(), "alice"))
	require.Len(t, exec.History(), 2)
	assert.Equal(t, []string{"-aG", "alice", "nginx"}, exec.History()[1].Args)
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}

func TestDebianProvider_AddUserToGroup(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("usermod", platform.CmdResult{ExitCode: 0}, nil)
	mock.Register("getent", platform.CmdResult{Stdout: "alice:x:1001:"}, nil)

	p := platform.NewDebianProvider("debian", "12", mock)
	err := p.AddUserToGroup(context.Background(), "www-data", "alice")
	require.NoError(t, err)

	history := mock.History()
	require.Len(t, history, 2)
	assert.Equal(t, "usermod", history[1].Command)
	assert.Equal(t, []string{"-aG", "alice", "www-data"}, history[1].Args)
}

func TestDebianProvider_WebServerUser(t *testing.T) {
	mock := platform.NewMockExecutor()
	p := platform.NewDebianProvider("debian", "13", mock)
	assert.Equal(t, "www-data", p.WebServerUser(),
		"Debian's nginx package runs as www-data; the per-tenant socket grant assumes this exact name")
}

func TestRHELProviderInstallPackagesFiltersUnavailableAndInstalled(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("dnf", func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "repoquery" {
			assert.Contains(t, args, "--disablerepo=phpanel")
			assert.Contains(t, args, "--disablerepo=nsjail")
			return platform.CmdResult{Stdout: "nginx\nknot-utils\nphp84-php-fpm\n"}, nil
		}
		if len(args) > 0 && args[0] == "install" {
			assert.Equal(t, []string{"install", "-y", "--disablerepo=phpanel", "--disablerepo=nsjail", "knot-utils", "php84-php-fpm"}, args)
			return platform.CmdResult{}, nil
		}
		return platform.CmdResult{ExitCode: 1}, nil
	})
	mock.RegisterFunc("rpm", func(args []string) (platform.CmdResult, error) {
		assert.Equal(t, []string{"-qa", "--qf", "%{NAME}\n"}, args)
		return platform.CmdResult{Stdout: "nginx\n"}, nil
	})
	mock.Register("systemctl", platform.CmdResult{}, nil)

	p := platform.NewRHELProvider("almalinux", "10", mock)
	err := p.InstallPackages(context.Background(), "nginx", "missing-pkg", "knot-utils", "php84-php-fpm")
	// The available packages still install; the unavailable one is reported.
	require.ErrorContains(t, err, "missing-pkg")

	history := mock.History()
	require.Len(t, history, 4)
	assert.Equal(t, "rpm", history[0].Command)
	assert.Equal(t, "dnf", history[1].Command)
	assert.Equal(t, "systemctl", history[2].Command)
	assert.Equal(t, []string{"mask", "php84-php-fpm.service"}, history[2].Args)
	assert.Equal(t, "dnf", history[3].Command)
}

// A requested package that no configured source offers must fail the
// install, so a runtime that needs it is reported degraded instead of
// launching without it. The available packages still install: host
// bootstrap asks for every runtime version at once.
func TestInstallPackagesReportsUnavailablePackages(t *testing.T) {
	for _, tc := range []struct {
		name       string
		newPlat    func(platform.Executor) platform.Platform
		register   func(*platform.MockExecutor, []string)
		installCmd string
	}{
		{
			name:       "debian",
			newPlat:    func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("ubuntu", "26.04", e) },
			register:   registerDebianInstall,
			installCmd: "apt-get",
		},
		{
			name:       "rhel",
			newPlat:    func(e platform.Executor) platform.Platform { return platform.NewRHELProvider("almalinux", "10", e) },
			register:   registerRHELInstall,
			installCmd: "dnf",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			tc.register(exec, []string{"nginx", "logrotate"})

			err := tc.newPlat(exec).InstallPackages(context.Background(), "nginx", "php8.4-cli", "logrotate", "php8.4-intl")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "php8.4-cli")
			assert.Contains(t, err.Error(), "php8.4-intl")
			assert.NotContains(t, err.Error(), "nginx")

			var installArgs []string
			for _, rec := range exec.History() {
				if rec.Command == tc.installCmd && len(rec.Args) > 0 && rec.Args[0] == "install" {
					installArgs = rec.Args
				}
			}
			assert.Contains(t, installArgs, "nginx")
			assert.Contains(t, installArgs, "logrotate")
			assert.NotContains(t, installArgs, "php8.4-cli")
			if tc.installCmd == "apt-get" {
				assert.Contains(t, strings.Join(installArgs, " "), "-o Acquire::Retries=3")
			}
		})
	}
}

// AvailablePackages is the availability query InstallPackages uses, exposed
// so host validation judges a runtime by the same source.
func TestAvailablePackages(t *testing.T) {
	ctx := context.Background()

	debian := platform.NewMockExecutor()
	debian.Register("dpkg-query", platform.CmdResult{ExitCode: 1}, nil)
	debian.Register("apt-cache", platform.CmdResult{Stdout: "nginx:\n  Installed: (none)\n  Candidate: 1\nphp8.4-fpm:\n  Candidate: (none)\nphp8.5-fpm:\n  Candidate: 1\n"}, nil)
	got, err := platform.AvailablePackages(ctx, debian, "debian", []string{"nginx", "php8.4-fpm", "php8.5-fpm"})
	require.NoError(t, err)
	assert.Equal(t, []string{"nginx", "php8.5-fpm"}, got)
	// apt-cache policy output is parsed, so it must not be translated. The
	// locale rides in the environment; the command stays apt-cache.
	history := debian.History()
	query := history[len(history)-1]
	assert.Equal(t, "apt-cache", query.Command)
	assert.Equal(t, []string{"policy", "nginx", "php8.4-fpm", "php8.5-fpm"}, query.Args)
	require.NotEmpty(t, query.Env)
	assert.Equal(t, "LC_ALL=C", query.Env[len(query.Env)-1])

	rhel := platform.NewMockExecutor()
	rhel.Register("rpm", platform.CmdResult{}, nil)
	rhel.RegisterFunc("dnf", func(args []string) (platform.CmdResult, error) {
		assert.Equal(t, []string{"repoquery", "--available", "--qf", "%{name}", "--disablerepo=phpanel", "--disablerepo=nsjail", "php85-php-fpm", "php84-php-fpm"}, args)
		return platform.CmdResult{Stdout: "php85-php-fpm\n"}, nil
	})
	got, err = platform.AvailablePackages(ctx, rhel, "rhel", []string{"php85-php-fpm", "php84-php-fpm"})
	require.NoError(t, err)
	assert.Equal(t, []string{"php85-php-fpm"}, got)

	_, err = platform.AvailablePackages(ctx, platform.NewMockExecutor(), "arch", []string{"nginx"})
	require.Error(t, err)
}

func TestInstallPackagesWithNothingAvailableRunsNoInstall(t *testing.T) {
	exec := platform.NewMockExecutor()
	registerDebianInstall(exec, nil)

	err := platform.NewDebianProvider("ubuntu", "26.04", exec).InstallPackages(context.Background(), "php8.4-fpm")
	require.ErrorContains(t, err, "php8.4-fpm")
	for _, rec := range exec.History() {
		assert.NotEqual(t, "apt-get", rec.Command)
		assert.NotEqual(t, "systemctl", rec.Command)
	}
}

func TestRHELProviderInstallPackagesCleansAndRetriesDNFCacheFailure(t *testing.T) {
	mock := platform.NewMockExecutor()
	installCalls := 0
	mock.RegisterFunc("dnf", func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "repoquery" {
			return platform.CmdResult{Stdout: "nginx\n"}, nil
		}
		if len(args) > 1 && args[0] == "clean" && args[1] == "packages" {
			return platform.CmdResult{}, nil
		}
		if len(args) > 0 && args[0] == "install" {
			installCalls++
			if installCalls == 1 {
				return platform.CmdResult{ExitCode: 1, Stderr: "No such file or directory: /var/cache/dnf/pkg.rpm"}, nil
			}
			return platform.CmdResult{}, nil
		}
		return platform.CmdResult{ExitCode: 1}, nil
	})
	mock.RegisterFunc("rpm", func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{}, nil
	})

	p := platform.NewRHELProvider("almalinux", "10", mock)
	require.NoError(t, p.InstallPackages(context.Background(), "nginx"))

	history := mock.History()
	require.Len(t, history, 5)
	assert.Equal(t, "-qa", history[0].Args[0])
	assert.Equal(t, "repoquery", history[1].Args[0])
	assert.Equal(t, "install", history[2].Args[0])
	assert.Equal(t, []string{"clean", "packages"}, history[3].Args)
	assert.Equal(t, "install", history[4].Args[0])
}

func TestDeleteUserRemovesLeftoverPrivateGroup(t *testing.T) {
	for _, plat := range []struct {
		name string
		new  func(platform.Executor) platform.Platform
	}{
		{name: "debian", new: func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("debian", "12", e) }},
		{name: "rhel", new: func(e platform.Executor) platform.Platform { return platform.NewRHELProvider("almalinux", "10", e) }},
	} {
		for _, tc := range []struct {
			name         string
			group        platform.CmdResult
			wantGroupdel bool
		}{
			// userdel keeps a group with members; the web server user is in every tenant group.
			{name: "private group kept by userdel", group: platform.CmdResult{Stdout: "alice:x:1001:www-data\n"}, wantGroupdel: true},
			{name: "group removed by userdel", group: platform.CmdResult{ExitCode: 2}},
			{name: "same name, other gid", group: platform.CmdResult{Stdout: "alice:x:2002:\n"}},
		} {
			t.Run(plat.name+"/"+tc.name, func(t *testing.T) {
				mock := platform.NewMockExecutor()
				mock.RegisterFunc("getent", func(args []string) (platform.CmdResult, error) {
					if args[0] == "passwd" {
						return platform.CmdResult{Stdout: "alice:x:1001:1001::/home/alice:/usr/sbin/nologin\n"}, nil
					}
					return tc.group, nil
				})
				mock.Register("userdel", platform.CmdResult{}, nil)
				mock.Register("groupdel", platform.CmdResult{}, nil)

				require.NoError(t, plat.new(mock).DeleteUser(context.Background(), "alice"))

				var commands []string
				for _, rec := range mock.History() {
					commands = append(commands, rec.Command+" "+strings.Join(rec.Args, " "))
				}
				assert.Contains(t, commands, "userdel -r alice")
				if tc.wantGroupdel {
					assert.Equal(t, "groupdel alice", commands[len(commands)-1])
				} else {
					assert.NotContains(t, commands, "groupdel alice")
				}
			})
		}
	}
}

func TestDeleteUserOfMissingAccountSkipsGroup(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("getent", platform.CmdResult{ExitCode: 2}, nil)
	mock.Register("userdel", platform.CmdResult{}, nil)

	require.NoError(t, platform.NewDebianProvider("debian", "12", mock).DeleteUser(context.Background(), "alice"))
	for _, rec := range mock.History() {
		assert.NotEqual(t, "groupdel", rec.Command)
	}
}

func TestDebianProvider_AddNftablesRule(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("nft", platform.CmdResult{ExitCode: 0}, nil)

	p := platform.NewDebianProvider("debian", "12", mock)
	added, err := p.AddNftablesRule(context.Background(), 1001)
	require.NoError(t, err)
	assert.True(t, added, "a rule that was not in the chain is a real change")

	history := mock.History()
	require.Len(t, history, 8)
	assert.Equal(t, "nft", history[0].Command)
	assert.Equal(t, []string{"-a", "list", "chain", "inet", "phpanel", "output"}, history[0].Args)
	assert.Equal(t, []string{
		"add", "rule", "inet", "phpanel", "output",
		"meta", "skuid", "1001",
		"ip", "daddr", "169.254.0.0/16", "drop",
		"comment", "phpanel-uid-1001-metadata",
	}, history[1].Args)
	assert.Equal(t, []string{"-a", "list", "chain", "inet", "phpanel", "output"}, history[2].Args)
	assert.Equal(t, []string{
		"add", "rule", "inet", "phpanel", "output",
		"meta", "skuid", "1001", "ip6", "daddr", "{ fe80::/10, fd00:ec2::254 }", "drop",
		"comment", "phpanel-uid-1001-metadata-v6",
	}, history[3].Args)
	assert.Equal(t, []string{"add", "rule", "inet", "phpanel", "output", "meta", "skuid", "1001", "tcp", "dport", "{ 25, 8891, 11332, 11333, 11334 }", "drop", "comment", "phpanel-uid-1001-mail"}, history[5].Args)
	for _, call := range history {
		assert.NotContains(t, call.Args, "input", "tenant listeners are refused by the bootstrap cgroup rule, not per uid")
	}
}

func TestDebianProvider_AddNftablesRule_AlreadyExists(t *testing.T) {
	mock := platform.NewMockExecutor()
	// List returns output containing the comment — rule already exists
	mock.Register("nft", platform.CmdResult{
		ExitCode: 0,
		Stdout: `  meta skuid 1001 ct state new drop comment "phpanel-uid-1001" # handle 42` + "\n" +
			`  meta skuid 1001 ip daddr 169.254.0.0/16 drop comment "phpanel-uid-1001-metadata" # handle 43` + "\n" +
			`  meta skuid 1001 ip6 daddr { fe80::/10, fd00:ec2::254 } drop comment "phpanel-uid-1001-metadata-v6" # handle 44` + "\n" +
			`  meta skuid 1001 tcp dport { 25, 8891, 11332-11334 } drop comment "phpanel-uid-1001-mail" # handle 45` + "\n" +
			`  meta skuid 1001 ip daddr 127.0.0.1 tcp dport { 10001, 10002 } drop comment "phpanel-uid-1001-srs" # handle 46` + "\n",
	}, nil)

	p := platform.NewDebianProvider("debian", "12", mock)
	added, err := p.AddNftablesRule(context.Background(), 1001)
	require.NoError(t, err)
	assert.False(t, added,
		"an already-present rule is not drift; reporting it reloads services and emits an event every reconcile tick")

	// Only the list calls, no add call
	history := mock.History()
	require.Len(t, history, 4)
	assert.Equal(t, "nft", history[0].Command)
	assert.Equal(t, []string{"-a", "list", "chain", "inet", "phpanel", "output"}, history[0].Args)
	assert.Equal(t, []string{"-a", "list", "chain", "inet", "phpanel", "output"}, history[1].Args)
}

func TestDebianProvider_UserExists_true(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("id", platform.CmdResult{ExitCode: 0}, nil)

	p := platform.NewDebianProvider("debian", "12", mock)
	assert.True(t, p.UserExists(context.Background(), "alice"))
}

func TestDebianProvider_UserExists_false(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("id", platform.CmdResult{ExitCode: 1}, nil)

	p := platform.NewDebianProvider("debian", "12", mock)
	assert.False(t, p.UserExists(context.Background(), "nobody"))
}

func TestProvidersRecognizeManagedTenantUsers(t *testing.T) {
	type managedUserProvider interface {
		IsManagedTenantUser(context.Context, string, string) (bool, error)
		TenantUserHomeMatches(context.Context, string, string) (bool, error)
	}
	providers := []struct {
		name string
		new  func(platform.Executor) managedUserProvider
	}{
		{
			name: "debian",
			new: func(exec platform.Executor) managedUserProvider {
				return platform.NewDebianProvider("debian", "13", exec)
			},
		},
		{
			name: "rhel",
			new: func(exec platform.Executor) managedUserProvider {
				return platform.NewRHELProvider("rhel", "9", exec)
			},
		},
	}
	tests := []struct {
		name      string
		result    platform.CmdResult
		resultErr error
		username  string
		homeDir   string
		want      bool
		wantHome  bool
		wantErr   bool
	}{
		{
			name: "matching marker and home",
			result: platform.CmdResult{
				Stdout: "alice:x:1001:1001:PHPanel managed tenant:/home/alice:/usr/sbin/nologin\n",
			},
			username: "alice",
			homeDir:  "/home/alice",
			want:     true,
			wantHome: true,
		},
		{
			name: "unmarked account",
			result: platform.CmdResult{
				Stdout: "alice:x:1001:1001:Alice:/home/alice:/usr/sbin/nologin\n",
			},
			username: "alice",
			homeDir:  "/home/alice",
			wantHome: true,
		},
		{
			name: "different home",
			result: platform.CmdResult{
				Stdout: "alice:x:1001:1001:PHPanel managed tenant:/srv/alice:/usr/sbin/nologin\n",
			},
			username: "alice",
			homeDir:  "/home/alice",
		},
		{
			name:     "missing account",
			result:   platform.CmdResult{ExitCode: 2},
			username: "alice",
			homeDir:  "/home/alice",
		},
		{
			name:      "lookup failure",
			resultErr: errors.New("getent unavailable"),
			username:  "alice",
			homeDir:   "/home/alice",
			wantErr:   true,
		},
	}
	for _, provider := range providers {
		for _, tc := range tests {
			t.Run(provider.name+"/"+tc.name, func(t *testing.T) {
				exec := platform.NewMockExecutor()
				exec.Register("getent", tc.result, tc.resultErr)
				got, err := provider.new(exec).IsManagedTenantUser(context.Background(), tc.username, tc.homeDir)
				if tc.wantErr {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
				assert.Equal(t, tc.want, got)
				homeMatches, homeErr := provider.new(exec).TenantUserHomeMatches(context.Background(), tc.username, tc.homeDir)
				if tc.wantErr {
					require.Error(t, homeErr)
				} else {
					require.NoError(t, homeErr)
				}
				assert.Equal(t, tc.wantHome, homeMatches)
			})
		}
	}
}

func TestDebianProvider_CreateUser_error(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("useradd", platform.CmdResult{ExitCode: 1, Stderr: "user exists"}, nil)

	p := platform.NewDebianProvider("debian", "12", mock)
	err := p.CreateUser(context.Background(), "alice", "/home/alice", 1001, 1001)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "useradd")
}

func TestProviderValidateServiceConfigDovecotUsesDoveconf(t *testing.T) {
	cases := []struct {
		name string
		prov func(platform.Executor) platform.Platform
	}{
		{
			name: "debian",
			prov: func(exec platform.Executor) platform.Platform {
				return platform.NewDebianProvider("debian", "13", exec)
			},
		},
		{
			name: "rhel",
			prov: func(exec platform.Executor) platform.Platform {
				return platform.NewRHELProvider("almalinux", "10", exec)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := platform.NewMockExecutor()
			mock.Register("doveconf", platform.CmdResult{ExitCode: 0}, nil)

			require.NoError(t, tc.prov(mock).ValidateServiceConfig(context.Background(), "dovecot"))

			history := mock.History()
			require.Len(t, history, 1)
			assert.Equal(t, "doveconf", history[0].Command)
			assert.Equal(t, []string{"-n"}, history[0].Args)
		})
	}
}

func TestProviderValidateServiceConfigDovecotReportsFailure(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("doveconf", platform.CmdResult{ExitCode: 89, Stderr: "bad passdb"}, nil)
	p := platform.NewDebianProvider("debian", "13", mock)

	err := p.ValidateServiceConfig(context.Background(), "dovecot")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "dovecot config validation failed")
	assert.Contains(t, err.Error(), "bad passdb")
}

// ---------------------------------------------------------------------------
// DebianProvider.LookupUserIDs
// ---------------------------------------------------------------------------

func TestDebianProvider_LookupUserIDs_CurrentUser(t *testing.T) {
	mock := platform.NewMockExecutor()
	p := platform.NewDebianProvider("debian", "12", mock)

	// Look up the current user — should always work.
	currentUser, err := user.Current()
	require.NoError(t, err)

	uid, gid, err := p.LookupUserIDs(context.Background(), currentUser.Username)
	require.NoError(t, err)

	expectedUID, _ := strconv.Atoi(currentUser.Uid)
	expectedGID, _ := strconv.Atoi(currentUser.Gid)
	assert.Equal(t, expectedUID, uid)
	assert.Equal(t, expectedGID, gid)
}

func TestDebianProvider_LookupUserIDs_Missing(t *testing.T) {
	mock := platform.NewMockExecutor()
	p := platform.NewDebianProvider("debian", "12", mock)

	_, _, err := p.LookupUserIDs(context.Background(), "nonexistent_user_12345")
	assert.Error(t, err)
}

func TestProvidersRefuseWebAccessToSystemGroup(t *testing.T) {
	for _, family := range []string{"debian", "rhel"} {
		for _, entry := range []string{"alice:x:27:", "alice:x:999:", "alice:x:4294967295:", "malformed"} {
			t.Run(family+"/"+entry, func(t *testing.T) {
				exec := platform.NewMockExecutor()
				exec.Register("getent", platform.CmdResult{Stdout: entry}, nil)
				exec.Register("usermod", platform.CmdResult{}, nil)
				var p platform.Platform = platform.NewDebianProvider("debian", "13", exec)
				if family == "rhel" {
					p = platform.NewRHELProvider("almalinux", "10", exec)
				}
				err := p.AddUserToGroup(context.Background(), p.WebServerUser(), "alice")
				require.Error(t, err)
				for _, call := range exec.History() {
					assert.NotEqual(t, "usermod", call.Command)
				}
			})
		}
	}
}

// RunInputEnv hands the child both its standard input and a replaced
// environment, so a secret reaches it without its command line or the
// agent's environment.
func TestRealExecutorRunInputEnv(t *testing.T) {
	t.Setenv("AGENT_ONLY", "parent")
	for _, env := range [][]string{nil, {}} {
		res, err := platform.NewRealExecutor().RunInputEnv(t.Context(), env, "", "sh", "-c", `printf '%s' "${AGENT_ONLY:-unset}"`)
		require.NoError(t, err)
		require.Zero(t, res.ExitCode)
		assert.Equal(t, "unset", res.Stdout)
	}

	res, err := platform.NewRealExecutor().RunInputEnv(context.Background(), []string{"HOME=/nonexistent", "PATH=/usr/bin:/bin"},
		"secret-line\n", "sh", "-c", `printf '%s|' "$HOME" "${AGENT_ONLY:-unset}"; cat`)
	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, "/nonexistent|unset|secret-line\n", res.Stdout)
}

func TestMockExecutorRunInputEnv(t *testing.T) {
	m := platform.NewMockExecutor()
	m.RegisterInputFunc("knotc", func(stdin string, args []string) (platform.CmdResult, error) {
		m.RegisterInputFunc("knotc", func(string, []string) (platform.CmdResult, error) {
			return platform.CmdResult{ExitCode: 1}, nil
		})
		return platform.CmdResult{Stdout: "got " + stdin}, nil
	})
	res, err := m.RunInputEnv(context.Background(), []string{"HOME=/nonexistent"}, "x\n", "knotc")
	require.NoError(t, err)
	assert.Equal(t, "got x\n", res.Stdout)
	h := m.History()
	require.Len(t, h, 1)
	assert.Equal(t, "x\n", h[0].Stdin)
	assert.Equal(t, []string{"HOME=/nonexistent"}, h[0].Env)
	res, err = m.RunInputEnv(t.Context(), nil, "retry\n", "knotc")
	require.NoError(t, err)
	assert.Equal(t, 1, res.ExitCode)
}

func TestMockExecutorRegisterInputDuringRun(t *testing.T) {
	m := platform.NewMockExecutor()
	handler := func(string, []string) (platform.CmdResult, error) {
		return platform.CmdResult{}, nil
	}
	m.RegisterInputFunc("knotc", handler)
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.RegisterInputFunc("knotc", handler)
	}()
	_, err := m.RunInputEnv(t.Context(), nil, "", "knotc")
	<-done
	require.NoError(t, err)
}
