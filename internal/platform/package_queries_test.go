package platform_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestInstalledPackagesNeedNoRepository(t *testing.T) {
	for _, tc := range []struct {
		family, command, output string
		newPlat                 func(platform.Executor) platform.Platform
	}{
		{"debian", "dpkg-query", "ii nginx\n", func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("debian", "13", e) }},
		{"rhel", "rpm", "nginx\n", func(e platform.Executor) platform.Platform { return platform.NewRHELProvider("almalinux", "10", e) }},
	} {
		t.Run(tc.family, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register(tc.command, platform.CmdResult{Stdout: tc.output}, nil)
			require.NoError(t, tc.newPlat(exec).InstallPackages(context.Background(), "nginx"))
			available, err := platform.AvailablePackages(context.Background(), exec, tc.family, []string{"nginx"})
			require.NoError(t, err)
			assert.Equal(t, []string{"nginx"}, available)
			for _, call := range exec.History() {
				assert.Equal(t, tc.command, call.Command, "an installed package must work with its source offline or removed")
			}
		})
	}
}

func TestPackageQueriesFailClosed(t *testing.T) {
	for _, family := range []string{"debian", "rhel"} {
		for _, query := range []string{"installed", "available"} {
			for _, failure := range []string{"exec", "exit", "cancel"} {
				t.Run(family+"/"+query+"/"+failure, func(t *testing.T) {
					exec := platform.NewMockExecutor()
					var plat platform.Platform
					installedCmd, availableCmd := "dpkg-query", "apt-cache"
					installedOutput, availableOutput := "ii nginx\n", "nginx:\n  Installed: (none)\n  Candidate: 1\n"
					if family == "debian" {
						plat = platform.NewDebianProvider("debian", "13", exec)
					} else {
						plat = platform.NewRHELProvider("almalinux", "10", exec)
						installedCmd, availableCmd = "rpm", "dnf"
						installedOutput, availableOutput = "nginx\n", "nginx\n"
					}
					exec.Register(installedCmd, platform.CmdResult{}, nil)
					exec.Register(availableCmd, platform.CmdResult{Stdout: availableOutput}, nil)
					cmd, output := availableCmd, availableOutput
					if query == "installed" {
						cmd, output = installedCmd, installedOutput
					}
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					exec.RegisterFunc(cmd, func([]string) (platform.CmdResult, error) {
						if failure == "exec" {
							return platform.CmdResult{Stdout: output}, errors.New("query unavailable")
						}
						if failure == "cancel" {
							cancel()
							return platform.CmdResult{Stdout: output, ExitCode: 1}, nil
						}
						return platform.CmdResult{Stdout: output, ExitCode: 2, Stderr: "query failed"}, nil
					})
					available, err := platform.AvailablePackages(ctx, exec, family, []string{"nginx", "php-fpm"})
					require.Error(t, err)
					assert.Empty(t, available, "partial query output is not a confirmed package set")
					require.Error(t, plat.InstallPackages(ctx, "nginx", "php-fpm"))
					for _, call := range exec.History() {
						assert.NotContains(t, call.Args, "install", "query failure must not start a partial install")
						assert.NotEqual(t, "systemctl", call.Command)
					}
				})
			}
		}
	}
}

// A failed package manager run can succeed later (a mirror that dropped
// connections); a package no source carries cannot. Callers retry on
// ErrPackageInstall only, so the two must stay distinguishable.
func TestFailedInstallRunIsMarkedRetryable(t *testing.T) {
	for _, family := range []string{"debian", "rhel"} {
		for _, failure := range []string{"exec", "exit", "none"} {
			t.Run(family+"/"+failure, func(t *testing.T) {
				exec := platform.NewMockExecutor()
				var plat platform.Platform
				installCmd := "apt-get"
				if family == "debian" {
					plat = platform.NewDebianProvider("debian", "13", exec)
					exec.Register("dpkg-query", platform.CmdResult{ExitCode: 1}, nil)
					exec.Register("apt-cache", platform.CmdResult{Stdout: "nginx:\n  Installed: (none)\n  Candidate: 1\nphp8.1-fpm:\n  Installed: (none)\n  Candidate: (none)\n"}, nil)
				} else {
					plat = platform.NewRHELProvider("almalinux", "10", exec)
					exec.Register("rpm", platform.CmdResult{}, nil)
					installCmd = "dnf"
				}
				install := func() (platform.CmdResult, error) {
					switch failure {
					case "exec":
						return platform.CmdResult{}, errors.New("fork failed")
					case "exit":
						return platform.CmdResult{ExitCode: 100, Stderr: "E: Failed to fetch https://mirror.example/pool/n/nginx.deb  unexpected eof"}, nil
					}
					return platform.CmdResult{}, nil
				}
				exec.RegisterFunc(installCmd, func(args []string) (platform.CmdResult, error) {
					switch args[0] {
					case "repoquery":
						return platform.CmdResult{Stdout: "nginx\n"}, nil
					case "clean":
						return platform.CmdResult{}, nil
					}
					return install()
				})

				err := plat.InstallPackages(context.Background(), "nginx", "php8.1-fpm")
				require.Error(t, err, "php8.1-fpm has no candidate")
				assert.Contains(t, err.Error(), "php8.1-fpm")
				if failure == "none" {
					assert.NotErrorIs(t, err, platform.ErrPackageInstall, "a missing package fails the same way on every run")
				} else {
					assert.ErrorIs(t, err, platform.ErrPackageInstall)
				}
			})
		}
	}
}

func TestAvailablePackagesEmptyRequestDoesNotQuery(t *testing.T) {
	exec := platform.NewMockExecutor()
	for _, family := range []string{"debian", "rhel"} {
		pkgs, err := platform.AvailablePackages(context.Background(), exec, family, nil)
		require.NoError(t, err)
		assert.Empty(t, pkgs)
	}
	assert.Empty(t, exec.History())
}
