package platform_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestIsDistroPHPFPMUnit(t *testing.T) {
	for unit, want := range map[string]bool{
		"php8.5-fpm.service":    true,
		"php8.3-fpm.service":    true,
		"php-fpm.service":       true,
		"php85-php-fpm.service": true,
		"php8.5-fpm.socket":     false,
		"php8.5-cli.service":    false,
		"phpanel-agent.service": false,
		"nginx.service":         false,
		"php8.5-fpm":            false,
	} {
		assert.Equal(t, want, platform.IsDistroPHPFPMUnit(unit), unit)
	}
}

// A distro php-fpm package enables and starts a shared pool that runs as the
// web server user. Its unit must be masked before the package manager runs,
// so the package's install script cannot start it even briefly.
func TestInstallPackagesMasksDistroPHPFPMBeforeInstall(t *testing.T) {
	for _, tc := range []struct {
		name       string
		newPlat    func(platform.Executor) platform.Platform
		register   func(*platform.MockExecutor, []string)
		pkgs       []string
		installCmd string
		wantMasked []string
	}{
		{
			name:       "debian",
			newPlat:    func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("ubuntu", "26.04", e) },
			register:   registerDebianInstall,
			pkgs:       []string{"nginx", "php8.5-fpm", "php8.5-cli"},
			installCmd: "apt-get",
			wantMasked: []string{"php8.5-fpm.service"},
		},
		{
			name:       "rhel",
			newPlat:    func(e platform.Executor) platform.Platform { return platform.NewRHELProvider("almalinux", "10", e) },
			register:   registerRHELInstall,
			pkgs:       []string{"php85-php-fpm", "php85-php-cli", "php-fpm"},
			installCmd: "dnf",
			wantMasked: []string{"php85-php-fpm.service", "php-fpm.service"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			tc.register(exec, tc.pkgs)
			exec.Register("systemctl", platform.CmdResult{}, nil)

			require.NoError(t, tc.newPlat(exec).InstallPackages(context.Background(), tc.pkgs...))

			var masked []string
			installAt := -1
			for i, rec := range exec.History() {
				if rec.Command == "systemctl" {
					require.Equal(t, 2, len(rec.Args), "%v", rec.Args)
					require.Equal(t, "mask", rec.Args[0])
					assert.Equal(t, -1, installAt, "%s masked after the install ran", rec.Args[1])
					masked = append(masked, rec.Args[1])
				}
				if rec.Command == tc.installCmd && len(rec.Args) > 0 && rec.Args[0] == "install" {
					installAt = i
				}
			}
			assert.Equal(t, tc.wantMasked, masked)
			assert.NotEqual(t, -1, installAt, "the install never ran")
		})
	}
}

func TestInstallPackagesRefusesInstallWhenMaskFails(t *testing.T) {
	exec := platform.NewMockExecutor()
	registerDebianInstall(exec, []string{"php8.5-fpm"})
	exec.Register("systemctl", platform.CmdResult{ExitCode: 1, Stderr: "Access denied"}, nil)

	err := platform.NewDebianProvider("debian", "13", exec).InstallPackages(context.Background(), "php8.5-fpm")
	require.ErrorContains(t, err, "php8.5-fpm.service")
	for _, rec := range exec.History() {
		assert.NotEqual(t, "apt-get", rec.Command, "a php-fpm package must not install while its shared pool could start")
	}
}

// registerDebianInstall makes every package in pkgs available and none
// installed, and accepts the install.
func registerDebianInstall(exec *platform.MockExecutor, pkgs []string) {
	var known strings.Builder
	for _, pkg := range pkgs {
		known.WriteString(pkg + ":\n  Installed: (none)\n  Candidate: 1\n")
	}
	exec.Register("apt-cache", platform.CmdResult{Stdout: known.String()}, nil)
	exec.Register("dpkg-query", platform.CmdResult{ExitCode: 1}, nil)
	exec.Register("apt-get", platform.CmdResult{}, nil)
}

func registerRHELInstall(exec *platform.MockExecutor, pkgs []string) {
	exec.RegisterFunc("dnf", func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "repoquery" {
			return platform.CmdResult{Stdout: strings.Join(pkgs, "\n") + "\n"}, nil
		}
		return platform.CmdResult{}, nil
	})
	exec.Register("rpm", platform.CmdResult{}, nil)
}
