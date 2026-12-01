package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func readRooted(t *testing.T, root, path string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(root, path))
	require.NoError(t, err)
	return string(body)
}

// Bootstrap persists both settings in sysctl.d and turns on any the running
// kernel has off, so the agent's root work in tenant homes has the kernel's
// link protection behind it now and after a reboot.
func TestEnsureLinkProtectionEnablesAndPersists(t *testing.T) {
	root := t.TempDir()
	writeValidationFile(t, root, protectedHardlinksPath, "0\n")
	writeValidationFile(t, root, protectedSymlinksPath, "0\n")

	require.NoError(t, ensureLinkProtection(root))

	assert.Equal(t, "1", readTrimmed(t, root, protectedHardlinksPath))
	assert.Equal(t, "1", readTrimmed(t, root, protectedSymlinksPath))
	conf := readRooted(t, root, linkProtectionConfFile)
	assert.Contains(t, conf, "fs.protected_hardlinks = 1\n")
	assert.Contains(t, conf, "fs.protected_symlinks = 1\n")

	require.NoError(t, ensureLinkProtection(root), "a converged host is a no-op")
	assert.Equal(t, conf, readRooted(t, root, linkProtectionConfFile))
}

// A kernel without the setting, or one that refuses it, is an error: the
// operator must know the host runs without the protection.
func TestEnsureLinkProtectionReportsAMissingSetting(t *testing.T) {
	root := t.TempDir()
	writeValidationFile(t, root, protectedHardlinksPath, "1\n")

	err := ensureLinkProtection(root)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrLinkProtection)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.Contains(t, err.Error(), "fs.protected_symlinks")
	assert.Contains(t, readRooted(t, root, linkProtectionConfFile), "fs.protected_symlinks = 1\n")
}

func TestEnsureLinkProtectionStillProtectsKernelWhenPersistenceFails(t *testing.T) {
	for _, tc := range []string{"directory unavailable", "config destination unavailable"} {
		t.Run(tc, func(t *testing.T) {
			root := t.TempDir()
			writeValidationFile(t, root, protectedHardlinksPath, "0\n")
			writeValidationFile(t, root, protectedSymlinksPath, "0\n")
			if tc == "directory unavailable" {
				writeValidationFile(t, root, "/etc/sysctl.d", "not a directory")
			} else {
				require.NoError(t, os.MkdirAll(rootedPath(root, linkProtectionConfFile), 0o755))
			}
			err := ensureLinkProtection(root)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "kernel link protection required")
			assert.Equal(t, "1", readTrimmed(t, root, protectedHardlinksPath))
			assert.Equal(t, "1", readTrimmed(t, root, protectedSymlinksPath))
		})
	}
}

func TestEnsureLinkProtectionConfigPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		links map[string]string
		fail  bool
	}{
		{name: "earlier vendor default is overridden", files: map[string]string{
			"/usr/lib/sysctl.d/50-default.conf": "fs.protected_hardlinks = 0\n",
		}},
		{name: "later local setting disables protection", fail: true, files: map[string]string{
			"/etc/sysctl.d/99-sysctl.conf": "fs.protected_hardlinks = 0\n",
		}},
		{name: "procps reads sysctl conf last", fail: true, files: map[string]string{
			"/etc/sysctl.conf": "-fs/protected_symlinks = 0\n",
		}},
		{name: "debian legacy symlink", fail: true, files: map[string]string{
			"/etc/sysctl.conf": "fs.protected_hardlinks = 0\n",
		}, links: map[string]string{"/etc/sysctl.d/99-sysctl.conf": "../sysctl.conf"}},
		{name: "procps success cannot hide systemd failure", fail: true, files: map[string]string{
			"/etc/sysctl.d/99-z-local.conf": "fs.protected_hardlinks = 0\n",
			"/etc/sysctl.conf":              "fs.protected_hardlinks = 1\n",
		}},
		{name: "later vendor file is not shadowed by directory priority", fail: true, files: map[string]string{
			"/usr/lib/sysctl.d/99-z-local.conf": "fs.protected_symlinks = 0\n",
		}},
		{name: "same named local file shadows vendor file", files: map[string]string{
			"/etc/sysctl.d/99-z-local.conf":     "# Mask vendor settings\n",
			"/usr/lib/sysctl.d/99-z-local.conf": "fs.protected_symlinks = 0\n",
		}},
		{name: "last assignment wins", files: map[string]string{
			"/etc/sysctl.d/99-z-local.conf": "fs.protected_symlinks = 0\nfs/protected_symlinks = 1\n",
		}},
		{name: "dev null masks vendor file", files: map[string]string{
			"/usr/lib/sysctl.d/99-z-local.conf": "fs.protected_symlinks = 0\n",
		}, links: map[string]string{"/etc/sysctl.d/99-z-local.conf": "/dev/null"}},
		{name: "comments and glob cannot override explicit settings", files: map[string]string{
			"/etc/sysctl.d/99-z-local.conf": " # fs.protected_hardlinks = 0\n;fs.protected_symlinks = 0\nfs.protected_* = 0\n",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeValidationFile(t, root, protectedHardlinksPath, "0\n")
			writeValidationFile(t, root, protectedSymlinksPath, "0\n")
			for path, content := range tc.files {
				writeValidationFile(t, root, path, content)
			}
			for path, target := range tc.links {
				name := rootedPath(root, path)
				require.NoError(t, os.MkdirAll(filepath.Dir(name), 0o755))
				require.NoError(t, os.Symlink(target, name))
			}
			err := ensureLinkProtection(root)
			if tc.fail {
				require.ErrorIs(t, err, ErrLinkProtection)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, "1", readTrimmed(t, root, protectedHardlinksPath))
			assert.Equal(t, "1", readTrimmed(t, root, protectedSymlinksPath))
			for path, content := range tc.files {
				assert.Equal(t, content, readRooted(t, root, path), "operator config must stay intact")
			}
			for path, target := range tc.links {
				actual, err := os.Readlink(rootedPath(root, path))
				require.NoError(t, err)
				assert.Equal(t, target, actual)
			}
		})
	}
}

func readTrimmed(t *testing.T, root, path string) string {
	t.Helper()
	return strings.TrimSpace(readRooted(t, root, path))
}

// Validation reads the running kernel's values: both must be exactly 1.
func TestValidateLinkProtection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		hardlinks string
		symlinks  string
		status    BootstrapValidationStatus
	}{
		{name: "both on", hardlinks: "1\n", symlinks: "1\n", status: ValidationStatusPass},
		{name: "hard links off", hardlinks: "0\n", symlinks: "1\n", status: ValidationStatusFail},
		{name: "symlinks off", hardlinks: "1\n", symlinks: "0\n", status: ValidationStatusFail},
		{name: "unexpected value", hardlinks: "1\n", symlinks: "2\n", status: ValidationStatusFail},
		{name: "missing", status: ValidationStatusFail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeValidationFile(t, root, linkProtectionConfFile, linkProtectionConf)
			if tc.hardlinks != "" {
				writeValidationFile(t, root, protectedHardlinksPath, tc.hardlinks)
			}
			if tc.symlinks != "" {
				writeValidationFile(t, root, protectedSymlinksPath, tc.symlinks)
			}
			report := ValidateBootstrap(context.Background(), BootstrapValidationOptions{
				Platform: platform.NewDebianProvider("ubuntu", "26.04", platform.NewMockExecutor()),
				Config:   validationConfig(),
				Executor: platform.NewMockExecutor(),
				Root:     root,
			})
			assert.True(t, hasValidationCheck(report, "kernel link protection", tc.status), "%#v", report.Checks)
		})
	}

	cfg := &config.Config{}
	cfg.Provisioners.System = "none"
	report := ValidateBootstrap(context.Background(), BootstrapValidationOptions{
		Platform: platform.NewDebianProvider("ubuntu", "26.04", platform.NewMockExecutor()),
		Config:   cfg,
		Executor: platform.NewMockExecutor(),
		Root:     t.TempDir(),
	})
	assert.True(t, hasValidationCheck(report, "kernel link protection", ValidationStatusSkip), "%#v", report.Checks)
}

func TestValidateLinkProtectionRequiresPersistentSettings(t *testing.T) {
	for _, family := range []platform.Platform{
		platform.NewDebianProvider("debian", "13", platform.NewMockExecutor()),
		platform.NewRHELProvider("almalinux", "10", platform.NewMockExecutor()),
	} {
		for _, tc := range []struct {
			name string
			conf string
		}{
			{name: "missing"},
			{name: "overridden", conf: linkProtectionConf},
		} {
			t.Run(family.ID()+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				writeValidationFile(t, root, protectedHardlinksPath, "1\n")
				writeValidationFile(t, root, protectedSymlinksPath, "1\n")
				if tc.conf != "" {
					writeValidationFile(t, root, linkProtectionConfFile, tc.conf)
					writeValidationFile(t, root, "/etc/sysctl.conf", "fs.protected_hardlinks=0\n")
				}
				var checks []BootstrapValidationCheck
				validateLinkProtection(BootstrapValidationOptions{Platform: family, Root: root}, validationConfig(),
					func(name string, status BootstrapValidationStatus, detail string) {
						checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
					})
				require.Len(t, checks, 1)
				assert.Equal(t, ValidationStatusFail, checks[0].Status)
				assert.Contains(t, checks[0].Detail, "persistent")
			})
		}
	}
}
