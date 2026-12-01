package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestUbuntuCodename(t *testing.T) {
	cases := map[string]string{
		"ubuntu-22.04": "jammy",
		"ubuntu-24.04": "noble",
		"Ubuntu-24.04": "noble",
		// 26.04 ships PHP 8.5 in its own archive and the PPA publishes no
		// resolute suite, so no PPA list may be written there.
		"ubuntu-26.04": "",
		"ubuntu-20.04": "",
		"":             "",
	}
	for in, want := range cases {
		if got := ubuntuCodename(in); got != want {
			t.Errorf("ubuntuCodename(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDebianCodename(t *testing.T) {
	cases := map[string]string{
		"debian-12":   "bookworm",
		"debian-13":   "trixie",
		"debian-13.0": "trixie",
		"debian-11":   "",
		"":            "",
	}
	for in, want := range cases {
		if got := debianCodename(in); got != want {
			t.Errorf("debianCodename(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRHELMajor(t *testing.T) {
	cases := map[string]string{
		"almalinux-10":   "10",
		"almalinux-10.1": "10",
		"alma-10":        "10",
		"rhel-10":        "10",
		"rocky-10.2":     "10",
		"almalinux-9":    "",
		"fedora-42":      "",
		"":               "",
	}
	for in, want := range cases {
		if got := rhelMajor(in); got != want {
			t.Errorf("rhelMajor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRemiReleaseURL(t *testing.T) {
	want := "https://rpms.remirepo.net/enterprise/remi-release-10.rpm"
	if got := remiReleaseURL("10"); got != want {
		t.Fatalf("remiReleaseURL(10) = %q, want %q", got, want)
	}
}

// stubPHPAptPaths points the PHP archive keyring and lists at dir. The
// keyring exists, so no key fetch runs.
func stubPHPAptPaths(t *testing.T, dir string) {
	t.Helper()
	oldKeyring, oldUbuntu, oldDebian := phpAptKeyring, phpAptUbuntuList, phpAptDebianList
	phpAptKeyring = filepath.Join(dir, "ondrej-php.gpg")
	phpAptUbuntuList = filepath.Join(dir, "ondrej-php.list")
	phpAptDebianList = filepath.Join(dir, "sury-php.list")
	t.Cleanup(func() { phpAptKeyring, phpAptUbuntuList, phpAptDebianList = oldKeyring, oldUbuntu, oldDebian })
	require.NoError(t, os.WriteFile(phpAptKeyring, []byte("key"), 0o644))
}

// stubHostCommandOutputEnv replaces the env-carrying command seam.
func stubHostCommandOutputEnv(t *testing.T, fn func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)) {
	t.Helper()
	old := hostCommandOutputEnv
	hostCommandOutputEnv = fn
	t.Cleanup(func() { hostCommandOutputEnv = old })
}

// A release the archive does not serve installs PHP from the distro archive.
// A list an earlier agent wrote for it breaks every host-wide apt-get update,
// so it is removed without asking apt.
func TestEnsurePhpRepoRemovesListForUnservedRelease(t *testing.T) {
	for _, tc := range []struct {
		plat platform.Platform
		list *string
	}{
		{plat: platform.NewDebianProvider("ubuntu", "26.04", platform.NewMockExecutor()), list: &phpAptUbuntuList},
	} {
		t.Run(tc.plat.String(), func(t *testing.T) {
			stubPHPAptPaths(t, t.TempDir())
			require.NoError(t, os.WriteFile(*tc.list, []byte("# Managed by phpanel-agent. Do not hand-edit; rewritten on every bootstrap.\n"+
				"deb [signed-by=x] https://example.com/php resolute main\n"), 0o644))
			var calls []string
			restore := stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, strings.Join(append([]string{name}, args...), " "))
				return nil, nil
			})
			defer restore()
			stubHostCommandOutputEnv(t, func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
				calls = append(calls, strings.Join(append([]string{name}, args...), " "))
				return nil, nil
			})

			require.NoError(t, ensurePhpRepo(context.Background(), tc.plat))
			assert.NoFileExists(t, *tc.list)
			assert.Empty(t, calls)

			// Idempotent once the list is gone.
			require.NoError(t, ensurePhpRepo(context.Background(), tc.plat))
		})
	}
}

func TestEnsurePhpRepoPreservesUnownedOrUnknownSource(t *testing.T) {
	for _, tc := range []struct {
		name, distro, version, body string
		symlink                     bool
	}{
		{"operator source", "ubuntu", "26.04", "deb https://example.com/php resolute main\n", false},
		{"unknown release", "debian", "14", "# Managed by phpanel-agent. Do not hand-edit; rewritten on every bootstrap.\ndeb https://example.com/php forky main\n", false},
		{"operator symlink", "ubuntu", "26.04", "# Managed by phpanel-agent. Do not hand-edit; rewritten on every bootstrap.\ndeb https://example.com/php resolute main\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubPHPAptPaths(t, t.TempDir())
			path := phpAptUbuntuList
			if tc.distro == "debian" {
				path = phpAptDebianList
			}
			if tc.symlink {
				require.NoError(t, os.WriteFile(path+".operator", []byte(tc.body), 0o644))
				require.NoError(t, os.Symlink(path+".operator", path))
			} else {
				require.NoError(t, os.WriteFile(path, []byte(tc.body), 0o644))
			}
			err := ensurePhpRepo(context.Background(), platform.NewDebianProvider(tc.distro, tc.version, platform.NewMockExecutor()))
			require.Error(t, err)
			body, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, tc.body, string(body))
		})
	}
}

func TestEnsurePhpRepoConfiguresServedRelease(t *testing.T) {
	stubPHPAptPaths(t, t.TempDir())
	var calls []string
	var env []string
	stubHostCommandOutputEnv(t, func(_ context.Context, e []string, name string, args ...string) ([]byte, error) {
		env = e
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		return nil, nil
	})

	require.NoError(t, ensurePhpRepo(context.Background(), platform.NewDebianProvider("ubuntu", "24.04", platform.NewMockExecutor())))

	body, err := os.ReadFile(phpAptUbuntuList)
	require.NoError(t, err)
	assert.Contains(t, string(body), "deb [signed-by="+phpAptKeyring+"] "+phpAptUbuntuRepo+" noble main\n")
	assert.Equal(t, []string{
		"apt-get update -qq -o Dir::Etc::sourcelist=sources.list.d/ondrej-php.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0",
	}, calls)
	// The locale overrides the agent's own, which apt still sees (proxies).
	require.NotEmpty(t, env)
	assert.Equal(t, "LC_ALL=C", env[len(env)-1])
	assert.Equal(t, len(os.Environ())+1, len(env))
}

// apt reports a suite the archive does not publish as a missing Release file.
// The list just written must not stay behind to fail later host-wide updates.
func TestEnsurePhpRepoRemovesListWhenSuiteHasNoRelease(t *testing.T) {
	for _, tc := range []struct {
		plat platform.Platform
		list *string
	}{
		{plat: platform.NewDebianProvider("ubuntu", "24.04", platform.NewMockExecutor()), list: &phpAptUbuntuList},
		{plat: platform.NewDebianProvider("debian", "13", platform.NewMockExecutor()), list: &phpAptDebianList},
	} {
		t.Run(tc.plat.String(), func(t *testing.T) {
			stubPHPAptPaths(t, t.TempDir())
			stubHostCommandOutputEnv(t, func(context.Context, []string, string, ...string) ([]byte, error) {
				return []byte("Err:1 https://example.com/php noble Release\n  404  Not Found [IP: 192.0.2.10 443]\n" +
					"Error: The repository 'https://example.com/php noble Release' does not have a Release file.\n"), errors.New("exit status 100")
			})

			err := ensurePhpRepo(context.Background(), tc.plat)
			require.Error(t, err)
			assert.ErrorIs(t, err, errAptSuiteMissing)
			assert.NoFileExists(t, *tc.list)
		})
	}
}

// Any other update failure can be transient: the list stays so a host that
// fetched the suite before keeps its PHP packages installable.
func TestEnsurePhpRepoKeepsListOnOtherUpdateFailure(t *testing.T) {
	stubPHPAptPaths(t, t.TempDir())
	stubHostCommandOutputEnv(t, func(context.Context, []string, string, ...string) ([]byte, error) {
		return []byte("Err:1 https://example.com/php noble InRelease\n  Temporary failure resolving 'example.com'\n"), errors.New("exit status 100")
	})

	err := ensurePhpRepo(context.Background(), platform.NewDebianProvider("ubuntu", "24.04", platform.NewMockExecutor()))
	require.Error(t, err)
	assert.NotErrorIs(t, err, errAptSuiteMissing)
	assert.FileExists(t, phpAptUbuntuList)
}
