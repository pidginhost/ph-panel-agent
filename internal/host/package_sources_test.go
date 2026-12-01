package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// testSigningKey starts with a binary OpenPGP public-key packet header
// (old format, tag 6), which is what a dearmored release key begins with.
var testSigningKey = []byte{0x99, 0x01, 0x0d, 0x04, 0x65}

const placeholderSigningKey = "# Placeholder GPG public key. Replace with the real signing key the package pipeline uses.\n"

func stubPhpanelSigningKey(t *testing.T, key []byte) {
	t.Helper()
	old := phpanelSigningKey
	phpanelSigningKey = key
	t.Cleanup(func() { phpanelSigningKey = old })
}

// redirectPhpanelPackageSource points the keyring, apt list and dnf repo
// paths under a temp dir and returns them in that order.
func redirectPhpanelPackageSource(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	oldKeyring, oldApt, oldYum := keyringPath, aptSourceFile, yumRepoFile
	keyringPath = filepath.Join(dir, "etc/phpanel/keyring.gpg")
	aptSourceFile = filepath.Join(dir, "etc/apt/sources.list.d/phpanel.list")
	yumRepoFile = filepath.Join(dir, "etc/yum.repos.d/phpanel.repo")
	t.Cleanup(func() { keyringPath, aptSourceFile, yumRepoFile = oldKeyring, oldApt, oldYum })
	return keyringPath, aptSourceFile, yumRepoFile
}

func writePackageSourceFile(t *testing.T, path, body string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
}

func requireNoFile(t *testing.T, path string) {
	t.Helper()
	_, err := os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist, "%s must not exist", path)
}

// stubPackageCommands routes both command seams to fn. env is nil for a
// command run with the agent's own environment.
func stubPackageCommands(t *testing.T, fn func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)) {
	t.Helper()
	t.Cleanup(stubHostCommandOutput(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return fn(ctx, nil, name, args...)
	}))
	stubHostCommandOutputEnv(t, fn)
}

// requireCLocale checks a package manager runs with the agent's environment
// plus an untranslated locale, so its messages can be matched.
func requireCLocale(t *testing.T, env []string) {
	t.Helper()
	require.Len(t, env, len(os.Environ())+1)
	assert.Equal(t, "LC_ALL=C", env[len(env)-1])
}

func ubuntuResolute() platform.Platform {
	return platform.NewDebianProvider("ubuntu", "26.04", platform.NewMockExecutor())
}

func almaLinux10() platform.Platform {
	return platform.NewRHELProvider("almalinux", "10", platform.NewMockExecutor())
}

func TestIsOpenPGPPublicKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  []byte
		want bool
	}{
		{"armored public key", []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQINBGU\n-----END PGP PUBLIC KEY BLOCK-----\n"), true},
		{"binary old-format public key packet", []byte{0x99, 0x01, 0x0d}, true},
		{"binary new-format public key packet", []byte{0xc6, 0x01, 0x0d}, true},
		{"placeholder text", []byte(placeholderSigningKey), false},
		{"empty", nil, false},
		{"binary secret key packet", []byte{0x95, 0x01, 0x0d}, false},
		{"armored private key", []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----\n"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isOpenPGPPublicKey(tc.key))
		})
	}
}

func TestEnsurePhpanelPackageSourcesWithoutSigningKeyRemovesStaleSource(t *testing.T) {
	for _, plat := range []platform.Platform{ubuntuResolute(), almaLinux10()} {
		t.Run(plat.ID(), func(t *testing.T) {
			stubPhpanelSigningKey(t, []byte(placeholderSigningKey))
			keyring, aptList, yumRepo := redirectPhpanelPackageSource(t)
			writePackageSourceFile(t, keyring, placeholderSigningKey)
			writePackageSourceFile(t, aptList, "deb [signed-by=/etc/phpanel/keyring.gpg] https://mirrors.pidginhost.com/phpanel/apt/ubuntu-26.04 stable main\n")
			writePackageSourceFile(t, yumRepo, "[phpanel]\nbaseurl=https://mirrors.pidginhost.com/phpanel/rpm/almalinux-10/stable\n")
			stubPackageCommands(t, func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
				t.Fatalf("no package manager may run without a signing key: %s %v", name, args)
				return nil, nil
			})

			err := ensurePhpanelPackageSources(context.Background(), plat)

			require.ErrorIs(t, err, errNoPhpanelSigningKey)
			requireNoFile(t, keyring)
			requireNoFile(t, aptList)
			requireNoFile(t, yumRepo)
			assert.False(t, PhpanelPackageSourceConfigured(plat))
		})
	}
}

func TestEnsurePhpanelPackageSourcesKeepsServedAptSuite(t *testing.T) {
	stubPhpanelSigningKey(t, testSigningKey)
	keyring, aptList, _ := redirectPhpanelPackageSource(t)
	var argv []string
	var candidate string
	stubPackageCommands(t, func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
		requireCLocale(t, env)
		argv = append([]string{name}, args...)
		for _, arg := range args {
			if path, ok := strings.CutPrefix(arg, "Dir::Etc::sourcelist="); ok {
				candidate = path
			}
		}
		require.NotEmpty(t, candidate)
		require.NotEqual(t, aptList, candidate)
		requireNoFile(t, aptList)
		requireNoFile(t, keyring)
		stageKey := filepath.Join(filepath.Dir(candidate), "keyring.gpg")
		assert.Contains(t, readFileString(t, candidate), "signed-by="+stageKey)
		assert.Equal(t, testSigningKey, []byte(readFileString(t, stageKey)))
		return nil, nil
	})

	plat := ubuntuResolute()
	require.NoError(t, ensurePhpanelPackageSources(context.Background(), plat))

	assert.Equal(t, []string{"apt-get", "update", "-qq",
		"-o", "Dir::Etc::sourcelist=" + candidate,
		"-o", "Dir::Etc::sourceparts=-",
		"-o", "APT::Get::List-Cleanup=0",
		"-o", "APT::Update::Error-Mode=any"}, argv,
		"the probe must fetch only the phpanel list")
	requireNoFile(t, filepath.Dir(candidate))
	key, err := os.ReadFile(keyring)
	require.NoError(t, err)
	assert.Equal(t, testSigningKey, key)
	list, err := os.ReadFile(aptList)
	require.NoError(t, err)
	assert.Contains(t, string(list), "deb [signed-by="+keyring+"] https://mirrors.pidginhost.com/phpanel/apt/ubuntu-26.04 stable main\n")
	assert.True(t, PhpanelPackageSourceConfigured(plat))
}

func TestEnsurePhpanelPackageSourcesRemovesRejectedAptSource(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  string
	}{
		{"suite not served", "E: The repository 'https://mirrors.pidginhost.com/phpanel/apt/ubuntu-26.04 stable Release' does not have a Release file."},
		{"suite not signed by the shipped key", "E: The repository 'https://mirrors.pidginhost.com/phpanel/apt/ubuntu-26.04 stable InRelease' is not signed."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubPhpanelSigningKey(t, testSigningKey)
			keyring, aptList, _ := redirectPhpanelPackageSource(t)
			writePackageSourceFile(t, keyring, string(testSigningKey))
			writePackageSourceFile(t, aptList, "previous source")
			stubPackageCommands(t, func(_ context.Context, env []string, _ string, _ ...string) ([]byte, error) {
				requireCLocale(t, env)
				return []byte(tc.out), errors.New("exit status 100")
			})

			plat := ubuntuResolute()
			err := ensurePhpanelPackageSources(context.Background(), plat)

			require.ErrorIs(t, err, errPackageSourceRejected)
			requireNoFile(t, aptList)
			requireNoFile(t, keyring)
			assert.False(t, PhpanelPackageSourceConfigured(plat))
		})
	}
}

func TestEnsurePhpanelPackageSourcesKeepsAptSourceOnTransientFailure(t *testing.T) {
	stubPhpanelSigningKey(t, testSigningKey)
	_, aptList, _ := redirectPhpanelPackageSource(t)
	writePackageSourceFile(t, aptList, "previous source")
	stubPackageCommands(t, func(context.Context, []string, string, ...string) ([]byte, error) {
		return []byte("E: Could not get lock /var/lib/apt/lists/lock. It is held by process 4242 (apt-get)"), errors.New("exit status 100")
	})

	err := ensurePhpanelPackageSources(context.Background(), ubuntuResolute())

	require.Error(t, err)
	assert.NotErrorIs(t, err, errPackageSourceRejected)
	_, statErr := os.Stat(aptList)
	assert.NoError(t, statErr, "a lock or network failure says nothing about the suite; keep the list")
}

func TestEnsurePhpanelPackageSourcesKeepsServedDnfRepo(t *testing.T) {
	stubPhpanelSigningKey(t, testSigningKey)
	keyring, _, yumRepo := redirectPhpanelPackageSource(t)
	var argv []string
	var candidateDir string
	stubPackageCommands(t, func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
		requireCLocale(t, env)
		argv = append([]string{name}, args...)
		for _, arg := range args {
			if path, ok := strings.CutPrefix(arg, "--setopt=reposdir="); ok {
				candidateDir = path
			}
		}
		require.NotEmpty(t, candidateDir)
		require.NotEqual(t, filepath.Dir(yumRepo), candidateDir)
		requireNoFile(t, yumRepo)
		requireNoFile(t, keyring)
		stageKey := filepath.Join(candidateDir, "keyring.gpg")
		assert.Contains(t, readFileString(t, filepath.Join(candidateDir, "phpanel.repo")), "gpgkey=file://"+stageKey)
		assert.Equal(t, testSigningKey, []byte(readFileString(t, stageKey)))
		return nil, nil
	})

	plat := almaLinux10()
	require.NoError(t, ensurePhpanelPackageSources(context.Background(), plat))

	assert.Equal(t, []string{"dnf", "-q", "makecache", "--refresh", "--repo=phpanel",
		"--setopt=reposdir=" + candidateDir, "--setopt=phpanel.skip_if_unavailable=False", "--setopt=exit_on_lock=True"}, argv)
	requireNoFile(t, candidateDir)
	repo, err := os.ReadFile(yumRepo)
	require.NoError(t, err)
	assert.Contains(t, string(repo), "baseurl=https://mirrors.pidginhost.com/phpanel/rpm/almalinux-10/stable\n")
	assert.Contains(t, string(repo), "gpgkey=file://"+keyring+"\n")
	assert.True(t, PhpanelPackageSourceConfigured(plat))
}

func TestEnsurePhpanelPackageSourcesRemovesUnavailableDnfRepo(t *testing.T) {
	stubPhpanelSigningKey(t, testSigningKey)
	keyring, _, yumRepo := redirectPhpanelPackageSource(t)
	writePackageSourceFile(t, keyring, string(testSigningKey))
	writePackageSourceFile(t, yumRepo, "previous source")
	stubPackageCommands(t, func(_ context.Context, env []string, _ string, _ ...string) ([]byte, error) {
		requireCLocale(t, env)
		return []byte("Errors during downloading metadata for repository 'phpanel':\n  - Status code: 404 for https://mirrors.pidginhost.com/phpanel/rpm/almalinux-10/stable/repodata/repomd.xml\nError: Failed to download metadata for repo 'phpanel'"), errors.New("exit status 1")
	})

	plat := almaLinux10()
	err := ensurePhpanelPackageSources(context.Background(), plat)

	require.ErrorIs(t, err, errPackageSourceRejected)
	requireNoFile(t, yumRepo)
	requireNoFile(t, keyring)
	assert.False(t, PhpanelPackageSourceConfigured(plat))
}

func TestPhpanelPackageSourceConfiguredWithoutPlatform(t *testing.T) {
	assert.False(t, PhpanelPackageSourceConfigured(nil))
}

func TestPackageSourceProbePreservesLiveFilesOnUnknown(t *testing.T) {
	for _, plat := range []platform.Platform{ubuntuResolute(), almaLinux10()} {
		for _, existing := range []bool{false, true} {
			for _, failure := range []string{"lock", "network", "canceled", "canceled-success", "deadline"} {
				t.Run(plat.ID()+"/"+failure+"/existing="+fmt.Sprint(existing), func(t *testing.T) {
					stubPhpanelSigningKey(t, testSigningKey)
					key, apt, yum := redirectPhpanelPackageSource(t)
					paths := []string{key, apt, yum}
					if existing {
						for _, path := range paths {
							writePackageSourceFile(t, path, "previous contents")
						}
					}
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					stubPackageCommands(t, func(probeCtx context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
						deadline, ok := probeCtx.Deadline()
						assert.True(t, ok, "startup probes must be bounded")
						assert.LessOrEqual(t, time.Until(deadline), time.Minute)
						for _, path := range paths {
							if existing {
								assert.Equal(t, "previous contents", readFileString(t, path))
							} else {
								requireNoFile(t, path)
							}
						}
						if strings.HasPrefix(failure, "canceled") {
							cancel()
							if failure == "canceled-success" {
								return nil, nil
							}
							return nil, errors.New("signal: killed")
						}
						if failure == "deadline" {
							return nil, context.DeadlineExceeded
						}
						return []byte(failure), errors.New("exit status 1")
					})

					err := ensurePhpanelPackageSources(ctx, plat)
					require.Error(t, err)
					assert.NotErrorIs(t, err, errPackageSourceRejected)
					if strings.HasPrefix(failure, "canceled") {
						assert.ErrorIs(t, err, context.Canceled)
					}
					for _, path := range paths {
						if existing {
							assert.Equal(t, "previous contents", readFileString(t, path))
						} else {
							requireNoFile(t, path)
						}
					}
				})
			}
		}
	}
}

func TestPackageSourceCanceledBeforeSetupPreservesFiles(t *testing.T) {
	stubPhpanelSigningKey(t, []byte(placeholderSigningKey))
	key, apt, yum := redirectPhpanelPackageSource(t)
	for _, path := range []string{key, apt, yum} {
		writePackageSourceFile(t, path, "previous contents")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, ensurePhpanelPackageSources(ctx, ubuntuResolute()), context.Canceled)
	for _, path := range []string{key, apt, yum} {
		assert.Equal(t, "previous contents", readFileString(t, path))
	}
}

func TestRemovePackageSourcesKeepsKeyWhenSourceCannotBeRemoved(t *testing.T) {
	key, apt, _ := redirectPhpanelPackageSource(t)
	writePackageSourceFile(t, key, "existing key")
	writePackageSourceFile(t, filepath.Join(apt, "unexpected"), "preserve")
	require.Error(t, removePhpanelPackageSources())
	assert.Equal(t, "existing key", readFileString(t, key))
}

func TestPackageSourceConfiguredRequiresUsableFiles(t *testing.T) {
	for _, plat := range []platform.Platform{ubuntuResolute(), almaLinux10()} {
		for _, broken := range []string{"", "missing key", "placeholder key", "armored gpg file", "empty source", "directory source", "disabled source", "beta channel"} {
			t.Run(plat.ID()+"/"+broken, func(t *testing.T) {
				key, apt, yum := redirectPhpanelPackageSource(t)
				writePackageSourceFile(t, key, string(testSigningKey))
				path, source := apt, string(aptSourceContent(plat.String(), key))
				if plat.ID() == "rhel" {
					path, source = yum, string(yumRepoContent(key))
				}
				writePackageSourceFile(t, path, source)
				switch broken {
				case "missing key":
					require.NoError(t, os.Remove(key))
				case "placeholder key":
					writePackageSourceFile(t, key, placeholderSigningKey)
				case "armored gpg file":
					writePackageSourceFile(t, key, "-----BEGIN PGP PUBLIC KEY BLOCK-----\n")
				case "empty source":
					writePackageSourceFile(t, path, "")
				case "directory source":
					require.NoError(t, os.Remove(path))
					require.NoError(t, os.Mkdir(path, 0o755))
				case "disabled source":
					if plat.ID() == "debian" {
						source = strings.ReplaceAll(source, "\ndeb ", "\n# deb ")
					} else {
						source = strings.ReplaceAll(source, "enabled=1", "enabled=0")
					}
					writePackageSourceFile(t, path, source)
				case "beta channel":
					writePackageSourceFile(t, path, strings.ReplaceAll(source, "stable", "beta"))
				}
				assert.Equal(t, broken == "" || broken == "beta channel", PhpanelPackageSourceConfigured(plat))
			})
		}
	}
}

func TestPackageSourceDearmorsKeyBeforePublishing(t *testing.T) {
	const armored = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQENBGU=\n-----END PGP PUBLIC KEY BLOCK-----\n"
	for _, outcome := range []string{"success", "error", "empty output", "secret key output"} {
		t.Run(outcome, func(t *testing.T) {
			stubPhpanelSigningKey(t, []byte(armored))
			key, apt, _ := redirectPhpanelPackageSource(t)
			dearmored := false
			stubPackageCommands(t, func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
				if name == "gpg" {
					require.Nil(t, env, "gpg runs with the agent's own environment")
					require.Len(t, args, 7)
					require.Equal(t, []string{"--batch", "--yes", "--no-options", "--dearmor", "--output"}, args[:5])
					require.Equal(t, armored, readFileString(t, args[6]))
					if outcome == "error" {
						return nil, errors.New("invalid armor")
					}
					decoded := testSigningKey
					switch outcome {
					case "empty output":
						decoded = nil
					case "secret key output":
						decoded = []byte{0x95, 0x01, 0x0d}
					}
					writePackageSourceFile(t, args[5], string(decoded))
					dearmored = true
					return nil, nil
				}
				require.True(t, dearmored)
				requireCLocale(t, env)
				return nil, nil
			})
			err := ensurePhpanelPackageSources(context.Background(), ubuntuResolute())
			if outcome != "success" {
				require.Error(t, err)
				requireNoFile(t, key)
				requireNoFile(t, apt)
			} else {
				require.NoError(t, err)
				assert.Equal(t, testSigningKey, []byte(readFileString(t, key)))
				assert.True(t, PhpanelPackageSourceConfigured(ubuntuResolute()))
			}
		})
	}
}

func TestValidatePhpanelPackageSourceFailsWithoutShippedSigningKey(t *testing.T) {
	stubPhpanelSigningKey(t, []byte(placeholderSigningKey))
	root := t.TempDir()
	writeValidationFile(t, root, keyringPath, placeholderSigningKey)
	writeValidationFile(t, root, aptSourceFile, "deb [signed-by=/etc/phpanel/keyring.gpg] https://mirrors.pidginhost.com/phpanel/apt/ubuntu-26.04 stable main\n")
	var checks []BootstrapValidationCheck
	validatePhpanelPackageSource(BootstrapValidationOptions{Platform: ubuntuResolute(), Root: root},
		func(name string, status BootstrapValidationStatus, detail string) {
			checks = append(checks, BootstrapValidationCheck{Name: name, Status: status, Detail: detail})
		})

	require.Len(t, checks, 1)
	assert.Equal(t, ValidationStatusFail, checks[0].Status)
	assert.Contains(t, checks[0].Detail, "signing key")
}
