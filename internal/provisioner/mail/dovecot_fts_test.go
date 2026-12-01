package mail

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func ftsConfPathUnder(root string) string {
	return filepath.Join(root, strings.TrimPrefix(ftsConfPath, string(filepath.Separator)))
}

func legacyFTSConfPathUnder(root string) string {
	return filepath.Join(root, strings.TrimPrefix(legacyFTSConfPath, string(filepath.Separator)))
}

func TestFTSConfPath_LoadsAfterHostSnippet(t *testing.T) {
	assert.Greater(t, filepath.Base(ftsConfPath), "99-phpanel.conf")
}

func TestRenderFTSConf_V24_LoadsFlatcurve(t *testing.T) {
	conf, write, err := renderFTSConf(dovecotV24)
	require.NoError(t, err)
	require.True(t, write)
	assert.Contains(t, conf, "fts_flatcurve = yes")
	assert.Contains(t, conf, "fts flatcurve {")
	assert.Contains(t, conf, "protocol lmtp {")
	assert.Contains(t, conf, "fts_autoindex = yes")
	assert.Contains(t, conf, "fts_search_add_missing = body-search-only")
	assert.Contains(t, conf, "language en {\n  default = yes\n}")
	assert.Contains(t, conf, "Managed by phpanel-server-agent")
}

func TestRenderFTSConf_V23_NoFTS(t *testing.T) {
	conf, write, err := renderFTSConf(dovecotV23)
	require.NoError(t, err)
	assert.False(t, write)
	assert.Empty(t, conf)
}

func TestRenderFTSConf_Unknown_Errors(t *testing.T) {
	_, _, err := renderFTSConf(dovecotUnknown)
	require.Error(t, err)
}

func TestFTSEnsure_V24_WritesConf(t *testing.T) {
	root := t.TempDir()
	plat := &masterTestPlatform{}
	p, err := NewFTSProvisioner(platform.NewMockExecutor(), plat,
		WithFTSFilesystemRoot(root),
		WithFTSVersionOverride(dovecotV24),
		WithFTSSkipReload(false),
	)
	require.NoError(t, err)

	require.NoError(t, p.Ensure(context.Background()))

	data, err := os.ReadFile(ftsConfPathUnder(root))
	require.NoError(t, err)
	assert.Contains(t, string(data), "fts flatcurve {")

	info, err := os.Stat(ftsConfPathUnder(root))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode()&os.ModePerm)

	// A change must validate the config before reloading the daemon.
	assert.Equal(t, []string{"validate:dovecot", "reload:dovecot"}, plat.calls)
}

func TestFTSEnsure_V24_NoFlatcurveModule_SkipsConf(t *testing.T) {
	// Ubuntu 26.04 ships Dovecot 2.4 but does NOT package the flatcurve
	// module. Writing the flatcurve conf then breaks every IMAP command
	// with "Plugin 'fts_flatcurve' not found". When the modules dir is
	// present but has no flatcurve plugin, FTS must stay off (fall back
	// to server-side search) rather than enable a missing backend.
	root := t.TempDir()
	modules := filepath.Join(root, "usr/lib/dovecot/modules")
	require.NoError(t, os.MkdirAll(modules, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(modules, "lib20_fts_plugin.so"), []byte("x"), 0o644))

	plat := &masterTestPlatform{}
	p, err := NewFTSProvisioner(platform.NewMockExecutor(), plat,
		WithFTSFilesystemRoot(root),
		WithFTSVersionOverride(dovecotV24),
		WithFTSModulesDir(modules),
		WithFTSSkipReload(false),
	)
	require.NoError(t, err)
	require.NoError(t, p.Ensure(context.Background()))

	_, statErr := os.Stat(ftsConfPathUnder(root))
	assert.True(t, os.IsNotExist(statErr), "flatcurve conf must not be written when the module is absent")
}

func TestFTSEnsure_V24_FlatcurveModulePresent_WritesConf(t *testing.T) {
	root := t.TempDir()
	modules := filepath.Join(root, "usr/lib/dovecot/modules")
	require.NoError(t, os.MkdirAll(modules, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(modules, "lib21_fts_flatcurve_plugin.so"), []byte("x"), 0o644))

	plat := &masterTestPlatform{}
	p, err := NewFTSProvisioner(platform.NewMockExecutor(), plat,
		WithFTSFilesystemRoot(root),
		WithFTSVersionOverride(dovecotV24),
		WithFTSModulesDir(modules),
		WithFTSSkipReload(false),
	)
	require.NoError(t, err)
	require.NoError(t, p.Ensure(context.Background()))

	data, err := os.ReadFile(ftsConfPathUnder(root))
	require.NoError(t, err)
	assert.Contains(t, string(data), "fts flatcurve {")
}

func TestFTSEnsure_V24_Idempotent(t *testing.T) {
	root := t.TempDir()
	plat := &masterTestPlatform{}
	p, err := NewFTSProvisioner(platform.NewMockExecutor(), plat,
		WithFTSFilesystemRoot(root),
		WithFTSVersionOverride(dovecotV24),
		WithFTSSkipReload(false),
	)
	require.NoError(t, err)

	require.NoError(t, p.Ensure(context.Background()))
	plat.calls = nil
	require.NoError(t, p.Ensure(context.Background()))

	// Second pass renders identical content: no write, no reload.
	assert.Empty(t, plat.calls)
}

func TestFTSEnsure_V23_RemovesStaleConf(t *testing.T) {
	root := t.TempDir()
	confPath := ftsConfPathUnder(root)
	require.NoError(t, os.MkdirAll(filepath.Dir(confPath), 0o755))
	require.NoError(t, os.WriteFile(confPath, []byte("stale fts config\n"), 0o644))
	legacyPath := legacyFTSConfPathUnder(root)
	if legacyPath != confPath {
		require.NoError(t, os.WriteFile(legacyPath, []byte("legacy stale fts config\n"), 0o644))
	}

	plat := &masterTestPlatform{}
	p, err := NewFTSProvisioner(platform.NewMockExecutor(), plat,
		WithFTSFilesystemRoot(root),
		WithFTSVersionOverride(dovecotV23),
		WithFTSSkipReload(false),
	)
	require.NoError(t, err)

	require.NoError(t, p.Ensure(context.Background()))

	_, statErr := os.Stat(confPath)
	assert.True(t, os.IsNotExist(statErr), "stale FTS conf should be removed on 2.3")
	_, legacyStatErr := os.Stat(legacyPath)
	assert.True(t, os.IsNotExist(legacyStatErr), "legacy 96 FTS conf should be removed on 2.3")
	assert.Equal(t, []string{"validate:dovecot", "reload:dovecot"}, plat.calls)
}

func TestFTSEnsure_V23_NoConfNoChange(t *testing.T) {
	root := t.TempDir()
	plat := &masterTestPlatform{}
	p, err := NewFTSProvisioner(platform.NewMockExecutor(), plat,
		WithFTSFilesystemRoot(root),
		WithFTSVersionOverride(dovecotV23),
		WithFTSSkipReload(false),
	)
	require.NoError(t, err)

	require.NoError(t, p.Ensure(context.Background()))

	_, statErr := os.Stat(ftsConfPathUnder(root))
	assert.True(t, os.IsNotExist(statErr))
	assert.Empty(t, plat.calls, "no FTS file on 2.3 means nothing to validate or reload")
}

func TestFTSEnsure_DetectsVersionViaProbe(t *testing.T) {
	root := t.TempDir()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("dovecot", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{Stdout: "2.4.1 (abcdef123)\n", ExitCode: 0}, nil
	})
	p, err := NewFTSProvisioner(exec, nil,
		WithFTSFilesystemRoot(root),
		WithFTSSkipReload(true),
	)
	require.NoError(t, err)

	require.NoError(t, p.Ensure(context.Background()))

	data, err := os.ReadFile(ftsConfPathUnder(root))
	require.NoError(t, err)
	assert.Contains(t, string(data), "fts flatcurve {")
}

func TestFTSEnsure_V24_RemovesLegacyConf(t *testing.T) {
	root := t.TempDir()
	legacyPath := legacyFTSConfPathUnder(root)
	require.NoError(t, os.MkdirAll(filepath.Dir(legacyPath), 0o755))
	require.NoError(t, os.WriteFile(legacyPath, []byte("legacy fts config\n"), 0o644))

	plat := &masterTestPlatform{}
	p, err := NewFTSProvisioner(platform.NewMockExecutor(), plat,
		WithFTSFilesystemRoot(root),
		WithFTSVersionOverride(dovecotV24),
		WithFTSSkipReload(false),
	)
	require.NoError(t, err)

	require.NoError(t, p.Ensure(context.Background()))

	_, legacyStatErr := os.Stat(legacyPath)
	assert.True(t, os.IsNotExist(legacyStatErr), "legacy 96 FTS conf should be removed on 2.4")
	data, err := os.ReadFile(ftsConfPathUnder(root))
	require.NoError(t, err)
	assert.Contains(t, string(data), "fts flatcurve {")
	assert.Equal(t, []string{"validate:dovecot", "reload:dovecot"}, plat.calls)
}

func TestFTSEnsure_V24_RollsBackCandidateOnValidationFailure(t *testing.T) {
	root := t.TempDir()
	plat := &masterTestPlatform{validateErr: assert.AnError}
	p, err := NewFTSProvisioner(platform.NewMockExecutor(), plat,
		WithFTSFilesystemRoot(root),
		WithFTSVersionOverride(dovecotV24),
		WithFTSSkipReload(false),
	)
	require.NoError(t, err)

	err = p.Ensure(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, assert.AnError)

	_, statErr := os.Stat(ftsConfPathUnder(root))
	assert.True(t, os.IsNotExist(statErr), "failed optional FTS validation must not leave a broken snippet behind")
	assert.Equal(t, []string{"validate:dovecot"}, plat.calls)
}

func TestFTSEnsure_V24_RestoresPreviousConfOnValidationFailure(t *testing.T) {
	root := t.TempDir()
	confPath := ftsConfPathUnder(root)
	require.NoError(t, os.MkdirAll(filepath.Dir(confPath), 0o755))
	previous := []byte("# previous valid fts config\n")
	require.NoError(t, os.WriteFile(confPath, previous, 0o600))

	plat := &masterTestPlatform{validateErr: assert.AnError}
	p, err := NewFTSProvisioner(platform.NewMockExecutor(), plat,
		WithFTSFilesystemRoot(root),
		WithFTSVersionOverride(dovecotV24),
		WithFTSSkipReload(false),
	)
	require.NoError(t, err)

	err = p.Ensure(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, assert.AnError)

	data, readErr := os.ReadFile(confPath)
	require.NoError(t, readErr)
	assert.Equal(t, previous, data)
	info, statErr := os.Stat(confPath)
	require.NoError(t, statErr)
	assert.Equal(t, os.FileMode(0o600), info.Mode()&os.ModePerm)
	assert.Equal(t, []string{"validate:dovecot"}, plat.calls)
}

func TestFTSEnsure_DovecotUnavailable(t *testing.T) {
	root := t.TempDir()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("dovecot", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 0}, &execNotFoundErr{msg: "exec: \"dovecot\": executable file not found in $PATH"}
	})
	p, err := NewFTSProvisioner(exec, nil,
		WithFTSFilesystemRoot(root),
		WithFTSSkipReload(true),
	)
	require.NoError(t, err)

	err = p.Ensure(context.Background())
	require.ErrorIs(t, err, ErrDovecotUnavailable)
}

func TestFTSEnsure_UnsupportedVersion(t *testing.T) {
	root := t.TempDir()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("dovecot", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{Stdout: "2.2.99 (legacy)\n", ExitCode: 0}, nil
	})
	p, err := NewFTSProvisioner(exec, nil,
		WithFTSFilesystemRoot(root),
		WithFTSSkipReload(true),
	)
	require.NoError(t, err)

	err = p.Ensure(context.Background())
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "unrecognised") || strings.Contains(err.Error(), "unsupported"))
}
