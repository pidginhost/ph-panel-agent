package apps_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// testTenant resolves alice without a platform, as a development agent does.
func testTenant(t *testing.T) tenantcmd.Tenant {
	t.Helper()
	tenant, err := tenantcmd.Resolver{}.Resolve(context.Background(), "alice")
	require.NoError(t, err)
	return tenant
}

func TestWordPressUpdateRunsCorePluginAndThemeUpdates(t *testing.T) {
	bin := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "sudo.log")
	writeExecutable(t, filepath.Join(bin, "wp"), "#!/bin/sh\nexit 0\n")
	writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\necho \"$@\" >> \"$SUDO_LOG\"\nexit 0\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SUDO_LOG", logPath)

	docRoot := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(docRoot, "wp-config.php"), []byte("<?php"), 0o640))

	result, err := apps.NewWordPressInstaller().Update(context.Background(), apps.UpdateRequest{
		Tenant:       testTenant(t),
		DocumentRoot: docRoot,
	})
	require.NoError(t, err)
	assert.Contains(t, result.Message, "WordPress updated")

	log, err := os.ReadFile(logPath)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(log)), "\n")
	require.Len(t, lines, 3)
	assert.Contains(t, lines[0], "-u alice -- wp core update --path="+docRoot)
	assert.Contains(t, lines[1], "-u alice -- wp plugin update --all --path="+docRoot)
	assert.Contains(t, lines[2], "-u alice -- wp theme update --all --path="+docRoot)
}

func TestWordPressUpdateRequiresExistingInstall(t *testing.T) {
	bin := t.TempDir()
	writeExecutable(t, filepath.Join(bin, "wp"), "#!/bin/sh\nexit 0\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, err := apps.NewWordPressInstaller().Update(context.Background(), apps.UpdateRequest{
		Tenant:       testTenant(t),
		DocumentRoot: t.TempDir(),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "wp-config.php missing")
}

func TestWordPressInventoryListsPluginsAndThemes(t *testing.T) {
	bin := t.TempDir()
	writeExecutable(t, filepath.Join(bin, "wp"), "#!/bin/sh\nexit 0\n")
	writeExecutable(t, filepath.Join(bin, "sudo"), `#!/bin/sh
echo 'plugin diagnostic' >&2
case "$*" in
*"plugin list"*) echo '[{"name":"akismet","title":"Akismet","version":"5.3","status":"active","update":"available","update_version":"5.4"}]' ;;
*"theme list"*) echo '[{"name":"twentytwentyfour","title":"Twenty Twenty-Four","version":"1.2","status":"active","update":"none","update_version":""}]' ;;
*) echo '[]' ;;
esac
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	docRoot := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(docRoot, "wp-config.php"), []byte("<?php"), 0o640))

	result, err := apps.NewWordPressInstaller().Inventory(context.Background(), apps.InventoryRequest{
		Tenant:       testTenant(t),
		DocumentRoot: docRoot,
	})
	require.NoError(t, err)
	require.Len(t, result.Plugins, 1)
	assert.Equal(t, "akismet", result.Plugins[0].Name)
	assert.True(t, result.Plugins[0].UpdateAvailable)
	assert.Equal(t, "5.4", result.Plugins[0].UpdateVersion)
	require.Len(t, result.Themes, 1)
	assert.Equal(t, "twentytwentyfour", result.Themes[0].Name)
	assert.False(t, result.Themes[0].UpdateAvailable)
}

func writeExecutable(t *testing.T, path, body string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(body), 0o755))
}

// wp-cli runs the tenant's plugins, so its output is the tenant's to size.
// The agent keeps at most a bounded amount of it and fails the call instead
// of buffering whatever a plugin prints.
func TestWordPressInventoryBoundsWPCLIOutput(t *testing.T) {
	bin := t.TempDir()
	writeExecutable(t, filepath.Join(bin, "wp"), "#!/bin/sh\nexit 0\n")
	writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\nhead -c 67108864 /dev/zero\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	docRoot := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(docRoot, "wp-config.php"), []byte("<?php"), 0o640))

	_, err := apps.NewWordPressInstaller().Inventory(context.Background(), apps.InventoryRequest{
		Tenant:       testTenant(t),
		DocumentRoot: docRoot,
	})
	require.ErrorIs(t, err, tenantcmd.ErrOutputLimit)
}

func TestWordPressOutputLimitStopsWPCLI(t *testing.T) {
	for _, stream := range []string{"stdout", "stderr"} {
		t.Run(stream, func(t *testing.T) {
			bin := t.TempDir()
			writeExecutable(t, filepath.Join(bin, "wp"), "#!/bin/sh\nexit 0\n")
			redirect := ""
			if stream == "stderr" {
				redirect = " >&2"
			}
			// The shell stays alive after overflowing, with a child also holding
			// the output pipes open. Overflow must stop both, without relying on
			// the caller's deadline or waiting for an eventual natural exit.
			writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\nsleep 20 &\nhead -c 4194305 /dev/zero"+redirect+"\nwait\n")
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			docRoot := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(docRoot, "wp-config.php"), []byte("<?php"), 0o640))
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			_, err := apps.NewWordPressInstaller().Inventory(ctx, apps.InventoryRequest{
				Tenant: testTenant(t), DocumentRoot: docRoot,
			})
			require.ErrorIs(t, err, tenantcmd.ErrOutputLimit)
			assert.NoError(t, ctx.Err(), "overflow must abort before the caller's deadline")
		})
	}
}
