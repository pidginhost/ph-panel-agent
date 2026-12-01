package apps_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
)

func cachedWordPressInstaller(t *testing.T, body []byte) (*apps.WordPressInstaller, apps.InstallRequest, string) {
	t.Helper()
	bin := t.TempDir()
	sudoLog := filepath.Join(t.TempDir(), "sudo.log")
	writeExecutable(t, filepath.Join(bin, "wp"), "#!/bin/sh\nexit 0\n")
	writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\necho called >> \"$SUDO_LOG\"\nexit 0\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SUDO_LOG", sudoLog)
	i := apps.NewWordPressInstaller()
	i.CacheDir = t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(i.CacheDir, "wordpress-latest.tar.gz"), body, 0o600))
	home := t.TempDir()
	return i, apps.InstallRequest{
		HomeDir: home, DocumentRoot: filepath.Join(home, "public_html"),
		Tenant: testTenant(t), Domain: "example.com", DBName: "wp", DBUser: "wp",
		AdminUser: "admin", AdminEmail: "admin@example.com", AdminPassword: "test-password",
	}, sudoLog
}

func TestWordPressInstallRejectsCorruptGzip(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{name: "checksum", mutate: func(b []byte) []byte { b[len(b)-8] ^= 1; return b }},
		{name: "missing trailer", mutate: func(b []byte) []byte { return b[:len(b)-8] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := tgz(t, map[string]string{"wordpress/index.php": "<?php"})
			i, req, sudoLog := cachedWordPressInstaller(t, tc.mutate(body))
			_, err := i.Install(context.Background(), req)
			assert.Error(t, err, "gzip corruption must fail before publishing the installed marker")
			assert.NoFileExists(t, filepath.Join(req.DocumentRoot, "wp-config.php"))
			assert.NoFileExists(t, sudoLog, "wp-cli must not run after an extraction failure")

			// A failed extraction remains retryable when the cache is repaired.
			valid, _ := tgz(t, map[string]string{"wordpress/index.php": "<?php"})
			require.NoError(t, os.WriteFile(filepath.Join(i.CacheDir, "wordpress-latest.tar.gz"), valid, 0o600))
			res, err := i.Install(context.Background(), req)
			require.NoError(t, err)
			assert.False(t, res.AlreadyInstalled)
		})
	}
}

func TestWordPressInstallCancelledExtraction(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
	}{
		{name: "cancelled", ctx: func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, cancel
		}},
		{name: "expired deadline", ctx: func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := tgz(t, map[string]string{"wordpress/index.php": "<?php"})
			i, req, sudoLog := cachedWordPressInstaller(t, body)
			ctx, cancel := tc.ctx()
			defer cancel()
			_, err := i.Install(ctx, req)
			assert.Error(t, err)
			assert.NoFileExists(t, filepath.Join(req.DocumentRoot, "index.php"))
			assert.NoFileExists(t, filepath.Join(req.DocumentRoot, "wp-config.php"))
			assert.NoFileExists(t, sudoLog)
			res, err := i.Install(context.Background(), req)
			require.NoError(t, err)
			assert.False(t, res.AlreadyInstalled, "cancellation must not poison the next install")
		})
	}
}

func TestWordPressUninstallKeepsSocket(t *testing.T) {
	for _, name := range []string{"index.php", ".htaccess"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			docroot := filepath.Join(home, "public_html")
			require.NoError(t, os.Mkdir(docroot, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(docroot, "wp-config.php"), []byte("<?php"), 0o640))
			// Bind relative to the docroot to stay below Unix socket path limits.
			t.Chdir(docroot)
			listener, err := net.Listen("unix", name)
			require.NoError(t, err)
			defer func() { require.NoError(t, listener.Close()) }()
			_, err = apps.NewWordPressInstaller().Uninstall(context.Background(), apps.UninstallRequest{
				HomeDir: home, DocumentRoot: docroot,
			})
			require.NoError(t, err, "non-regular operator content must be left in place")
			info, err := os.Lstat(name)
			require.NoError(t, err)
			assert.Equal(t, os.ModeSocket, info.Mode().Type())
			assert.NoFileExists(t, "wp-config.php")
		})
	}
}
