package apps

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

func TestWordPressInstallBoundsExtraction(t *testing.T) {
	oldTimeout := wordpressExtractTimeout
	wordpressExtractTimeout = 0
	t.Cleanup(func() { wordpressExtractTimeout = oldTimeout })

	bin := t.TempDir()
	writeTimeoutTestExecutable(t, filepath.Join(bin, "wp"), "#!/bin/sh\nexit 0\n")
	writeTimeoutTestExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\nexit 0\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	var body bytes.Buffer
	gw := gzip.NewWriter(&body)
	tw := tar.NewWriter(gw)
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	i := NewWordPressInstaller()
	i.CacheDir = t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(i.CacheDir, "wordpress-latest.tar.gz"), body.Bytes(), 0o600))
	home := t.TempDir()
	docroot := filepath.Join(home, "public_html")
	_, err := i.Install(context.Background(), InstallRequest{
		HomeDir: home, DocumentRoot: docroot, Tenant: testTenant(t), Domain: "example.com",
		DBName: "wp", DBUser: "wp", AdminUser: "admin", AdminEmail: "admin@example.com", AdminPassword: "test-password",
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NoFileExists(t, filepath.Join(docroot, "wp-config.php"))
}

func TestWordPressUpdateTimesOutWPCLIWithoutCallerDeadline(t *testing.T) {
	oldTimeout := wordpressWPCLITimeout
	wordpressWPCLITimeout = 40 * time.Millisecond
	t.Cleanup(func() { wordpressWPCLITimeout = oldTimeout })

	bin := t.TempDir()
	writeTimeoutTestExecutable(t, filepath.Join(bin, "wp"), "#!/bin/sh\nexit 0\n")
	writeTimeoutTestExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\nwhile :; do :; done\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	docRoot := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(docRoot, "wp-config.php"), []byte("<?php"), 0o640))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := NewWordPressInstaller().Update(ctx, UpdateRequest{
		Tenant:       testTenant(t),
		DocumentRoot: docRoot,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "wp-cli")
	assert.Contains(t, err.Error(), "timed out after")
}

// testTenant resolves alice without a platform, as a development agent does.
func testTenant(t *testing.T) tenantcmd.Tenant {
	t.Helper()
	tenant, err := tenantcmd.Resolver{}.Resolve(context.Background(), "alice")
	require.NoError(t, err)
	return tenant
}

func writeTimeoutTestExecutable(t *testing.T, path, body string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(body), 0o755))
}
