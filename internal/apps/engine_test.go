package apps_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// tgz builds a gzip'd tar with a top-level dir/ so strip_components=1 is exercised.
func tgz(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body))}))
		_, err := tw.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestFetchVerifiesAndCaches(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	cache := t.TempDir()
	f := apps.Fetch{URL: srv.URL, SHA256: sum}
	p, err := apps.FetchArchive(context.Background(), f, srv.Client(), cache)
	require.NoError(t, err)
	assert.FileExists(t, p)
}

func TestFetchRejectsSHAMismatch(t *testing.T) {
	body, _ := tgz(t, map[string]string{"app/x": "y"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	f := apps.Fetch{URL: srv.URL, SHA256: "deadbeef"}
	_, err := apps.FetchArchive(context.Background(), f, srv.Client(), t.TempDir())
	assert.ErrorContains(t, err, "sha256")
}

func TestExtractStripComponents(t *testing.T) {
	body, _ := tgz(t, map[string]string{"wordpress/index.php": "<?php", "wordpress/wp-load.php": "x"})
	arc := filepath.Join(t.TempDir(), "a.tgz")
	require.NoError(t, os.WriteFile(arc, body, 0644))
	dest := t.TempDir()
	// dest IS the confineDir for this test (strip removes "wordpress/" prefix).
	require.NoError(t, apps.Extract(context.Background(), openTenantDir(t, dest), arc, 1, 0, 0))
	assert.FileExists(t, filepath.Join(dest, "index.php")) // wordpress/ stripped
	assert.FileExists(t, filepath.Join(dest, "wp-load.php"))
}

func TestExtractRejectsPathTraversal(t *testing.T) {
	// Build a tarball with a path-traversal entry that escapes the destination.
	body, _ := tgz(t, map[string]string{"../evil.txt": "pwned"})
	arc := filepath.Join(t.TempDir(), "evil.tgz")
	require.NoError(t, os.WriteFile(arc, body, 0644))
	destDir := t.TempDir()

	extractErr := apps.Extract(context.Background(), openTenantDir(t, destDir), arc, 0, 0, 0)
	require.Error(t, extractErr)

	// Verify that the malicious file was not written in the parent directory.
	evilPath := filepath.Join(filepath.Dir(destDir), "evil.txt")
	assert.NoFileExists(t, evilPath)
}

// TestExtractRefusesSymlinkEscape verifies that Extract rejects a tarball
// entry that would overwrite a file outside the confine dir via a
// pre-existing symlink in the docroot.
//
// Runs as non-root: we pre-create the symlink before calling extract.
func TestExtractRefusesSymlinkEscape(t *testing.T) {
	confineDir := t.TempDir()
	docroot := filepath.Join(confineDir, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	// Create an "outside" file with known content that must NOT be modified.
	outsideDir := t.TempDir() // separate temp — NOT under confineDir
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	require.NoError(t, os.WriteFile(outsideFile, []byte("original"), 0644))

	// Pre-create a symlink inside docroot pointing outside confineDir.
	symlinkPath := filepath.Join(docroot, "evil")
	require.NoError(t, os.Symlink(outsideFile, symlinkPath))

	// Build a tar whose entry "evil" carries different content.
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	body := "PWNED"
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "evil", Mode: 0644, Size: int64(len(body)), Typeflag: tar.TypeReg}))
	_, err := tw.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())

	arcPath := filepath.Join(t.TempDir(), "evil.tgz")
	require.NoError(t, os.WriteFile(arcPath, buf.Bytes(), 0644))

	// Extract must return an error: it refuses to replace a link the
	// tenant planted at an archive entry's name.
	extractErr := apps.Extract(context.Background(), openTenantDir(t, docroot), arcPath, 0, 0, 0)
	assert.ErrorIs(t, extractErr, tenantfs.ErrSymlink, "Extract must error when a symlink escapes confineDir")

	// The outside file must be unchanged.
	got, err := os.ReadFile(outsideFile)
	require.NoError(t, err)
	assert.Equal(t, "original", string(got), "outside file must not be modified")
}

// TestExtractOwnershipDoesNotFollowSymlink verifies that handing extracted
// content to the tenant never follows a link the tenant left in the docroot
// (following a dangling one would fail with ENOENT). Ownership is set only
// on what Extract creates, so the link is left exactly as it was.
func TestExtractOwnershipDoesNotFollowSymlink(t *testing.T) {
	body, _ := tgz(t, map[string]string{"app/index.php": "<?php"})
	arc := filepath.Join(t.TempDir(), "a.tgz")
	require.NoError(t, os.WriteFile(arc, body, 0o644))
	docroot := t.TempDir()
	// Create a dangling symlink — its target does not exist.
	danglingLink := filepath.Join(docroot, "link")
	require.NoError(t, os.Symlink("/nonexistent/path/that/does/not/exist", danglingLink))

	err := apps.Extract(context.Background(), openTenantDir(t, docroot), arc, 1, os.Getuid(), os.Getgid())
	assert.NoError(t, err, "handing extracted content to the tenant must not follow dangling symlinks")
	target, err := os.Readlink(danglingLink)
	require.NoError(t, err)
	assert.Equal(t, "/nonexistent/path/that/does/not/exist", target)
}

func TestFetchCleansTempOnSHAMismatch(t *testing.T) {
	// Serve a valid tarball but pass a wrong SHA256.
	body, _ := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	f := apps.Fetch{URL: srv.URL, SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}
	_, err := apps.FetchArchive(context.Background(), f, srv.Client(), cacheDir)

	// Expect SHA256 mismatch error.
	assert.ErrorContains(t, err, "sha256")

	// Verify cache dir is empty (temp file was cleaned up).
	entries, err := os.ReadDir(cacheDir)
	require.NoError(t, err)
	assert.Len(t, entries, 0)
}

func TestFetchReusesCacheWithoutRefetch(t *testing.T) {
	// Build a valid tarball.
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})

	// Track server hits.
	hitCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitCount++
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	f := apps.Fetch{URL: srv.URL, SHA256: sum}

	// First fetch should hit the server.
	p1, err := apps.FetchArchive(context.Background(), f, srv.Client(), cacheDir)
	require.NoError(t, err)
	assert.FileExists(t, p1)
	assert.Equal(t, 1, hitCount)

	// Second fetch should reuse cache without hitting the server.
	p2, err := apps.FetchArchive(context.Background(), f, srv.Client(), cacheDir)
	require.NoError(t, err)
	assert.Equal(t, p1, p2)
	assert.Equal(t, 1, hitCount) // Server should not be hit again.
}

type fakeLauncher struct {
	gotTenant, gotCwd, gotScript string
	gotEnv                       []string
	err                          error
}

func (f *fakeLauncher) RunScript(_ context.Context, tenant tenantcmd.Tenant, cwd, script string, env []string) (string, error) {
	f.gotTenant, f.gotCwd, f.gotScript, f.gotEnv = tenant.Username(), cwd, script, env
	return "ok", f.err
}

func TestInstallRunsSetupWithEnvAndReturnsURL(t *testing.T) {
	body, sum := tgz(t, map[string]string{"wordpress/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	docroot := t.TempDir()
	fl := &fakeLauncher{}
	e := &apps.Engine{HTTP: srv.Client(), CacheDir: t.TempDir(), Launcher: fl}

	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"wp","name":"WP","version":"6.7.1",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"wp core install --url=\"$SITE_URL\"",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/wp-admin"}}`))
	m.Env = map[string]string{"DB_PASS": "{{ db.password }}"}
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		DB:      map[string]string{"password": "dbpw"},
		Docroot: docroot,
	}
	res, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, Tenant: testTenant(t), ConfineDir: docroot})
	require.NoError(t, err)
	assert.False(t, res.AlreadyInstalled)
	assert.Equal(t, "https://ex.com/wp-admin", res.URL)
	assert.Equal(t, "alice", fl.gotTenant)
	assert.Equal(t, docroot, fl.gotCwd)
	assert.Contains(t, fl.gotEnv, "DB_PASS=dbpw")
	assert.Contains(t, fl.gotEnv, "SITE_URL=https://ex.com")
	assert.FileExists(t, filepath.Join(docroot, "index.php")) // extracted
}

func TestInstallIdempotentWhenMarkerPresent(t *testing.T) {
	docroot := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "wp-config.php"), []byte("x"), 0644))
	fl := &fakeLauncher{}
	e := &apps.Engine{HTTP: http.DefaultClient, CacheDir: t.TempDir(), Launcher: fl}
	m, _ := apps.ParseManifest([]byte(`{"slug":"wp","name":"WP","version":"1",
	  "fetch":{"url":"https://x/y.tgz","sha256":"z"},"inputs":[],"setup":"true",
	  "success":{"installed_marker":"wp-config.php","url_template":"{{ site.url }}"}}`))
	res, err := e.Install(context.Background(), apps.InstallSpec{
		Manifest: m, Context: apps.Context{Site: map[string]string{"url": "https://ex.com"}, Docroot: docroot},
		ConfineDir: docroot,
	})
	require.NoError(t, err)
	assert.True(t, res.AlreadyInstalled)
	assert.Empty(t, fl.gotScript, "setup must NOT run when already installed")
}

func TestInstallWritesFiles(t *testing.T) {
	body, sum := tgz(t, map[string]string{"wordpress/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	docroot := t.TempDir()
	fl := &fakeLauncher{}
	e := &apps.Engine{HTTP: srv.Client(), CacheDir: t.TempDir(), Launcher: fl}

	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"wp","name":"WP","version":"6.7.1",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "files":[{"path":".user.ini","template":"memory_limit = {{ sizing.php_memory_limit }}\n"}],
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Sizing:  map[string]string{"php_memory_limit": "256M"},
		Docroot: docroot,
	}
	res, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, ConfineDir: docroot})
	require.NoError(t, err)
	assert.False(t, res.AlreadyInstalled)

	// Verify the file was written with rendered content.
	iniPath := filepath.Join(docroot, ".user.ini")
	assert.FileExists(t, iniPath)
	content, err := os.ReadFile(iniPath)
	require.NoError(t, err)
	assert.Equal(t, "memory_limit = 256M\n", string(content))
}

func TestInstallRejectsFilePathEscape(t *testing.T) {
	body, sum := tgz(t, map[string]string{"wordpress/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()

	// tempBase acts as the tenant home; docroot is a subdir inside it.
	tempBase := t.TempDir()
	docroot := filepath.Join(tempBase, "root")
	require.NoError(t, os.MkdirAll(docroot, 0755))

	fl := &fakeLauncher{}
	e := &apps.Engine{HTTP: srv.Client(), CacheDir: t.TempDir(), Launcher: fl}

	// "../../escape.txt" from docroot escapes tempBase entirely.
	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"wp","name":"WP","version":"6.7.1",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "files":[{"path":"../../escape.txt","template":"x"}],
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Docroot: docroot,
	}
	_, err := e.Install(context.Background(), apps.InstallSpec{
		Manifest:   m,
		Context:    c,
		ConfineDir: tempBase,
	})
	require.Error(t, err)

	// The escape file must not exist anywhere outside tempBase.
	escapePath := filepath.Join(filepath.Dir(tempBase), "escape.txt")
	assert.NoFileExists(t, escapePath)
}

// TestInstallCreatesDocrootBeforeSetupRuns verifies that the engine creates the
// docroot directory before invoking the setup script, even when the tarball
// entries do not include the top-level directory itself. Uses UID:0, GID:0 so
// no chown is attempted (no root privilege needed).
func TestInstallCreatesDocrootBeforeSetupRuns(t *testing.T) {
	// Build a tarball whose entries do NOT include the top-level dir itself —
	// only its contents. strip_components=1 strips the "app/" prefix so the
	// content lands directly in docroot.
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()

	// Point docroot at a subpath that does not yet exist.
	base := t.TempDir()
	docroot := filepath.Join(base, "public_html") // does NOT exist yet

	var launcherSawDocroot bool
	fl := &assertingLauncher{
		fn: func(cwd string) error {
			if _, err := os.Stat(cwd); err == nil {
				launcherSawDocroot = true
			}
			return nil
		},
	}
	e := &apps.Engine{HTTP: srv.Client(), CacheDir: t.TempDir(), Launcher: fl}

	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		Docroot: docroot,
	}
	_, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, UID: 0, GID: 0, ConfineDir: base})
	require.NoError(t, err)
	assert.True(t, launcherSawDocroot, "docroot must exist when setup script is invoked")
	assert.DirExists(t, docroot)
}

// assertingLauncher is a Launcher that calls fn with the cwd on each RunScript.
type assertingLauncher struct {
	fn func(cwd string) error
}

func (a *assertingLauncher) RunScript(_ context.Context, _ tenantcmd.Tenant, cwd, _ string, _ []string) (string, error) {
	return "ok", a.fn(cwd)
}

// mustZipFile writes a regular file entry into zw.
func mustZipFile(t *testing.T, zw *zip.Writer, name, body string) {
	t.Helper()
	fw, err := zw.Create(name)
	require.NoError(t, err)
	_, err = fw.Write([]byte(body))
	require.NoError(t, err)
}

// assertFile reads a file and checks its content.
func assertFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err, "file %q should exist", path)
	assert.Equal(t, want, string(got))
}

// TestExtractZipStripComponentsAndSafety verifies that Extract:
//   - handles zip archives (auto-detected by magic bytes)
//   - honors strip_components (strips the "top/" prefix)
//   - rejects a "../evil.txt" traversal entry (not written, no error)
func TestExtractZipStripComponentsAndSafety(t *testing.T) {
	dir := t.TempDir()

	// Build a zip: top/inner/a.txt, top/b.txt, plus a "../evil.txt" traversal entry.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	mustZipFile(t, zw, "top/inner/a.txt", "AAA")
	mustZipFile(t, zw, "top/b.txt", "BBB")
	mustZipFile(t, zw, "../evil.txt", "PWN") // must be rejected, not written
	require.NoError(t, zw.Close())

	zpath := filepath.Join(dir, "x.zip")
	require.NoError(t, os.WriteFile(zpath, buf.Bytes(), 0o644))

	dest := t.TempDir()
	require.NoError(t, apps.Extract(context.Background(), openTenantDir(t, dest), zpath, 1, 0, 0)) // strip "top/"

	assertFile(t, filepath.Join(dest, "inner/a.txt"), "AAA")
	assertFile(t, filepath.Join(dest, "b.txt"), "BBB")

	// The traversal entry must not have been written anywhere near dest.
	_, err := os.Stat(filepath.Join(dest, "evil.txt"))
	require.True(t, os.IsNotExist(err), "traversal entry must not be written")
}

// TestExtractZipSymlinkSkipped verifies that a zip entry whose mode is a symlink
// is silently skipped and does not produce a file or error.
func TestExtractZipSymlinkSkipped(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	// Write a normal file.
	mustZipFile(t, zw, "top/real.txt", "REAL")

	// Write a symlink entry: use os.ModeSymlink so zip.FileHeader.SetMode encodes
	// the symlink bit correctly in ExternalAttrs (SetMode maps os.ModeSymlink →
	// Unix S_IFLNK in the external attributes field).
	fh := &zip.FileHeader{
		Name:   "top/link",
		Method: zip.Store,
	}
	fh.SetMode(os.ModeSymlink | 0o644)
	sw, err := zw.CreateHeader(fh)
	require.NoError(t, err)
	_, err = sw.Write([]byte("/etc/passwd")) // symlink target
	require.NoError(t, err)

	require.NoError(t, zw.Close())

	dir := t.TempDir()
	zpath := filepath.Join(dir, "sym.zip")
	require.NoError(t, os.WriteFile(zpath, buf.Bytes(), 0o644))

	dest := t.TempDir()

	// Must succeed (no error) but the symlink entry must be skipped.
	require.NoError(t, apps.Extract(context.Background(), openTenantDir(t, dest), zpath, 1, 0, 0))

	assertFile(t, filepath.Join(dest, "real.txt"), "REAL")

	// "link" must not exist.
	_, err = os.Stat(filepath.Join(dest, "link"))
	require.True(t, os.IsNotExist(err), "symlink entry must be skipped, not written")
}

// TestExtractZipAutoDetectDoesNotBreakTar verifies that the existing gzip-tar
// path still works correctly after the auto-detect logic is added.
func TestExtractZipAutoDetectDoesNotBreakTar(t *testing.T) {
	body, _ := tgz(t, map[string]string{"app/index.php": "<?php", "app/readme.txt": "hello"})
	arc := filepath.Join(t.TempDir(), "a.tgz")
	require.NoError(t, os.WriteFile(arc, body, 0o644))

	dest := t.TempDir()
	require.NoError(t, apps.Extract(context.Background(), openTenantDir(t, dest), arc, 1, 0, 0)) // strip "app/"
	assertFile(t, filepath.Join(dest, "index.php"), "<?php")
	assertFile(t, filepath.Join(dest, "readme.txt"), "hello")
}

// TestEngineInstallPopulatesRedisAvailable verifies that when the Engine has a
// probe returning true, Install sets REDIS_AVAILABLE=true and a REDIS_PREFIX
// matching the ph_<8hex>_ pattern in the env passed to the launcher.
func TestEngineInstallPopulatesRedisAvailable(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	docroot := t.TempDir()
	fl := &fakeLauncher{}
	e := &apps.Engine{
		HTTP:       srv.Client(),
		CacheDir:   t.TempDir(),
		Launcher:   fl,
		Redis:      apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: 6379},
		RedisProbe: func(apps.RedisConfig) bool { return true },
	}
	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		Docroot: docroot,
	}
	_, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, ConfineDir: docroot})
	require.NoError(t, err)

	envMap := map[string]string{}
	for _, kv := range fl.gotEnv {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	assert.Equal(t, "true", envMap["REDIS_AVAILABLE"])
	assert.Equal(t, "127.0.0.1", envMap["REDIS_HOST"])
	assert.Equal(t, "6379", envMap["REDIS_PORT"])
	assert.Regexp(t, `^ph_[0-9a-f]{8}_[0-9a-f]{8}_$`, envMap["REDIS_PREFIX"])
}

// TestEngineInstallRedisUnavailable verifies that when the probe returns false,
// Install sets REDIS_AVAILABLE=false and does NOT set REDIS_HOST/PORT/SOCKET.
func TestEngineInstallRedisUnavailable(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	docroot := t.TempDir()
	fl := &fakeLauncher{}
	e := &apps.Engine{
		HTTP:       srv.Client(),
		CacheDir:   t.TempDir(),
		Launcher:   fl,
		Redis:      apps.RedisConfig{Enabled: false},
		RedisProbe: func(apps.RedisConfig) bool { return false },
	}
	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		Docroot: docroot,
	}
	_, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, ConfineDir: docroot})
	require.NoError(t, err)

	envMap := map[string]string{}
	for _, kv := range fl.gotEnv {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	assert.Equal(t, "false", envMap["REDIS_AVAILABLE"])
	assert.Empty(t, envMap["REDIS_HOST"], "REDIS_HOST must not be set when unavailable")
	assert.Empty(t, envMap["REDIS_PORT"], "REDIS_PORT must not be set when unavailable")
	assert.Empty(t, envMap["REDIS_SOCKET"], "REDIS_SOCKET must not be set when unavailable")
	assert.Empty(t, envMap["REDIS_PREFIX"], "REDIS_PREFIX must not be set when unavailable")
}

// TestEngineInstallRedisContextInFileTemplates verifies that {{ redis.available }}
// and {{ redis.host }} are resolved in Files templates (Finding 1 regression test).
// The test writes a file template referencing redis context, runs Install with a
// probe returning true, and asserts the rendered file in the docroot contains the
// expected values. It also proves that replacing a legacy public template keeps
// the new credentials private, including from descriptors opened before replacement.
func TestEngineInstallRedisContextInFileTemplates(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	cacheDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, sum+".tgz"), body, 0o644))
	docroot := t.TempDir()
	confPath := filepath.Join(docroot, "redis.conf")
	require.NoError(t, os.WriteFile(confPath, []byte("stale-world-readable-config"), 0o644))
	require.NoError(t, os.Chmod(confPath, 0o644))
	heldConf, err := os.Open(confPath)
	require.NoError(t, err)
	defer func() { require.NoError(t, heldConf.Close()) }()
	fl := &fakeLauncher{}
	e := &apps.Engine{
		HTTP:       http.DefaultClient,
		CacheDir:   cacheDir,
		Launcher:   fl,
		Redis:      apps.RedisConfig{Enabled: true, Host: "redis.example.com", Port: 6380},
		RedisProbe: func(apps.RedisConfig) bool { return true },
	}
	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"https://example.invalid/app.tgz","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "files":[{"path":"redis.conf","template":"available={{ redis.available }}\nhost={{ redis.host }}\npassword={{ db.password }}\n"}],
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		DB:      map[string]string{"password": "db-secret"},
		Docroot: docroot,
	}
	_, err = e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, ConfineDir: docroot})
	require.NoError(t, err)

	// The rendered file must contain the resolved redis values.
	assert.FileExists(t, confPath)
	content, err := os.ReadFile(confPath)
	require.NoError(t, err)
	assert.Equal(t, "available=true\nhost=redis.example.com\npassword=db-secret\n", string(content),
		"file template must see redis.* context populated before files render loop")
	_, err = heldConf.Seek(0, io.SeekStart)
	require.NoError(t, err)
	heldContent, err := io.ReadAll(heldConf)
	require.NoError(t, err)
	assert.Equal(t, "stale-world-readable-config", string(heldContent),
		"replacing a public file must not expose the new secret through an already-open descriptor")

	modeTests := []struct {
		name string
		path string
		want os.FileMode
	}{
		{name: "rendered config is tenant private", path: confPath, want: 0o600},
		{name: "extracted web content stays public", path: filepath.Join(docroot, "index.php"), want: 0o644},
	}
	for _, tt := range modeTests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := os.Stat(tt.path)
			require.NoError(t, err)
			assert.Equal(t, tt.want, info.Mode().Perm())
		})
	}
}

// TestEngineInstallACLCredsInjected verifies that when Engine.RedisACL is set and
// ensureACL succeeds, Install propagates REDIS_USER, REDIS_PASSWORD, and
// REDIS_AVAILABLE=true into the setup-script env, and REDIS_PREFIX is set.
func TestEngineInstallACLCredsInjected(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	docroot := t.TempDir()
	fl := &fakeLauncher{}

	store, enc := sharedDBFixture(t)
	fakeEnsureACL := func(_ context.Context, _ apps.RedisACLCreds, _ string) error { return nil }
	aclMgr := apps.NewRedisACLManager(store, enc, fakeEnsureACL,
		apps.WithACLGenPassword(func() (string, error) { return "testpassword12345678901234567890", nil }),
	)

	e := &apps.Engine{
		HTTP:       srv.Client(),
		CacheDir:   t.TempDir(),
		Launcher:   fl,
		Redis:      apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: 6379},
		RedisProbe: func(apps.RedisConfig) bool { return true },
		RedisACL:   aclMgr,
	}
	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		Docroot: docroot,
	}
	_, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, ConfineDir: docroot})
	require.NoError(t, err)

	envMap := map[string]string{}
	for _, kv := range fl.gotEnv {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	assert.Equal(t, "true", envMap["REDIS_AVAILABLE"])
	assert.Equal(t, "127.0.0.1", envMap["REDIS_HOST"])
	assert.NotEmpty(t, envMap["REDIS_USER"], "REDIS_USER must be set when ACL succeeds")
	assert.Equal(t, "t_"+apps.RedisTenantTag("alice"), envMap["REDIS_USER"])
	assert.NotEmpty(t, envMap["REDIS_PASSWORD"], "REDIS_PASSWORD must be set when ACL succeeds")
	assert.Regexp(t, `^ph_[0-9a-f]{8}_[0-9a-f]{8}_$`, envMap["REDIS_PREFIX"])
}

// TestEngineInstallACLErrorSecureFallback verifies that when Engine.RedisACL.Ensure
// returns an error the install still succeeds (no error returned), REDIS_AVAILABLE=false
// is set, and REDIS_USER / REDIS_PASSWORD / REDIS_HOST are NOT present in the env —
// the install never falls back to the insecure default Redis user.
func TestEngineInstallACLErrorSecureFallback(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	docroot := t.TempDir()
	fl := &fakeLauncher{}

	store, enc := sharedDBFixture(t)
	failEnsureACL := func(_ context.Context, _ apps.RedisACLCreds, _ string) error {
		return errors.New("redis: ACL SETUSER failed")
	}
	aclMgr := apps.NewRedisACLManager(store, enc, failEnsureACL,
		apps.WithACLGenPassword(func() (string, error) { return "testpassword12345678901234567890", nil }),
	)

	e := &apps.Engine{
		HTTP:       srv.Client(),
		CacheDir:   t.TempDir(),
		Launcher:   fl,
		Redis:      apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: 6379},
		RedisProbe: func(apps.RedisConfig) bool { return true },
		RedisACL:   aclMgr,
	}
	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		Docroot: docroot,
	}
	// Install must succeed even when ACL provisioning fails.
	_, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, ConfineDir: docroot})
	require.NoError(t, err, "install must succeed even when ACL provisioning fails")

	envMap := map[string]string{}
	for _, kv := range fl.gotEnv {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	assert.Equal(t, "false", envMap["REDIS_AVAILABLE"],
		"REDIS_AVAILABLE must be false on ACL failure (secure fallback)")
	assert.Empty(t, envMap["REDIS_USER"], "REDIS_USER must NOT be set on ACL failure")
	assert.Empty(t, envMap["REDIS_PASSWORD"], "REDIS_PASSWORD must NOT be set on ACL failure")
	assert.Empty(t, envMap["REDIS_HOST"], "REDIS_HOST must NOT be set on ACL failure (no insecure default user)")
	assert.Empty(t, envMap["REDIS_PREFIX"], "REDIS_PREFIX must NOT be set on ACL failure")
}

// TestEngineInstallRedisACLNilBackcompat verifies that when Engine.RedisACL is nil
// (backward-compatible mode: no ACL manager configured), Install behaves as before —
// probe-true yields REDIS_AVAILABLE=true without REDIS_USER or REDIS_PASSWORD.
func TestEngineInstallRedisACLNilBackcompat(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	docroot := t.TempDir()
	fl := &fakeLauncher{}

	e := &apps.Engine{
		HTTP:       srv.Client(),
		CacheDir:   t.TempDir(),
		Launcher:   fl,
		Redis:      apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: 6379},
		RedisProbe: func(apps.RedisConfig) bool { return true },
		RedisACL:   nil, // no ACL manager — backward-compat mode
	}
	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		Docroot: docroot,
	}
	_, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, ConfineDir: docroot})
	require.NoError(t, err)

	envMap := map[string]string{}
	for _, kv := range fl.gotEnv {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	assert.Equal(t, "true", envMap["REDIS_AVAILABLE"],
		"backward-compat: REDIS_AVAILABLE must still be true when RedisACL is nil")
	assert.Empty(t, envMap["REDIS_USER"], "REDIS_USER must not be set in nil-ACL backward-compat mode")
	assert.Empty(t, envMap["REDIS_PASSWORD"], "REDIS_PASSWORD must not be set in nil-ACL backward-compat mode")
	assert.Equal(t, "127.0.0.1", envMap["REDIS_HOST"], "REDIS_HOST must still be set in nil-ACL mode")
	assert.Regexp(t, `^ph_[0-9a-f]{8}_[0-9a-f]{8}_$`, envMap["REDIS_PREFIX"])
}

// TestEngineInstallRedisQuotaZeroDeniesRedis verifies that when the probe returns
// true but RedisQuota returns (0, false, nil) — meaning no quota assigned —
// REDIS_AVAILABLE is set to false and the redis host/port/socket env vars are absent.
func TestEngineInstallRedisQuotaZeroDeniesRedis(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	docroot := t.TempDir()
	fl := &fakeLauncher{}
	e := &apps.Engine{
		HTTP:       srv.Client(),
		CacheDir:   t.TempDir(),
		Launcher:   fl,
		Redis:      apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: 6379},
		RedisProbe: func(apps.RedisConfig) bool { return true },
		RedisQuota: func(_ string) (uint64, bool, error) { return 0, false, nil },
	}
	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		Docroot: docroot,
	}
	_, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, ConfineDir: docroot})
	require.NoError(t, err)

	envMap := map[string]string{}
	for _, kv := range fl.gotEnv {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	assert.Equal(t, "false", envMap["REDIS_AVAILABLE"],
		"REDIS_AVAILABLE must be false when quota is 0 (probe-true + quota-zero)")
	assert.Empty(t, envMap["REDIS_HOST"], "REDIS_HOST must not be set when quota is 0")
	assert.Empty(t, envMap["REDIS_PORT"], "REDIS_PORT must not be set when quota is 0")
	assert.Empty(t, envMap["REDIS_SOCKET"], "REDIS_SOCKET must not be set when quota is 0")
	assert.Empty(t, envMap["REDIS_PREFIX"], "REDIS_PREFIX must not be set when quota is 0")
	assert.Empty(t, envMap["REDIS_USER"], "REDIS_USER must not be set when quota is 0")
	assert.Empty(t, envMap["REDIS_PASSWORD"], "REDIS_PASSWORD must not be set when quota is 0")
}

// TestEngineInstallRedisQuotaPositiveAllowsRedis verifies that when the probe
// returns true and RedisQuota returns a positive quota, Install sets
// REDIS_AVAILABLE=true and the redis env vars are present — the normal path.
func TestEngineInstallRedisQuotaPositiveAllowsRedis(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	docroot := t.TempDir()
	fl := &fakeLauncher{}
	e := &apps.Engine{
		HTTP:       srv.Client(),
		CacheDir:   t.TempDir(),
		Launcher:   fl,
		Redis:      apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: 6379},
		RedisProbe: func(apps.RedisConfig) bool { return true },
		RedisQuota: func(_ string) (uint64, bool, error) { return 256 << 20, true, nil }, // 256 MiB
	}
	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		Docroot: docroot,
	}
	_, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, ConfineDir: docroot})
	require.NoError(t, err)

	envMap := map[string]string{}
	for _, kv := range fl.gotEnv {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	assert.Equal(t, "true", envMap["REDIS_AVAILABLE"],
		"REDIS_AVAILABLE must be true when probe succeeds and quota > 0")
	assert.Equal(t, "127.0.0.1", envMap["REDIS_HOST"])
	assert.Equal(t, "6379", envMap["REDIS_PORT"])
	assert.Regexp(t, `^ph_[0-9a-f]{8}_[0-9a-f]{8}_$`, envMap["REDIS_PREFIX"])
}

// TestEngineInstallRedisQuotaErrorFailsClosed verifies the fail-closed behaviour:
// when RedisQuota returns an error, REDIS_AVAILABLE is set to false and no redis
// env vars are leaked — the install still succeeds (quota error is non-fatal).
func TestEngineInstallRedisQuotaErrorFailsClosed(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	docroot := t.TempDir()
	fl := &fakeLauncher{}
	e := &apps.Engine{
		HTTP:       srv.Client(),
		CacheDir:   t.TempDir(),
		Launcher:   fl,
		Redis:      apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: 6379},
		RedisProbe: func(apps.RedisConfig) bool { return true },
		RedisQuota: func(_ string) (uint64, bool, error) {
			return 0, false, errors.New("bbolt: bucket not found")
		},
	}
	m, _ := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"` + srv.URL + `","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	c := apps.Context{
		Site:    map[string]string{"url": "https://ex.com"},
		Tenant:  map[string]string{"username": "alice"},
		Docroot: docroot,
	}
	// Install must succeed even when quota lookup fails.
	_, err := e.Install(context.Background(), apps.InstallSpec{Manifest: m, Context: c, ConfineDir: docroot})
	require.NoError(t, err, "install must succeed even when quota lookup errors")

	envMap := map[string]string{}
	for _, kv := range fl.gotEnv {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	assert.Equal(t, "false", envMap["REDIS_AVAILABLE"],
		"REDIS_AVAILABLE must be false on quota lookup error (fail-closed)")
	assert.Empty(t, envMap["REDIS_HOST"], "REDIS_HOST must not be set on quota lookup error")
	assert.Empty(t, envMap["REDIS_PORT"], "REDIS_PORT must not be set on quota lookup error")
	assert.Empty(t, envMap["REDIS_SOCKET"], "REDIS_SOCKET must not be set on quota lookup error")
	assert.Empty(t, envMap["REDIS_PREFIX"], "REDIS_PREFIX must not be set on quota lookup error")
	assert.Empty(t, envMap["REDIS_USER"], "REDIS_USER must not be set on quota lookup error")
	assert.Empty(t, envMap["REDIS_PASSWORD"], "REDIS_PASSWORD must not be set on quota lookup error")
}

// TestExtractOwnershipSelfUID verifies the ownership handoff without
// requiring root:
//   - unresolved ids (<=0) are a no-op: created files keep the owner they
//     were created with rather than being handed to root.
//   - os.Getuid()/os.Getgid() succeeds (giving a file you own to your own
//     uid/gid needs no privilege) and the file reports that owner via
//     syscall.Stat_t.
func TestExtractOwnershipSelfUID(t *testing.T) {
	body, _ := tgz(t, map[string]string{"app/file.txt": "data"})
	arc := filepath.Join(t.TempDir(), "a.tgz")
	require.NoError(t, os.WriteFile(arc, body, 0o644))

	for _, ids := range [][2]int{{0, 0}, {-1, -1}} {
		dir := t.TempDir()
		require.NoError(t, apps.Extract(context.Background(), openTenantDir(t, dir), arc, 1, ids[0], ids[1]))
		info, err := os.Stat(filepath.Join(dir, "file.txt"))
		require.NoError(t, err)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok, "expected *syscall.Stat_t from FileInfo.Sys()")
		assert.Equal(t, uint32(os.Geteuid()), st.Uid, "unresolved ids leave the creator as owner") //nolint:unconvert // uint32 on darwin/linux
	}

	// Self-uid/gid must succeed and the file must report the expected owner.
	uid := os.Getuid()
	gid := os.Getgid()
	dir := t.TempDir()
	require.NoError(t, apps.Extract(context.Background(), openTenantDir(t, dir), arc, 1, uid, gid))

	info, err := os.Stat(filepath.Join(dir, "file.txt"))
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok, "expected *syscall.Stat_t from FileInfo.Sys()")
	assert.Equal(t, uint32(uid), st.Uid) //nolint:unconvert // uint32 on darwin/linux
	assert.Equal(t, uint32(gid), st.Gid) //nolint:unconvert // uint32 on darwin/linux
}
