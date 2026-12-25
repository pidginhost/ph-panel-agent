package apps_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// The agent runs InstallWordPress and UninstallWordPress as root against a
// document root inside the tenant home. The tenant controls every entry in
// that home and can replace the docroot, wp-config.php, or anything below
// the docroot with a symbolic link at any time. None of that may redirect a
// root write, chown, or delete outside the tree the agent was asked to touch.

// wordPressTarball is a minimal stand-in for wordpress.org/latest.tar.gz:
// everything under a top-level wordpress/ directory.
func wordPressTarball(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, dir := range []string{"wordpress/", "wordpress/wp-admin/", "wordpress/wp-content/", "wordpress/wp-includes/"} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: dir, Typeflag: tar.TypeDir, Mode: 0o755}))
	}
	for name, body := range map[string]string{
		"wordpress/index.php":                 "<?php require __DIR__ . '/wp-blog-header.php';",
		"wordpress/wp-settings.php":           "<?php",
		"wordpress/wp-login.php":              "<?php",
		"wordpress/wp-admin/index.php":        "<?php",
		"wordpress/wp-admin/setup-config.php": "<?php // setup",
		"wordpress/wp-content/index.php":      "<?php",
		"wordpress/wp-includes/version.php":   "<?php",
		"wordpress/wp-config-sample.php":      "<?php",
		"wordpress/wp-includes/js/script.js":  "//",
	} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}))
		_, err := tw.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

// newConfinedWPInstaller serves the tarball locally and puts stub wp and
// sudo binaries first on PATH, so Install runs end to end without network
// access or a real wp-cli. The returned log collects every sudo invocation.
func newConfinedWPInstaller(t *testing.T) (*apps.WordPressInstaller, string) {
	t.Helper()
	body := wordPressTarball(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	bin := t.TempDir()
	sudoLog := filepath.Join(t.TempDir(), "sudo.log")
	writeExecutable(t, filepath.Join(bin, "wp"), "#!/bin/sh\nexit 0\n")
	writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\necho \"$@\" >> \"$SUDO_LOG\"\nexit 0\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SUDO_LOG", sudoLog)

	installer := apps.NewWordPressInstaller()
	installer.HTTPClient = srv.Client()
	installer.TarballURL = srv.URL
	installer.CacheDir = t.TempDir()
	installer.Now = time.Now
	return installer, sudoLog
}

func wordPressRequest(t *testing.T, home, docroot string, uid, gid int) apps.InstallRequest {
	t.Helper()
	return apps.InstallRequest{
		Tenant:        testTenant(t),
		TenantUID:     uid,
		TenantGID:     gid,
		HomeDir:       home,
		DocumentRoot:  docroot,
		Domain:        "example.com",
		DBName:        "wp",
		DBUser:        "wp",
		DBPassword:    "db-secret",
		SiteTitle:     "Site",
		AdminUser:     "admin",
		AdminEmail:    "admin@example.com",
		AdminPassword: "admin-secret",
	}
}

// tenantLayout builds parent/{home,outside}. outside stands for anything
// the tenant does not own, /etc included.
func tenantLayout(t *testing.T) (home, outside string) {
	t.Helper()
	parent := t.TempDir()
	home = filepath.Join(parent, "home")
	outside = filepath.Join(parent, "outside")
	require.NoError(t, os.Mkdir(home, 0o755))
	require.NoError(t, os.Mkdir(outside, 0o750))
	return home, outside
}

func TestWordPressInstallRefusesSymlinkedDocroot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target func(home, outside string) string
	}{
		{name: "absolute link outside the home", target: func(_, outside string) string { return outside }},
		{name: "relative link outside the home", target: func(_, outside string) string { return filepath.Join("..", filepath.Base(outside)) }},
		{name: "link to another directory in the home", target: func(home, _ string) string {
			require.NoError(t, os.Mkdir(filepath.Join(home, "elsewhere"), 0o750))
			return "elsewhere"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installer, _ := newConfinedWPInstaller(t)
			home, outside := tenantLayout(t)
			target := tc.target(home, outside)
			linkTarget := target
			if !filepath.IsAbs(linkTarget) {
				linkTarget = filepath.Join(home, linkTarget)
			}
			before := ownerOf(t, linkTarget)
			uid, gid := chownTarget(t, linkTarget)
			docroot := filepath.Join(home, "public_html")
			require.NoError(t, os.Symlink(target, docroot))

			_, err := installer.Install(context.Background(), wordPressRequest(t, home, docroot, uid, gid))
			require.ErrorIs(t, err, tenantfs.ErrSymlink)

			entries, err := os.ReadDir(linkTarget)
			require.NoError(t, err)
			assert.Empty(t, entries, "nothing may be extracted or written through the docroot link")
			assert.Equal(t, before, ownerOf(t, linkTarget))
		})
	}
}

func TestWordPressInstallRefusesSymlinkedConfig(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, outside string) string
	}{
		{name: "dangling link", plant: func(_ *testing.T, outside string) string {
			return filepath.Join(outside, "cron-job")
		}},
		{name: "link to an existing file", plant: func(t *testing.T, outside string) string {
			existing := filepath.Join(outside, "shadow")
			require.NoError(t, os.WriteFile(existing, []byte("keep"), 0o600))
			return existing
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installer, _ := newConfinedWPInstaller(t)
			home, outside := tenantLayout(t)
			docroot := filepath.Join(home, "public_html")
			require.NoError(t, os.Mkdir(docroot, 0o755))
			target := tc.plant(t, outside)
			require.NoError(t, os.Symlink(target, filepath.Join(docroot, "wp-config.php")))
			entriesBefore, err := os.ReadDir(outside)
			require.NoError(t, err)
			uid, gid := chownTarget(t, outside)

			_, err = installer.Install(context.Background(), wordPressRequest(t, home, docroot, uid, gid))
			require.ErrorContains(t, err, "not a regular file")

			entriesAfter, err := os.ReadDir(outside)
			require.NoError(t, err)
			assert.Equal(t, len(entriesBefore), len(entriesAfter), "nothing may be created through the config link")
			if body, err := os.ReadFile(target); err == nil {
				assert.Equal(t, "keep", string(body))
			}
			_, err = os.Stat(filepath.Join(docroot, "index.php"))
			assert.True(t, os.IsNotExist(err), "a refused install writes nothing")
		})
	}
}

func TestWordPressInstallChownDoesNotFollowLinks(t *testing.T) {
	installer, _ := newConfinedWPInstaller(t)
	home, outside := tenantLayout(t)
	require.NoError(t, os.WriteFile(filepath.Join(outside, "passwd"), []byte("keep"), 0o600))
	dirBefore := ownerOf(t, outside)
	fileBefore := ownerOf(t, filepath.Join(outside, "passwd"))
	uid, gid := chownTarget(t, outside)

	docroot := filepath.Join(home, "public_html")
	require.NoError(t, os.Mkdir(docroot, 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(docroot, "escape")))
	require.NoError(t, os.Symlink(filepath.Join(outside, "passwd"), filepath.Join(docroot, "file-escape")))

	_, err := installer.Install(context.Background(), wordPressRequest(t, home, docroot, uid, gid))
	require.NoError(t, err)

	assert.Equal(t, dirBefore, ownerOf(t, outside), "a link in the docroot must not redirect the chown")
	assert.Equal(t, fileBefore, ownerOf(t, filepath.Join(outside, "passwd")))
	assert.Equal(t, uint32(gid), ownerOf(t, filepath.Join(docroot, "wp-admin", "index.php")).gid)
}

func TestWordPressInstallPopulatesDocrootForTenant(t *testing.T) {
	installer, sudoLog := newConfinedWPInstaller(t)
	home, _ := tenantLayout(t)
	uid, gid := chownTarget(t, home)
	docroot := filepath.Join(home, "public_html", "blog")

	res, err := installer.Install(context.Background(), wordPressRequest(t, home, docroot, uid, gid))
	require.NoError(t, err)
	assert.False(t, res.AlreadyInstalled)
	assert.Equal(t, "http://example.com/wp-login.php", res.LoginURL)

	for _, rel := range []string{"index.php", "wp-settings.php", "wp-includes/js/script.js"} {
		info, err := os.Lstat(filepath.Join(docroot, rel))
		require.NoError(t, err, rel)
		assert.True(t, info.Mode().IsRegular(), rel)
		assert.Equal(t, uint32(gid), ownerOf(t, filepath.Join(docroot, rel)).gid, rel)
	}
	assert.Equal(t, uint32(gid), ownerOf(t, docroot).gid)

	config := filepath.Join(docroot, "wp-config.php")
	owner := ownerOf(t, config)
	assert.Equal(t, os.FileMode(0o640), owner.mode.Perm())
	assert.Equal(t, uint32(uid), owner.uid)
	assert.Equal(t, uint32(gid), owner.gid)
	body, err := os.ReadFile(config)
	require.NoError(t, err)
	assert.Contains(t, string(body), `define( 'DB_PASSWORD', "db-secret" );`)

	entries, err := os.ReadDir(docroot)
	require.NoError(t, err)
	for _, e := range entries {
		assert.False(t, strings.HasSuffix(e.Name(), ".tmp"), "no temporary file may be left behind: %s", e.Name())
	}
	log, err := os.ReadFile(sudoLog)
	require.NoError(t, err)
	assert.Contains(t, string(log), "-u alice -- wp core install --path="+docroot)

	again, err := installer.Install(context.Background(), wordPressRequest(t, home, docroot, uid, gid))
	require.NoError(t, err)
	assert.True(t, again.AlreadyInstalled)
}

func TestWordPressInstallRejectsDocrootOutsideHome(t *testing.T) {
	installer, _ := newConfinedWPInstaller(t)
	home, outside := tenantLayout(t)

	_, err := installer.Install(context.Background(), wordPressRequest(t, home, outside, 0, 0))
	require.ErrorContains(t, err, "outside the tenant home")
	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Empty(t, entries)

	req := wordPressRequest(t, "", filepath.Join(home, "public_html"), 0, 0)
	_, err = installer.Install(context.Background(), req)
	require.ErrorContains(t, err, "home_dir")
}

// wordPressTree lays out what an install leaves behind, plus one file the
// operator added, in dir.
func wordPressTree(t *testing.T, dir string) {
	t.Helper()
	for _, sub := range []string{"wp-admin", "wp-content/uploads", "wp-includes"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0o755))
	}
	for name, body := range map[string]string{
		"wp-config.php":              "<?php",
		"wp-login.php":               "<?php",
		"index.php":                  "<?php require __DIR__ . '/wp-blog-header.php';",
		"wp-content/uploads/cat.jpg": "jpg",
		"operator.txt":               "keep",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644))
	}
}

func TestWordPressUninstallRefusesSymlinkedDocroot(t *testing.T) {
	home, outside := tenantLayout(t)
	wordPressTree(t, outside)
	docroot := filepath.Join(home, "public_html")
	require.NoError(t, os.Symlink(outside, docroot))

	_, err := apps.NewWordPressInstaller().Uninstall(context.Background(), apps.UninstallRequest{
		HomeDir:      home,
		DocumentRoot: docroot,
		RemoveRoot:   true,
	})
	require.ErrorIs(t, err, tenantfs.ErrSymlink)

	for _, rel := range []string{"wp-config.php", "wp-login.php", "index.php", "wp-content/uploads/cat.jpg", "wp-admin", "wp-includes"} {
		_, err := os.Lstat(filepath.Join(outside, rel))
		assert.NoError(t, err, "%s outside the docroot must survive", rel)
	}
}

func TestWordPressUninstallRemovesLinksNotTargets(t *testing.T) {
	home, outside := tenantLayout(t)
	wordPressTree(t, outside)
	docroot := filepath.Join(home, "public_html")
	require.NoError(t, os.Mkdir(docroot, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "wp-config.php"), []byte("<?php"), 0o640))
	require.NoError(t, os.Symlink(filepath.Join(outside, "wp-content"), filepath.Join(docroot, "wp-content")))
	require.NoError(t, os.Symlink(filepath.Join(outside, "index.php"), filepath.Join(docroot, "index.php")))

	res, err := apps.NewWordPressInstaller().Uninstall(context.Background(), apps.UninstallRequest{
		HomeDir:      home,
		DocumentRoot: docroot,
	})
	require.NoError(t, err)
	assert.False(t, res.AlreadyUninstalled)

	_, err = os.Lstat(filepath.Join(docroot, "wp-content"))
	assert.True(t, os.IsNotExist(err), "the wp-content link itself is removed")
	_, err = os.Lstat(filepath.Join(docroot, "index.php"))
	assert.NoError(t, err, "an index.php link is not a WordPress file the agent can vouch for; it stays")
	for _, rel := range []string{"wp-content/uploads/cat.jpg", "index.php"} {
		_, err := os.Lstat(filepath.Join(outside, rel))
		assert.NoError(t, err, "%s outside the docroot must survive", rel)
	}
}

func TestWordPressUninstallRemovesInstall(t *testing.T) {
	home, _ := tenantLayout(t)
	docroot := filepath.Join(home, "public_html", "blog")
	require.NoError(t, os.MkdirAll(docroot, 0o755))
	wordPressTree(t, docroot)

	res, err := apps.NewWordPressInstaller().Uninstall(context.Background(), apps.UninstallRequest{
		HomeDir:      home,
		DocumentRoot: docroot,
	})
	require.NoError(t, err)
	assert.False(t, res.AlreadyUninstalled)
	entries, err := os.ReadDir(docroot)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "operator.txt", entries[0].Name())

	require.NoError(t, os.Remove(filepath.Join(docroot, "operator.txt")))
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "wp-config.php"), []byte("<?php"), 0o640))
	_, err = apps.NewWordPressInstaller().Uninstall(context.Background(), apps.UninstallRequest{
		HomeDir:      home,
		DocumentRoot: docroot,
		RemoveRoot:   true,
	})
	require.NoError(t, err)
	_, err = os.Lstat(docroot)
	assert.True(t, os.IsNotExist(err), "remove_root deletes the emptied docroot")

	again, err := apps.NewWordPressInstaller().Uninstall(context.Background(), apps.UninstallRequest{
		HomeDir:      home,
		DocumentRoot: docroot,
	})
	require.NoError(t, err)
	assert.True(t, again.AlreadyUninstalled)
}

type ownerAndMode struct {
	uid  uint32
	gid  uint32
	mode os.FileMode
}

func ownerOf(t *testing.T, path string) ownerAndMode {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok, "expected *syscall.Stat_t from FileInfo.Sys()")
	return ownerAndMode{uid: st.Uid, gid: st.Gid, mode: info.Mode()}
}

// chownTarget returns a uid and gid that this process may give path to, with
// a group that differs from path's current one, so a chown that lands on the
// wrong path is visible. Root can use any id. Any other user can only move
// its own files between its own groups, so it needs a supplementary group.
func chownTarget(t *testing.T, path string) (int, int) {
	t.Helper()
	if os.Geteuid() == 0 {
		return 4242, 4242
	}
	current := ownerOf(t, path).gid
	groups, err := os.Getgroups()
	require.NoError(t, err)
	for _, g := range groups {
		if g > 0 && uint32(g) != current {
			return os.Getuid(), g
		}
	}
	require.FailNow(t, "observing an ownership change needs root or a supplementary group")
	return 0, 0
}

// A FIFO the tenant planted at a WordPress file name must not stall the
// root agent: install replaces it without opening it, and uninstall leaves
// a FIFO it cannot vouch for in place.
func TestWordPressDoesNotBlockOnPlantedFIFO(t *testing.T) {
	installer, _ := newConfinedWPInstaller(t)
	home, _ := tenantLayout(t)
	docroot := filepath.Join(home, "public_html")
	require.NoError(t, os.Mkdir(docroot, 0o755))
	require.NoError(t, syscall.Mkfifo(filepath.Join(docroot, "wp-login.php"), 0o600))

	returnsPromptly(t, func() {
		_, err := installer.Install(context.Background(), wordPressRequest(t, home, docroot, 0, 0))
		require.NoError(t, err)
	})
	info, err := os.Lstat(filepath.Join(docroot, "wp-login.php"))
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())

	require.NoError(t, os.Remove(filepath.Join(docroot, "index.php")))
	require.NoError(t, syscall.Mkfifo(filepath.Join(docroot, "index.php"), 0o600))
	returnsPromptly(t, func() {
		_, err := apps.NewWordPressInstaller().Uninstall(context.Background(), apps.UninstallRequest{
			HomeDir:      home,
			DocumentRoot: docroot,
		})
		require.NoError(t, err)
	})
	info, err = os.Lstat(filepath.Join(docroot, "index.php"))
	require.NoError(t, err)
	assert.Equal(t, os.ModeNamedPipe, info.Mode().Type(), "a FIFO is not a WordPress file the agent can vouch for")
}

// Uninstall reads .htaccess and index.php to tell WordPress's own from an
// operator's. The canonical files are a few hundred bytes; one larger than
// the bounded read is not WordPress's, stays in place whatever it contains,
// and is never read whole.
func TestWordPressUninstallLeavesOversizedMarkerFiles(t *testing.T) {
	home, _ := tenantLayout(t)
	docroot := filepath.Join(home, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0o755))
	wordPressTree(t, docroot)
	big := strings.Repeat("#", 2<<20) + "\n# BEGIN WordPress\n"
	require.NoError(t, os.WriteFile(filepath.Join(docroot, ".htaccess"), []byte(big), 0o644))

	_, err := apps.NewWordPressInstaller().Uninstall(context.Background(), apps.UninstallRequest{
		HomeDir:      home,
		DocumentRoot: docroot,
	})
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(docroot, ".htaccess"))
	assert.NoFileExists(t, filepath.Join(docroot, "index.php"), "the canonical index.php still goes")
}

// The WordPress admin password is a credential. On the command line it would
// be readable by every local user through /proc and logged by sudo, so it
// reaches wp-cli on stdin through --prompt instead.
func TestWordPressInstallKeepsAdminPasswordOffTheCommandLine(t *testing.T) {
	installer, sudoLog := newConfinedWPInstaller(t)
	bin := t.TempDir()
	stdinLog := filepath.Join(t.TempDir(), "stdin.log")
	writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\necho \"$@\" >> \"$SUDO_LOG\"\ncat >> \"$SUDO_STDIN\"\nexit 0\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SUDO_STDIN", stdinLog)
	home, _ := tenantLayout(t)
	uid, gid := chownTarget(t, home)
	docroot := filepath.Join(home, "public_html")

	_, err := installer.Install(context.Background(), wordPressRequest(t, home, docroot, uid, gid))
	require.NoError(t, err)

	log, err := os.ReadFile(sudoLog)
	require.NoError(t, err)
	assert.NotContains(t, string(log), "admin-secret", "the password must not be on any command line")
	assert.Contains(t, string(log), "--prompt=admin_password")
	assert.Contains(t, string(log), "--quiet", "wp-cli must not echo the prompted command and password")
	stdin, err := os.ReadFile(stdinLog)
	require.NoError(t, err)
	assert.Equal(t, "admin-secret\n", string(stdin))
}

// Both wp-cli's readline and fallback readers must preserve the password.
// Rejection must happen before any files are installed or commands started.
func TestWordPressInstallRefusesPasswordsStdinCannotCarry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
	}{
		{"newline", "pw-one\npw-two"},
		{"carriage return", "pw-cr\rpw-lf"},
		{"leading space", " pw-lead"},
		{"trailing tab", "pw-trail\t"},
		{"leading nul", "\x00pw"},
		{"embedded nul", "pw\x00suffix"},
		{"trailing nul", "pw\x00"},
		{"over byte limit", strings.Repeat("p", 1025)},
		{"multibyte over byte limit", strings.Repeat("é", 513)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installer, sudoLog := newConfinedWPInstaller(t)
			home, _ := tenantLayout(t)
			req := wordPressRequest(t, home, filepath.Join(home, "public_html"), 0, 0)
			req.AdminPassword = tc.password
			_, err := installer.Install(context.Background(), req)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "admin_password")
			assert.NotContains(t, err.Error(), tc.password)
			assert.NoDirExists(t, req.DocumentRoot)
			assert.NoFileExists(t, sudoLog)
		})
	}
}

func TestWordPressInstallPreservesAcceptedPasswordsOnStdin(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
	}{
		{"shell syntax", "p'\"$`\\;&|<>()! secret"},
		{"byte limit", strings.Repeat("p", 1024)},
		{"multibyte byte limit", strings.Repeat("é", 512)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installer, sudoLog := newConfinedWPInstaller(t)
			bin := t.TempDir()
			stdinLog := filepath.Join(t.TempDir(), "stdin.log")
			writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$SUDO_LOG\"\ncat > \"$SUDO_STDIN\"\n")
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("SUDO_STDIN", stdinLog)
			home, _ := tenantLayout(t)
			uid, gid := chownTarget(t, home)
			req := wordPressRequest(t, home, filepath.Join(home, "public_html"), uid, gid)
			req.AdminPassword = tc.password

			_, err := installer.Install(context.Background(), req)
			require.NoError(t, err)
			stdin, err := os.ReadFile(stdinLog)
			require.NoError(t, err)
			assert.Equal(t, tc.password+"\n", string(stdin))
			args, err := os.ReadFile(sudoLog)
			require.NoError(t, err)
			assert.NotContains(t, string(args), tc.password)
		})
	}
}

// wp-cli 2.12 echoes prompted arguments to stdout, and tenant PHP can emit
// credentials to either stream even with --quiet. Never forward that output
// into an install error (which the RPC exposes to the panel).
func TestWordPressInstallWithholdsCredentialOutput(t *testing.T) {
	for _, stream := range []string{"stdout", "stderr"} {
		for _, overflow := range []bool{false, true} {
			name := stream + "/exit"
			if overflow {
				name = stream + "/overflow"
			}
			t.Run(name, func(t *testing.T) {
				installer, _ := newConfinedWPInstaller(t)
				bin := t.TempDir()
				body := "#!/bin/sh\n"
				if stream == "stderr" {
					body += "exec 1>&2\n"
				}
				body += "cat\n"
				if overflow {
					body += "head -c 4194305 /dev/zero\n"
				}
				body += "exit 1\n"
				writeExecutable(t, filepath.Join(bin, "sudo"), body)
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
				home, _ := tenantLayout(t)
				uid, gid := chownTarget(t, home)
				req := wordPressRequest(t, home, filepath.Join(home, "public_html"), uid, gid)

				result, err := installer.Install(context.Background(), req)
				require.Error(t, err)
				assert.Nil(t, result)
				assert.NotContains(t, err.Error(), req.AdminPassword)
				assert.Contains(t, err.Error(), "wp-cli")
				if overflow {
					assert.ErrorIs(t, err, tenantcmd.ErrOutputLimit)
				} else {
					assert.Contains(t, err.Error(), "exit status 1")
				}
			})
		}
	}
}

// WordPress without a config or without its tables lets the first visitor set
// it up, so a failed install must leave neither page of its installer usable.
func TestWordPressFailedInstallCannotBeCompletedByVisitor(t *testing.T) {
	installer, _ := newConfinedWPInstaller(t)
	home, _ := tenantLayout(t)
	docroot := filepath.Join(home, "public_html")
	config, setup := filepath.Join(docroot, "wp-config.php"), filepath.Join(docroot, "wp-admin", "setup-config.php")
	workingPath := os.Getenv("PATH")
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+workingPath)
	req := wordPressRequest(t, home, docroot, 0, 0)

	t.Run("wp-cli fails", func(t *testing.T) {
		writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\nexit 1\n")
		_, err := installer.Install(context.Background(), req)
		require.ErrorContains(t, err, "wp core install")
		assert.NoFileExists(t, config)
		assert.NoFileExists(t, setup)
		assert.FileExists(t, filepath.Join(docroot, "wp-settings.php"))
	})
	t.Run("caller gives up", func(t *testing.T) {
		started := filepath.Join(t.TempDir(), "started")
		writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\ntouch "+started+"\nsleep 30\n")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			for ctx.Err() == nil {
				if _, err := os.Stat(started); err == nil {
					cancel()
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		_, err := installer.Install(ctx, req)
		require.Error(t, err)
		assert.FileExists(t, started)
		assert.NoFileExists(t, config)
		assert.NoFileExists(t, setup)
	})
	t.Run("a config the customer put there meanwhile stays", func(t *testing.T) {
		writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\necho mine > "+config+".new\nmv "+config+".new "+config+"\nexit 1\n")
		_, err := installer.Install(context.Background(), req)
		require.Error(t, err)
		body, err := os.ReadFile(config)
		require.NoError(t, err)
		assert.Equal(t, "mine\n", string(body))
		require.NoError(t, os.Remove(config))
	})
	t.Run("retry installs", func(t *testing.T) {
		t.Setenv("PATH", workingPath)
		result, err := installer.Install(context.Background(), req)
		require.NoError(t, err)
		assert.False(t, result.AlreadyInstalled)
		assert.FileExists(t, config)
		assert.FileExists(t, setup)
	})
}

// An extraction that stops early replaced nothing yet, so the customer's own
// WordPress keeps its setup page.
func TestWordPressFailedInstallKeepsCustomerSetupPage(t *testing.T) {
	installer, _ := newConfinedWPInstaller(t)
	require.NoError(t, os.WriteFile(filepath.Join(installer.CacheDir, "wordpress-latest.tar.gz"), []byte("damaged archive"), 0o600))
	home, _ := tenantLayout(t)
	docroot := filepath.Join(home, "public_html")
	setup := filepath.Join(docroot, "wp-admin", "setup-config.php")
	require.NoError(t, os.MkdirAll(filepath.Dir(setup), 0o755))
	require.NoError(t, os.WriteFile(setup, []byte("mine"), 0o644))

	_, err := installer.Install(context.Background(), wordPressRequest(t, home, docroot, 0, 0))
	require.ErrorContains(t, err, "extract wordpress")
	assert.FileExists(t, setup)
}

func TestWordPressFailedInstallPreservesSetup(t *testing.T) {
	for _, when := range []string{"before extraction", "during setup"} {
		t.Run(when, func(t *testing.T) {
			i, _ := newConfinedWPInstaller(t)
			home, _ := tenantLayout(t)
			root := filepath.Join(home, "blog")
			setup := filepath.Join(root, "wp-admin", "setup-config.php")
			require.NoError(t, os.MkdirAll(filepath.Dir(setup), 0o755))
			original := filepath.Join(home, "customer.php")
			require.NoError(t, os.WriteFile(original, []byte("customer"), 0o644))
			script := "#!/bin/sh\n"
			if when == "before extraction" {
				require.NoError(t, os.Link(original, setup))
			} else {
				script += "mv " + original + " " + setup + "\n"
			}
			bin := t.TempDir()
			writeExecutable(t, filepath.Join(bin, "sudo"), script+"exit 1\n")
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			_, err := i.Install(t.Context(), wordPressRequest(t, home, root, 0, 0))
			require.Error(t, err)
			body, err := os.ReadFile(setup)
			require.NoError(t, err)
			assert.Equal(t, "customer", string(body))
			assert.NoFileExists(t, filepath.Join(root, "wp-config.php"))
		})
	}
}

func TestWordPressConcurrentInstallWaitsForFinalResult(t *testing.T) {
	i, _ := newConfinedWPInstaller(t)
	home, _ := tenantLayout(t)
	root := filepath.Join(home, "blog")
	req := wordPressRequest(t, home, root, 0, 0)
	bin := t.TempDir()
	started := filepath.Join(bin, "started")
	writeExecutable(t, filepath.Join(bin, "sudo"), "#!/bin/sh\ntouch "+started+"\nexec sleep 30\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	first, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := i.Install(first, req)
		done <- err
	}()
	defer func() {
		cancel()
		assert.Error(t, <-done)
		assert.NoFileExists(t, filepath.Join(root, "wp-config.php"))
	}()
	require.Eventually(t, func() bool {
		_, err := os.Stat(started)
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)
	wait, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer stop()
	_, err := i.Install(wait, req)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
