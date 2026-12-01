package cpanelarchive_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/cpanelarchive"
)

type tarEntry struct {
	name string
	body string
}

func buildArchive(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name:     e.name,
			Mode:     0o600,
			Size:     int64(len(e.body)),
			Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write([]byte(e.body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// rawTarGz builds an archive from headers the tarEntry-based buildArchive
// helper cannot express (non-regular typeflags, arbitrary mode bits).
func rawTarGz(t *testing.T, entries []*tar.Header, bodies []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i, hdr := range entries {
		hdr.Size = int64(len(bodies[i]))
		require.NoError(t, tw.WriteHeader(hdr))
		if bodies[i] != "" {
			_, err := tw.Write([]byte(bodies[i]))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// openHome mirrors what the file worker does on a node: the tenant home is
// the trust anchor, and everything below it is reached through the handle.
func openHome(t *testing.T, home string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(home)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func TestExtractDocrootWritesUnderTenantHome(t *testing.T) {
	home := t.TempDir()
	archive := buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
		{"cpmove-bob/homedir/public_html/css/site.css", "body{}"},
		{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
	})

	n, err := cpanelarchive.ExtractDocroot(openHome(t, home), bytes.NewReader(archive), "homedir/public_html", "public_html")
	require.NoError(t, err)
	require.Equal(t, 2, n)

	got, err := os.ReadFile(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	require.Equal(t, "<?php echo 1;", string(got))

	got, err = os.ReadFile(filepath.Join(home, "public_html", "css", "site.css"))
	require.NoError(t, err)
	require.Equal(t, "body{}", string(got))

	_, err = os.Stat(filepath.Join(home, "mail"))
	require.True(t, os.IsNotExist(err), "only the named docroot may be extracted")
}

// TestExtractDocrootReportsNoMatchAsZero keeps the empty case a plain count
// rather than an error: the caller turns zero into a skip, because a prefix
// that matches nothing means the plan does not describe this archive.
func TestExtractDocrootReportsNoMatchAsZero(t *testing.T) {
	home := t.TempDir()
	archive := buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	})

	n, err := cpanelarchive.ExtractDocroot(openHome(t, home), bytes.NewReader(archive), "homedir/nowhere", "public_html")
	require.NoError(t, err)
	require.Zero(t, n)
}

func TestExtractDocrootRejectsTraversal(t *testing.T) {
	home := t.TempDir()
	archive := buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/../../../../etc/passwd", "root:x:0:0"},
	})

	_, err := cpanelarchive.ExtractDocroot(openHome(t, home), bytes.NewReader(archive), "homedir/public_html", "public_html")
	require.Error(t, err)
	require.Contains(t, err.Error(), "escapes")

	_, err = os.Stat(filepath.Join(home, "..", "etc", "passwd"))
	require.True(t, os.IsNotExist(err))
}

func TestExtractDocrootRejectsAnEmptyPrefix(t *testing.T) {
	archive := buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
	})

	_, err := cpanelarchive.ExtractDocroot(openHome(t, t.TempDir()), bytes.NewReader(archive), "", "public_html")
	require.Error(t, err)
}

// TestExtractDocrootSkipsNonRegularEntries: a cPanel backup's symlinks, hard
// links and device nodes can point anywhere on the source system, so none of
// them may be recreated on this node, while a regular file alongside them
// still extracts normally.
func TestExtractDocrootSkipsNonRegularEntries(t *testing.T) {
	home := t.TempDir()
	raw := rawTarGz(t, []*tar.Header{
		{Name: "cpmove-bob/homedir/public_html/link.php", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777},
		{Name: "cpmove-bob/homedir/public_html/hardlink.php", Typeflag: tar.TypeLink, Linkname: "cpmove-bob/homedir/public_html/index.php", Mode: 0o644},
		{Name: "cpmove-bob/homedir/public_html/pipe", Typeflag: tar.TypeFifo, Mode: 0o644},
		{Name: "cpmove-bob/homedir/public_html/dev", Typeflag: tar.TypeChar, Mode: 0o644, Devmajor: 1, Devminor: 5},
		{Name: "cpmove-bob/homedir/public_html/index.php", Typeflag: tar.TypeReg, Mode: 0o644},
	}, []string{"", "", "", "", "<?php echo 1;"})

	n, err := cpanelarchive.ExtractDocroot(openHome(t, home), bytes.NewReader(raw), "homedir/public_html", "public_html")
	require.NoError(t, err)
	require.Equal(t, 1, n)

	got, err := os.ReadFile(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	require.Equal(t, "<?php echo 1;", string(got))

	for _, name := range []string{"link.php", "hardlink.php", "pipe", "dev"} {
		_, err := os.Lstat(filepath.Join(home, "public_html", name))
		require.True(t, os.IsNotExist(err), "%s must not be extracted", name)
	}
}

// TestExtractDocrootMasksPermissionBits: a header claiming setuid, setgid and
// world-write bits must not carry any of that onto the node's filesystem.
func TestExtractDocrootMasksPermissionBits(t *testing.T) {
	home := t.TempDir()
	raw := rawTarGz(t, []*tar.Header{
		{Name: "cpmove-bob/homedir/public_html/index.php", Typeflag: tar.TypeReg, Mode: 0o7777},
	}, []string{"<?php echo 1;"})

	_, err := cpanelarchive.ExtractDocroot(openHome(t, home), bytes.NewReader(raw), "homedir/public_html", "public_html")
	require.NoError(t, err)

	info, err := os.Stat(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

func TestExtractDocrootFloorsAnUnreadableMode(t *testing.T) {
	home := t.TempDir()
	raw := rawTarGz(t, []*tar.Header{
		{Name: "cpmove-bob/homedir/public_html/index.php", Typeflag: tar.TypeReg, Mode: 0o111},
	}, []string{"<?php echo 1;"})

	_, err := cpanelarchive.ExtractDocroot(openHome(t, home), bytes.NewReader(raw), "homedir/public_html", "public_html")
	require.NoError(t, err)

	info, err := os.Stat(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	require.NotZero(t, info.Mode().Perm()&0o400, "an extracted file must at least be readable by its owner")

	got, err := os.ReadFile(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	require.Equal(t, "<?php echo 1;", string(got))
}

func TestExtractDocrootMatchesARootlessArchive(t *testing.T) {
	home := t.TempDir()
	archive := buildArchive(t, []tarEntry{
		{"homedir/public_html/index.php", "<?php echo 1;"},
	})

	n, err := cpanelarchive.ExtractDocroot(openHome(t, home), bytes.NewReader(archive), "homedir/public_html", "public_html")
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

// TestExtractDocrootRefusesASymlinkBeneathTheDestination: the escape rides on
// a symlink the tenant planted on a path component the archive entry names.
// The lexical containment check cannot see it, because "evil/deep/x.conf" is a
// perfectly well-formed relative path; the *os.Root is what refuses it.
func TestExtractDocrootRefusesASymlinkBeneathTheDestination(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home", "bob")
	outside := filepath.Join(base, "etc")
	require.NoError(t, os.MkdirAll(home, 0o755))
	require.NoError(t, os.MkdirAll(outside, 0o755))

	docroot := filepath.Join(home, "public_html")
	require.NoError(t, os.MkdirAll(docroot, 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(docroot, "evil")))

	archive := buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/evil/deep/pwn.conf", "* * * * * root /tmp/pwn"},
	})

	_, err := cpanelarchive.ExtractDocroot(openHome(t, home), bytes.NewReader(archive), "homedir/public_html", "public_html")
	require.Error(t, err)

	_, err = os.Stat(filepath.Join(outside, "deep"))
	require.True(t, os.IsNotExist(err), "not even the parent directory may be created through the symlink")
}

func TestRelPath(t *testing.T) {
	tests := []struct {
		name, entry, want string
		wantRest          string
		wantOK            bool
	}{
		{"the path itself", "homedir/public_html", "homedir/public_html", "", true},
		{"under the path", "homedir/public_html/a/b.php", "homedir/public_html", "a/b.php", true},
		{"through the archive root", "cpmove-bob/homedir/public_html/a.php", "homedir/public_html", "a.php", true},
		{"out of scope", "cpmove-bob/homedir/mail/x", "homedir/public_html", "", false},
		{"a sibling with a shared prefix", "homedir/public_html_old/a.php", "homedir/public_html", "", false},
		{"an empty target matches nothing", "homedir/public_html/a.php", "", "", false},
		{"a traversal keeps its segments", "cpmove-bob/homedir/public_html/../../etc/passwd", "homedir/public_html", "../../etc/passwd", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rest, ok := cpanelarchive.RelPath(tc.entry, tc.want)
			require.Equal(t, tc.wantOK, ok)
			require.Equal(t, tc.wantRest, rest)
		})
	}
}

func TestExtractDocrootConsumesAndValidatesGzip(t *testing.T) {
	// Tar ends before gzip: padding after its two zero blocks must still be
	// consumed, including when the requested prefix matches nothing.
	var archive bytes.Buffer
	gz, err := gzip.NewWriterLevel(&archive, gzip.NoCompression)
	require.NoError(t, err)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "homedir/public_html/index.php", Mode: 0o600, Size: 2}))
	_, err = tw.Write([]byte("ok"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	_, err = gz.Write(make([]byte, 128*1024))
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	corrupt := bytes.Clone(archive.Bytes())
	corrupt[len(corrupt)-8] ^= 1

	for _, tc := range []struct {
		name, prefix string
		data         []byte
		wantCount    int
		wantError    error
	}{
		{"valid padding", "homedir/public_html", archive.Bytes(), 1, nil},
		{"no match", "homedir/missing", archive.Bytes(), 0, nil},
		{"bad checksum", "homedir/public_html", corrupt, 1, gzip.ErrChecksum},
		{"truncated trailer", "homedir/public_html", archive.Bytes()[:archive.Len()-4], 1, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := bytes.NewReader(tc.data)
			n, err := cpanelarchive.ExtractDocroot(openHome(t, t.TempDir()), input, tc.prefix, "public_html")
			require.ErrorIs(t, err, tc.wantError)
			assert.Equal(t, tc.wantCount, n)
			assert.Zero(t, input.Len(), "the caller's stream must be consumed before success")
		})
	}
}

func TestExtractDocrootReplacesExistingFiles(t *testing.T) {
	for _, mode := range []os.FileMode{0o400, 0o444, 0o777} {
		t.Run(mode.String(), func(t *testing.T) {
			home := t.TempDir()
			root := openHome(t, home)
			require.NoError(t, root.Mkdir("public_html", 0o755))
			file := filepath.Join(home, "public_html", "index.php")
			require.NoError(t, os.WriteFile(file, []byte("old"), mode))
			require.NoError(t, os.Chmod(file, mode))
			alias := filepath.Join(home, "original.php")
			require.NoError(t, os.Link(file, alias))
			archive := buildArchive(t, []tarEntry{{"homedir/public_html/index.php", "new"}})
			for range 2 {
				n, err := cpanelarchive.ExtractDocroot(root, bytes.NewReader(archive), "homedir/public_html", "public_html")
				require.NoError(t, err)
				assert.Equal(t, 1, n)
				info, err := os.Stat(file)
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
				body, err := os.ReadFile(file)
				require.NoError(t, err)
				assert.Equal(t, "new", string(body))
				body, err = os.ReadFile(alias)
				require.NoError(t, err)
				assert.Equal(t, "old", string(body), "replacement must not rewrite an existing hard-link target")
			}
		})
	}
}

func TestExtractDocrootRejectsExcessivePadding(t *testing.T) {
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.Close())
	_, err := gz.Write(make([]byte, (1<<20)+1))
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	_, err = cpanelarchive.ExtractDocroot(openHome(t, t.TempDir()), bytes.NewReader(archive.Bytes()), "homedir/public_html", "public_html")
	require.ErrorContains(t, err, "padding")
}
