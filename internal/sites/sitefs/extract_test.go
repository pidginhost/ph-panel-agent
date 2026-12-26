package sitefs

import (
	"archive/tar"
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testDomain  = "example.com"
	testRelease = "3f0c2b1a-9d4e-4c1f-8a2b-5e6f7a8b9c0d"
)

var deployTime = time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC)

func releasesDir(home string) string {
	return filepath.Join(home, "sites", testDomain, "releases")
}

func extractInto(t *testing.T, home string, archive *os.File, lim Limits) (*Extracted, error) {
	t.Helper()
	root, err := os.OpenRoot(home)
	require.NoError(t, err)
	defer func() { require.NoError(t, root.Close()) }()
	return Extract(root, archive, testDomain, testRelease, lim, deployTime)
}

// tree describes what dir holds: a file by its content, "name/" for a
// folder, "-> target" for a link. It checks that every file is 0644, every
// folder 0755 and both carry the deploy time.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		rel, err := filepath.Rel(dir, p)
		require.NoError(t, err)
		rel = filepath.ToSlash(rel)
		info, err := os.Lstat(p)
		require.NoError(t, err)
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			require.NoError(t, err)
			got[rel] = "-> " + target
			return nil
		case info.IsDir():
			assert.Equal(t, fs.ModeDir|0o755, info.Mode(), "mode of %s", rel)
			if rel != "." {
				got[rel+"/"] = ""
			}
		default:
			assert.Equal(t, fs.FileMode(0o644), info.Mode(), "mode of %s", rel)
			body, err := os.ReadFile(p)
			require.NoError(t, err)
			got[rel] = string(body)
		}
		assert.True(t, info.ModTime().Equal(deployTime), "time of %s is %v", rel, info.ModTime())
		return nil
	})
	require.NoError(t, err)
	return got
}

// entries lists the names in dir, or nothing when it does not exist.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	require.NoError(t, err)
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

func TestExtract(t *testing.T) {
	// Modes must not depend on the umask the worker inherits.
	oldMask := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(oldMask) })

	cases := []struct {
		name    string
		members []entry
		tarOnly bool
		want    map[string]string
		config  string
		skipped int
		notices []string
	}{
		{
			name: "single top folder removed",
			members: []entry{
				dir("site/"),
				{name: "site/index.html", body: "<h1>home</h1>", mode: 0o600},
				{name: "site/about.html", body: "about", mode: 0o4755},
				{name: "site/assets/", typ: tar.TypeDir, mode: 0o700},
				{name: "site/assets/app.js", body: "js", mode: 0o777},
				file("__MACOSX/site/._index.html", "resource fork"),
				file(".DS_Store", "finder"),
			},
			want: map[string]string{"index.html": "<h1>home</h1>", "about.html": "about", "assets/": "", "assets/app.js": "js"},
		},
		{
			name: "top folder holding only pidgin.toml and the published folder",
			members: []entry{
				file("proj/pidgin.toml", "publish = \"dist\"\n"),
				file("proj/dist/index.html", "home"),
				file("proj/dist/css/a.css", "a{}"),
			},
			want:   map[string]string{"index.html": "home", "css/": "", "css/a.css": "a{}"},
			config: "publish = \"dist\"\n",
		},
		{
			name: "publish leaves out the rest of the archive",
			members: []entry{
				file("README.md", "readme"),
				file("src/main.ts", "ts"),
				file("pidgin.toml", "# built by vite\npublish = \"dist/\"\nspa = true\n"),
				file("dist/index.html", "home"),
				file("dist/assets/app-1a2b.js", "js"),
			},
			want:   map[string]string{"index.html": "home", "assets/": "", "assets/app-1a2b.js": "js"},
			config: "# built by vite\npublish = \"dist/\"\nspa = true\n",
		},
		{
			name: "publish names a dot folder",
			members: []entry{
				file("pidgin.toml", "publish = \".output/public\"\n"),
				file(".output/public/index.html", "home"),
				file(".output/public/.env", "SECRET=1"),
				file(".output/public/_nuxt/entry.js", "js"),
				file(".output/server/index.mjs", "server"),
			},
			want:    map[string]string{"index.html": "home", "_nuxt/": "", "_nuxt/entry.js": "js"},
			config:  "publish = \".output/public\"\n",
			skipped: 1,
		},
		{
			name: "exclude",
			members: []entry{
				file("pidgin.toml", "exclude = [\"*.map\", \"drafts\", \"/notes.txt\"]\n"),
				file("index.html", "home"),
				file("app.js", "js"),
				file("app.js.map", "map"),
				file("drafts/a.html", "a"),
				file("blog/drafts/b.html", "b"),
				file("blog/post.html", "post"),
				file("notes.txt", "notes"),
				file("blog/notes.txt", "blog notes"),
			},
			want: map[string]string{
				"index.html": "home", "app.js": "js", "blog/": "",
				"blog/post.html": "post", "blog/notes.txt": "blog notes",
			},
			config:  "exclude = [\"*.map\", \"drafts\", \"/notes.txt\"]\n",
			skipped: 4,
		},
		{
			name: "settings file stored between other files",
			members: []entry{
				file("index.html", "home"),
				file("pidgin.toml", "not_found = \"404.html\"\n"),
				file("404.html", "missing"),
			},
			want:   map[string]string{"index.html": "home", "404.html": "missing"},
			config: "not_found = \"404.html\"\n",
		},
		{
			name: "Windows separators",
			members: []entry{
				file(`site\index.html`, "home"),
				file(`site\css\a.css`, "a{}"),
			},
			want: map[string]string{"index.html": "home", "css/": "", "css/a.css": "a{}"},
		},
		{
			name: "names that differ only by ./ and doubled slashes",
			members: []entry{
				file("./index.html", "home"),
				dir("./assets/"),
				file("assets//a.js", "js"),
			},
			want: map[string]string{"index.html": "home", "assets/": "", "assets/a.js": "js"},
		},
		{
			name: "dot names, __MACOSX, .well-known and other hosts' rule files",
			members: []entry{
				file("index.html", "home"),
				file(".DS_Store", "finder"),
				file(".git/config", "git"),
				file(".env", "SECRET=1"),
				file("__MACOSX/._index.html", "resource fork"),
				file(".well-known/security.txt", "contact"),
				file("assets/.hidden", "hidden"),
				file("assets/x.js", "js"),
				file("_redirects", "/a /b"),
				file("_headers", "/*\n  X-A: b"),
				file("docs/_redirects", "a page"),
			},
			want: map[string]string{
				"index.html": "home", ".well-known/": "", ".well-known/security.txt": "contact",
				"assets/": "", "assets/x.js": "js", "docs/": "", "docs/_redirects": "a page",
			},
			skipped: 7,
			notices: []string{
				"_redirects was not published and its rules were not applied; write them as [[redirects]] in pidgin.toml.",
				"_headers was not published and its rules were not applied; write them as [[headers]] in pidgin.toml.",
			},
		},
		{
			name: "links that stay inside the version",
			members: []entry{
				file("index.html", "home"),
				file("v2/app.js", "js"),
				symlink("latest", "v2"),
				symlink("home.html", "index.html"),
				symlink("v2/up.html", "../index.html"),
			},
			want: map[string]string{
				"index.html": "home", "v2/": "", "v2/app.js": "js",
				"latest": "-> v2", "home.html": "-> index.html", "v2/up.html": "-> ../index.html",
			},
		},
		{
			name: "settings file of a folder that is left out comes first",
			members: []entry{
				file(".cache/pidgin.toml", "publish = \"nowhere\"\n"),
				file("site/pidgin.toml", "spa = true\n"),
				file("site/index.html", "home"),
			},
			want:   map[string]string{"index.html": "home"},
			config: "spa = true\n",
		},
		{
			name: "settings file under __MACOSX comes first",
			members: []entry{
				file("__MACOSX/pidgin.toml", "publish = \"nowhere\"\n"),
				file("site/index.html", "home"),
				file("site/pidgin.toml", "spa = true\n"),
			},
			want:   map[string]string{"index.html": "home"},
			config: "spa = true\n",
		},
		{
			name:    "thousands of folders with a pidgin.toml",
			members: manyTomls(2000),
			want:    manyTomlsTree(2000),
		},
		{
			name:    "git's global header",
			tarOnly: true,
			members: []entry{
				{typ: tar.TypeXGlobalHeader, body: "5d43ccaf"},
				dir("site/"),
				file("site/index.html", "home"),
			},
			want: map[string]string{"index.html": "home"},
		},
	}
	for _, tc := range cases {
		for _, f := range formats {
			if tc.tarOnly && f.name == "zip" {
				continue
			}
			t.Run(tc.name+"/"+f.name, func(t *testing.T) {
				home := t.TempDir()
				x, err := extractInto(t, home, archiveFile(t, f.build(t, tc.members...)), Limits{})
				require.NoError(t, err)

				version := filepath.Join(releasesDir(home), testRelease)
				assert.Equal(t, tc.want, tree(t, version))
				var files int
				var size uint64
				for name, body := range tc.want {
					if !strings.HasSuffix(name, "/") && !strings.HasPrefix(body, "-> ") {
						files++
						size += uint64(len(body))
					}
				}
				assert.Equal(t, &Extracted{Files: files, Bytes: size, Skipped: tc.skipped, Notices: tc.notices}, x)

				kept := []string{testRelease}
				if tc.config != "" {
					kept = append(kept, testRelease+".toml")
					raw, err := os.ReadFile(filepath.Join(releasesDir(home), testRelease+".toml"))
					require.NoError(t, err)
					assert.Equal(t, tc.config, string(raw))
				}
				assert.ElementsMatch(t, kept, entries(t, releasesDir(home)), "no .tmp- leftovers")
				for _, d := range []string{filepath.Join(home, "sites"), filepath.Join(home, "sites", testDomain), releasesDir(home)} {
					info, err := os.Stat(d)
					require.NoError(t, err)
					assert.Equal(t, fs.ModeDir|0o755, info.Mode(), d)
				}
			})
		}
	}
}

func manyTomls(n int) []entry {
	members := []entry{file("index.html", "home")}
	for i := range n {
		members = append(members, file(fmt.Sprintf("d%04d/pidgin.toml", i), "spa = true\n"))
	}
	return members
}

func manyTomlsTree(n int) map[string]string {
	want := map[string]string{"index.html": "home"}
	for i := range n {
		want[fmt.Sprintf("d%04d/", i)] = ""
		want[fmt.Sprintf("d%04d/pidgin.toml", i)] = "spa = true\n"
	}
	return want
}

func TestExtractRefuses(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("\x00", 4<<20)
	cases := []struct {
		name    string
		members []entry
		// raw, when set, is the whole archive and members is unused.
		raw     func(testing.TB) []byte
		only    string // "zip" or "tar.gz" when one format cannot express the case
		lim     Limits
		code    Code
		line    int
		message string
	}{
		{name: "parent folder", members: []entry{file("index.html", "home"), file("../evil.html", "x")}, code: CodeBadArchive, message: `"../evil.html" leads out of its folder`},
		{name: "parent folder in the middle", members: []entry{file("index.html", "home"), file("site/../../evil.html", "x")}, code: CodeBadArchive},
		{name: "long name in a message is cut", members: []entry{file("index.html", "home"), file("../"+strings.Repeat("x", 100), "x")}, code: CodeBadArchive, message: `"../` + strings.Repeat("x", 61) + `..."`},
		{name: "absolute path", members: []entry{file("index.html", "home"), file("/etc/cron.d/x", "x")}, code: CodeBadArchive, message: "absolute"},
		{name: "drive letter", members: []entry{file("index.html", "home"), file(`C:\evil.html`, "x")}, code: CodeBadArchive, message: "absolute"},
		{name: "NUL in a name", only: "zip", members: []entry{file("index.html", "home"), file("a\x00.html", "x")}, code: CodeBadArchive, message: `"a\x00.html"`},
		{name: "control character in a name", members: []entry{file("index.html", "home"), file("a\nb.html", "x")}, code: CodeBadArchive, message: `"a\nb.html"`},
		{name: "invalid UTF-8", members: []entry{file("index.html", "home"), file("caf\xe9.html", "x")}, code: CodeBadArchive, message: "UTF-8"},
		{name: "name longer than 255 bytes", members: []entry{file("index.html", "home"), file("a/"+strings.Repeat("x", 256), "x")}, code: CodeBadArchive, message: "255"},
		{name: "path longer than 1024 bytes", members: []entry{file("index.html", "home"), file(strings.Repeat("abcdefghi/", 110)+"x", "x")}, code: CodeBadArchive, message: "1,024"},
		{name: "hard link", only: "tar.gz", members: []entry{file("index.html", "home"), {name: "copy.html", typ: tar.TypeLink, link: "index.html"}}, code: CodeBadArchive, message: "hard link"},
		{name: "device", members: []entry{file("index.html", "home"), {name: "null", typ: tar.TypeChar}}, code: CodeBadArchive, message: "device"},
		{name: "pipe", members: []entry{file("index.html", "home"), {name: "fifo", typ: tar.TypeFifo}}, code: CodeBadArchive},
		{name: "duplicate path", members: []entry{file("index.html", "a"), file("index.html", "b")}, code: CodeBadArchive, message: `"index.html" is in the archive twice`},
		{name: "duplicate after ./", members: []entry{file("index.html", "a"), file("./index.html", "b")}, code: CodeBadArchive},
		{name: "duplicate after doubled slashes", members: []entry{file("index.html", "a"), file("a/b.html", "b"), file("a//b.html", "c")}, code: CodeBadArchive},
		{name: "file then folder", members: []entry{file("index.html", "a"), file("a", "b"), file("a/b", "c")}, code: CodeBadArchive, message: "both as a folder"},
		{name: "folder then file", members: []entry{file("index.html", "a"), dir("a/"), file("a", "b")}, code: CodeBadArchive, message: "both as a folder"},
		{name: "absolute link", members: []entry{file("index.html", "a"), symlink("passwd", "/etc/passwd")}, code: CodeBadArchive, message: "absolute"},
		{name: "escaping link", members: []entry{file("index.html", "a"), symlink("up", "../../secret")}, code: CodeBadArchive, message: "outside the site"},
		{name: "link escaping through another link", members: []entry{file("index.html", "a"), symlink("a/up", ".."), symlink("a/out", "up/..")}, code: CodeBadArchive, message: `"a/out" points outside the site`},
		{name: "dangling link", members: []entry{file("index.html", "a"), symlink("l", "missing.html")}, code: CodeBadArchive, message: "not part of the site"},
		{name: "link to a skipped file", members: []entry{file("index.html", "a"), file(".env", "SECRET=1"), symlink("env", ".env")}, code: CodeBadArchive, message: "not part of the site"},
		{name: "link through hundreds of folders", members: []entry{file("index.html", "a"), file("d/x", "x"), symlink("a", strings.Repeat("d/../", 150)+"index.html")}, code: CodeBadArchive, message: `"a" leads through too many folders`},
		{name: "link cycle", members: []entry{file("index.html", "a"), symlink("a", "b"), symlink("b", "a")}, code: CodeBadArchive, message: "loop"},
		{name: "write through a link of the same archive", members: []entry{file("index.html", "a"), dir("real/"), symlink("l", "real"), file("l/x.html", "x")}, code: CodeBadArchive, message: `"l" is in the archive both as a folder`},
		{name: "entry without a name", only: "tar.gz", members: []entry{file("index.html", "a"), file(".", "x")}, code: CodeBadArchive, message: "no name"},
		{name: "not an archive", raw: func(testing.TB) []byte { return []byte("<html></html>") }, code: CodeBadArchive, message: "neither a .zip nor a .tar.gz"},
		{name: "plain tar", raw: func(t testing.TB) []byte {
			return append(append(tarBlock("index.html", '0', 4), tarData("home")...), make([]byte, 1024)...)
		}, code: CodeBadArchive},
		{name: "truncated gzip", raw: func(t testing.TB) []byte {
			data := tarGzOf(t, file("index.html", "home"), file("a.html", strings.Repeat("a", 5000)))
			return data[:len(data)-20]
		}, code: CodeBadArchive, message: "damaged"},
		{name: "encrypted zip", raw: func(t testing.TB) []byte {
			return rawZip(t, func(zw *zip.Writer) {
				w, err := zw.CreateHeader(&zip.FileHeader{Name: "index.html", Method: zip.Deflate, Flags: 0x1})
				require.NoError(t, err)
				_, err = io.WriteString(w, "garbled")
				require.NoError(t, err)
			})
		}, code: CodeBadArchive, message: "encrypted"},
		{name: "zip compression method", raw: func(t testing.TB) []byte {
			return rawZip(t, func(zw *zip.Writer) { rawZipEntry(t, zw, "index.html", 12, []byte("home"), 4) })
		}, code: CodeBadArchive, message: "compression"},
		{name: "zip entries share their data", raw: overlappingZip, code: CodeBadArchive, message: "share"},
		{name: "zip header claims less than its data", raw: func(t testing.TB) []byte {
			return rawZip(t, func(zw *zip.Writer) {
				rawZipEntry(t, zw, "index.html", zip.Deflate, []byte(strings.Repeat("a", 1<<20)), 10)
			})
		}, code: CodeBadArchive, message: `damaged at "index.html"`},
		{name: "zip header claims more than the limit", raw: func(t testing.TB) []byte {
			return rawZip(t, func(zw *zip.Writer) {
				rawZipEntry(t, zw, "index.html", zip.Deflate, []byte("home"), 100<<20)
			})
		}, lim: Limits{ExtractedBytes: 1 << 20}, code: CodeLimitExceeded},
		{name: "tar header claims less than its data", raw: func(t testing.TB) []byte {
			return rawTarGz(t, tarBlock("index.html", '0', 10), tarData(strings.Repeat("a", 1000)))
		}, code: CodeBadArchive},
		{name: "tar header claims more than its data", raw: func(t testing.TB) []byte {
			return rawTarGz(t, tarBlock("index.html", '0', 100000), tarData("home"))
		}, code: CodeBadArchive},
		{name: "tar sparse file in PAX records", raw: func(t testing.TB) []byte {
			recs := paxRecord("GNU.sparse.numblocks", "1") + paxRecord("GNU.sparse.map", "0,5") + paxRecord("GNU.sparse.realsize", "1000000")
			return rawTarGz(t,
				tarBlock("PaxHeaders/s.bin", 'x', len(recs)), tarData(recs),
				tarBlock("s.bin", '0', 5), tarData("hello"),
				tarBlock("index.html", '0', 4), tarData("home"))
		}, code: CodeBadArchive, message: "sparse"},
		{name: "zip entries whose size wraps around", raw: wrappedZip, code: CodeBadArchive, message: `"a.bin"`},
		{name: "zip sizes whose sum wraps around", raw: func(t testing.TB) []byte {
			return rawZip(t, func(zw *zip.Writer) {
				rawZipEntry(t, zw, "index.html", zip.Store, []byte("home"), 4)
				rawZipEntry(t, zw, "a.bin", zip.Store, []byte("a"), 1<<63)
				rawZipEntry(t, zw, "b.bin", zip.Store, []byte("b"), 1<<63)
			})
		}, code: CodeLimitExceeded},
		{name: "two top folders with a pidgin.toml each", members: []entry{file("a/pidgin.toml", "spa = true\n"), file("a/index.html", "home"), file("b/pidgin.toml", "spa = false\n")}, code: CodeMissingIndex},
		{name: "zip bomb", members: []entry{file("index.html", "home"), file("big.bin", big)}, lim: Limits{ExtractedBytes: 1 << 20}, code: CodeLimitExceeded, message: "1 MiB"},
		{name: "50,001 entries", members: manyFiles(50_001), code: CodeLimitExceeded, message: "50,000 entries"},
		{name: "folders of a path count", members: []entry{file("index.html", "home"), file("a/b/c/x", "")}, lim: Limits{Entries: 4}, code: CodeLimitExceeded, message: "4 entries, folders included"},
		{name: "folders of skipped paths count", members: []entry{file("index.html", "home"), file(".git/a/b/x", "")}, lim: Limits{Entries: 4}, code: CodeLimitExceeded},
		{name: "deep paths", members: deepFiles(1000, maxDepth), code: CodeLimitExceeded, message: "50,000 entries"},
		{name: "path deeper than the limit", members: []entry{file("index.html", "home"), file(strings.Repeat("d/", maxDepth)+"x", "")}, code: CodeLimitExceeded, message: "more than 64 names"},
		{name: "targets of links", members: longLinks(maxLinkBytes/maxLinkTarget + 1), code: CodeLimitExceeded, message: "more than 4 MiB"},
		{name: "headers of one tar entry", raw: func(t testing.TB) []byte {
			recs := paxRecord("comment", strings.Repeat("c", 1<<20-100))
			blocks := [][]byte{tarBlock("index.html", '0', 4), tarData("home")}
			for range 3 {
				blocks = append(blocks, tarBlock("PaxHeaders/x", 'x', len(recs)), tarData(recs))
			}
			return rawTarGz(t, append(blocks, tarBlock("x", '0', 0))...)
		}, lim: Limits{Entries: 10}, code: CodeLimitExceeded, message: "besides its files"},
		{name: "name that only cleaning makes short", raw: func(t testing.TB) []byte {
			recs := paxRecord("path", "x"+strings.Repeat("/", 1<<20-100))
			return rawTarGz(t, tarBlock("index.html", '0', 4), tarData("home"),
				tarBlock("PaxHeaders/x", 'x', len(recs)), tarData(recs), tarBlock("x", '5', 0))
		}, code: CodeBadArchive, message: "1,024 bytes"},
		{name: "skipped entries count", members: []entry{file("index.html", "home"), file(".a", ""), file(".b", ""), file(".c", "")}, lim: Limits{Entries: 3}, code: CodeLimitExceeded},
		{name: "no index.html", members: []entry{file("about.html", "about")}, code: CodeMissingIndex},
		{name: "index.html below the top", members: []entry{file("a/index.html", "home"), file("b/x.html", "x")}, code: CodeMissingIndex},
		{name: "index.html is a folder", members: []entry{file("index.html/x", "x")}, code: CodeMissingIndex},
		{name: "index.html left out by exclude", members: []entry{file("pidgin.toml", "exclude = [\"index.html\"]\n"), file("index.html", "home")}, code: CodeMissingIndex, message: "exclude"},
		{name: "no index.html in the published folder", members: []entry{file("pidgin.toml", "publish = \"dist\"\n"), file("index.html", "home"), file("dist/about.html", "about")}, code: CodeMissingIndex, message: `"dist"`},
		{name: "bad settings", members: []entry{file("pidgin.toml", "# settings\nspa = \"yes\"\n"), file("index.html", "home")}, code: CodeConfigInvalid, line: 2},
		{name: "publish folder absent", members: []entry{file("pidgin.toml", "\npublish = \"dist\"\n"), file("index.html", "home")}, code: CodeConfigInvalid, line: 2, message: `publish names "dist"`},
		{name: "publish names a file", members: []entry{file("pidgin.toml", "publish = \"dist\"\n"), file("dist", "x"), file("index.html", "home")}, code: CodeConfigInvalid, line: 1},
		{name: "not_found page absent", members: []entry{file("pidgin.toml", "spa = true\nnot_found = \"404.html\"\n"), file("index.html", "home")}, code: CodeConfigInvalid, line: 2, message: `not_found names "404.html"`},
		{name: "not_found page left out", members: []entry{file("pidgin.toml", "not_found = \"404.html\"\nexclude = [\"404*\"]\n"), file("index.html", "home"), file("404.html", "x")}, code: CodeConfigInvalid, line: 1},
		{name: "second pidgin.toml in the published folder", members: []entry{file("pidgin.toml", "publish = \"dist\"\n"), file("dist/pidgin.toml", "spa = true\n"), file("dist/index.html", "home")}, code: CodeConfigInvalid, line: 1, message: "its own pidgin.toml"},
		{name: "pidgin.toml over 64 KiB", members: []entry{file("pidgin.toml", "#"+strings.Repeat("x", 64<<10)), file("index.html", "home")}, code: CodeConfigInvalid, line: 1, message: "64 KiB"},
		{name: "pidgin.toml is a folder", members: []entry{file("pidgin.toml/x", "x"), file("index.html", "home")}, code: CodeConfigInvalid, message: "pidgin.toml must be a file"},
	}
	for _, tc := range cases {
		for _, f := range formats {
			if tc.only != "" && tc.only != f.name || tc.raw != nil && f.name == "tar.gz" {
				continue
			}
			name := tc.name + "/" + f.name
			if tc.raw != nil {
				name = tc.name
			}
			t.Run(name, func(t *testing.T) {
				var data []byte
				if tc.raw != nil {
					data = tc.raw(t)
				} else {
					data = f.build(t, tc.members...)
				}
				home := t.TempDir()
				x, err := extractInto(t, home, archiveFile(t, data), tc.lim)
				require.Error(t, err)
				assert.Nil(t, x)
				var e *Error
				require.ErrorAs(t, err, &e, "a customer mistake, not a failure: %v", err)
				assert.Equal(t, tc.code, e.Code, e.Message)
				assert.Equal(t, tc.line, e.Line, e.Message)
				assert.Contains(t, e.Message, tc.message)
				assert.Empty(t, entries(t, home), "a refused archive leaves nothing in the home")
			})
		}
	}
}

// deepFiles returns index.html and n empty files, each depth names deep in
// folders of its own.
func deepFiles(n, depth int) []entry {
	members := []entry{file("index.html", "home")}
	for i := range n {
		members = append(members, file(fmt.Sprintf("%05d/", i)+strings.Repeat("a/", depth-2)+"x", ""))
	}
	return members
}

// longLinks returns index.html and n links with the longest target.
func longLinks(n int) []entry {
	members := []entry{file("index.html", "home")}
	for i := range n {
		members = append(members, symlink(fmt.Sprintf("l%05d", i), strings.Repeat("./", (maxLinkTarget-10)/2)+"index.html"))
	}
	return members
}

// At the limits nothing is refused: a folder counts once, whether or not
// the archive has an entry for it and wherever that entry is.
func TestExtractAtTheLimits(t *testing.T) {
	deepest := strings.Repeat("d/", maxDepth-1) + "x"
	for _, tc := range []struct {
		name    string
		members []entry
		lim     Limits
	}{
		{"folders of paths", []entry{file("index.html", "home"), file("a/b/x", ""), file("a/b/y", "")}, Limits{Entries: 5}},
		{"entries of folders after their files", []entry{file("index.html", "home"), file("a/b/x", ""), dir("a/b/"), dir("a/"), dir("./")}, Limits{Entries: 5}},
		{"deepest path", []entry{file("index.html", "home"), file(deepest, "")}, Limits{}},
	} {
		for _, f := range formats {
			t.Run(tc.name+"/"+f.name, func(t *testing.T) {
				_, err := extractInto(t, t.TempDir(), archiveFile(t, f.build(t, tc.members...)), tc.lim)
				require.NoError(t, err)
			})
		}
	}
}

// A refusal found only while writing removes what this call wrote, and
// nothing else.
func TestExtractRefusalKeepsOtherVersions(t *testing.T) {
	const other = "9a41aaaa-0000-4000-8000-000000000000"
	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			home := t.TempDir()
			root, err := os.OpenRoot(home)
			require.NoError(t, err)
			defer func() { require.NoError(t, root.Close()) }()
			_, err = Extract(root, archiveFile(t, f.build(t, file("pidgin.toml", "spa = true\n"), file("index.html", "old"))), testDomain, other, Limits{}, deployTime)
			require.NoError(t, err)

			_, err = Extract(root, archiveFile(t, f.build(t, file("index.html", "new"), symlink("l", "missing"))), testDomain, testRelease, Limits{}, deployTime)
			var e *Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, CodeBadArchive, e.Code)
			assert.ElementsMatch(t, []string{other, other + ".toml"}, entries(t, releasesDir(home)))
		})
	}
}

func TestExtractWithoutSpaceIsRepeatable(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EDQUOT, syscall.ENOSPC} {
		for _, f := range formats {
			t.Run(errno.Error()+"/"+f.name, func(t *testing.T) {
				archive := archiveFile(t, f.build(t, file("pidgin.toml", "spa = true\n"), file("index.html", "home"), file("a.html", "a")))
				home := t.TempDir()
				copies := 0
				copyBody = func(dst io.Writer, src io.Reader) (int64, error) {
					copies++
					if copies == 2 {
						return 0, &fs.PathError{Op: "write", Path: "a.html", Err: errno}
					}
					return io.Copy(dst, src)
				}
				t.Cleanup(func() { copyBody = io.Copy })

				_, err := extractInto(t, home, archive, Limits{})
				if errno == syscall.EDQUOT {
					requireCode(t, err, CodeQuotaExceeded)
				} else {
					requireFailure(t, err)
					require.ErrorIs(t, err, syscall.ENOSPC)
				}
				assert.Empty(t, entries(t, home))

				copyBody = io.Copy
				x, err := extractInto(t, home, archive, Limits{})
				require.NoError(t, err, "the same open archive extracts again")
				assert.Equal(t, 2, x.Files)
				assert.Equal(t, map[string]string{"index.html": "home", "a.html": "a"}, tree(t, filepath.Join(releasesDir(home), testRelease)))
			})
		}
	}
}

// A deploy that does not fit must not fill the disk first: every account
// of the node writes to it.
func TestRunExtractOnAFullNode(t *testing.T) {
	const kept = "0b9e2f64-1d3c-4f5a-8b7c-6d5e4f3a2b1c"
	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			// Three files of one block each, two of them with their folder.
			archive := archiveFile(t, f.build(t, file("pidgin.toml", "spa = true\n"), file("index.html", "home"), file("a/b.html", "b"), file(".env", strings.Repeat("x", 1<<20))))
			home := t.TempDir()
			_, err := extractInto(t, home, archiveFile(t, f.build(t, file("index.html", "old"))), Limits{})
			require.NoError(t, err)
			require.NoError(t, os.Rename(filepath.Join(releasesDir(home), testRelease), filepath.Join(releasesDir(home), kept)))
			root, err := os.OpenRoot(home)
			require.NoError(t, err)
			defer root.Close() //nolint:errcheck // read-only
			copied := false
			copyBody = func(dst io.Writer, src io.Reader) (int64, error) {
				copied = true
				return io.Copy(dst, src)
			}
			t.Cleanup(func() { copyBody = io.Copy })
			run := func(spare uint64) *Response {
				resp, err := Run(root, Request{Op: OpExtract, Domain: testDomain, ReleaseID: testRelease, Spare: &spare}, archive, deployTime)
				require.NoError(t, err)
				return resp
			}

			const need = 4 * 4096
			for _, spare := range []uint64{0, 1, need - 1} {
				assert.Equal(t, &Response{NodeFull: true}, run(spare), spare)
			}
			assert.False(t, copied, "nothing is written")
			assert.Equal(t, []string{kept}, entries(t, releasesDir(home)), "nor removed")

			assert.True(t, run(need).Done)
			assert.Equal(t, "home", tree(t, filepath.Join(releasesDir(home), testRelease))["index.html"])
			assert.True(t, run(0).Done, "a version that is there needs no room")
		})
	}
}

func TestExtractExistingVersion(t *testing.T) {
	home := t.TempDir()
	first, err := extractInto(t, home, archiveFile(t, zipOf(t, file("index.html", "home"), file("a/b.html", "bb"), file(".env", "x"))), Limits{})
	require.NoError(t, err)
	before := tree(t, filepath.Join(releasesDir(home), testRelease))

	again, err := extractInto(t, home, archiveFile(t, []byte("not even an archive")), Limits{})
	require.NoError(t, err)
	assert.Equal(t, &Extracted{Files: first.Files, Bytes: first.Bytes}, again)
	assert.Equal(t, before, tree(t, filepath.Join(releasesDir(home), testRelease)))
	assert.Equal(t, []string{testRelease}, entries(t, releasesDir(home)))
}

func TestExtractRemovesLeftovers(t *testing.T) {
	home := t.TempDir()
	releases := releasesDir(home)
	require.NoError(t, os.MkdirAll(filepath.Join(releases, ".tmp-"+testRelease, "half"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(releases, ".tmp-"+testRelease, "half", "x.html"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(releases, ".tmp-"+testRelease+".toml"), []byte("spa = true"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(releases, testRelease+".toml"), []byte("spa = true"), 0o644))

	_, err := extractInto(t, home, archiveFile(t, tarGzOf(t, file("index.html", "home"))), Limits{})
	require.NoError(t, err)
	assert.Equal(t, []string{testRelease}, entries(t, releases))
	assert.Equal(t, map[string]string{"index.html": "home"}, tree(t, filepath.Join(releases, testRelease)))
}

func TestExtractRefusesPathConflicts(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, home string)
	}{
		{"sites is a file", func(t *testing.T, home string) {
			require.NoError(t, os.WriteFile(filepath.Join(home, "sites"), nil, 0o644))
		}},
		{"site folder is a link", func(t *testing.T, home string) {
			require.NoError(t, os.MkdirAll(filepath.Join(home, "elsewhere"), 0o755))
			require.NoError(t, os.MkdirAll(filepath.Join(home, "sites"), 0o755))
			require.NoError(t, os.Symlink("../elsewhere", filepath.Join(home, "sites", testDomain)))
		}},
		{"version is a file", func(t *testing.T, home string) {
			require.NoError(t, os.MkdirAll(releasesDir(home), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(releasesDir(home), testRelease), nil, 0o644))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			tc.setup(t, home)
			before := entries(t, home)
			_, err := extractInto(t, home, archiveFile(t, zipOf(t, file("index.html", "home"))), Limits{})
			var e *Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, CodePathConflict, e.Code)
			assert.Equal(t, before, entries(t, home))
			assert.Empty(t, entries(t, filepath.Join(home, "elsewhere")))
		})
	}
}

// The first deploys of several domains of one account run side by side, so
// another worker can make the folder they share at any moment.
func TestExtractSitesOfOneHomeAtOnce(t *testing.T) {
	data := zipOf(t, file("index.html", "home"))
	for range 25 {
		home := t.TempDir()
		root, err := os.OpenRoot(home)
		require.NoError(t, err)
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 8)
		for i := range errs {
			archive := archiveFile(t, data)
			wg.Go(func() {
				<-start
				_, errs[i] = Extract(root, archive, fmt.Sprintf("site%d.example", i), testRelease, Limits{}, deployTime)
			})
		}
		close(start)
		wg.Wait()
		require.NoError(t, errors.Join(errs...))
		assert.Len(t, entries(t, filepath.Join(home, "sites")), len(errs))
		require.NoError(t, root.Close())
	}
}

func TestExtractRefusesBadArguments(t *testing.T) {
	archive := archiveFile(t, zipOf(t, file("index.html", "home")))
	for _, tc := range []struct{ domain, release string }{
		{"../x", testRelease},
		{"", testRelease},
		{"example.com.", testRelease},
		{"sites/example.com", testRelease},
		{testDomain, "../x"},
		{testDomain, strings.ToUpper(testRelease)},
		{testDomain, ""},
	} {
		home := t.TempDir()
		root, err := os.OpenRoot(home)
		require.NoError(t, err)
		_, err = Extract(root, archive, tc.domain, tc.release, Limits{}, deployTime)
		require.Error(t, err, "%q %q", tc.domain, tc.release)
		var e *Error
		assert.False(t, errors.As(err, &e), "a bad request is not the customer's mistake")
		assert.Empty(t, entries(t, home))
		require.NoError(t, root.Close())
	}
}

func TestExtractBoundsTheZipFileList(t *testing.T) {
	// Each entry is small, but its comment, which only the list of files
	// holds, makes that list larger than the reader is allowed to load.
	data := rawZip(t, func(zw *zip.Writer) {
		for i := range 300 {
			w, err := zw.CreateHeader(&zip.FileHeader{Name: strings.Repeat("d", 10) + string(rune('a'+i%26)) + "/" + string(rune('a'+i/26)), Comment: strings.Repeat("c", 60000)})
			require.NoError(t, err)
			_, err = io.WriteString(w, "x")
			require.NoError(t, err)
		}
	})
	home := t.TempDir()
	_, err := extractInto(t, home, archiveFile(t, data), Limits{})
	var e *Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, CodeLimitExceeded, e.Code)
	assert.Contains(t, e.Message, "16 MiB")
	assert.Empty(t, entries(t, home))
}
