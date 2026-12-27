package files

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

const (
	siteTestDomain  = "example.com"
	siteTestRelease = "3f0c2b1a-9d4e-4c1f-8a2b-5e6f7a8b9c0d"
)

// siteWorker copies the test binary where a dropped worker can run it, as
// TestWorkerClientExtractCpanelDocroot does, and returns it with a folder
// for homes.
func siteWorker(t *testing.T) (*WorkerClient, string) {
	t.Helper()
	t.Setenv("PHPANEL_FILE_WORKER_TEST", "1")
	base, err := os.MkdirTemp("", "phpanel-site-worker-*")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(base)) })
	require.NoError(t, os.Chmod(base, 0o755))
	executable, err := os.Executable()
	require.NoError(t, err)
	body, err := os.ReadFile(executable)
	require.NoError(t, err)
	worker := &WorkerClient{executable: filepath.Join(base, "worker")}
	require.NoError(t, os.WriteFile(worker.executable, body, 0o755))
	return worker, base
}

// siteTenant makes an empty home owned by the tenant the worker runs as.
func siteTenant(t *testing.T, base, name string) *TenantInfo {
	t.Helper()
	home := filepath.Join(base, name)
	require.NoError(t, os.Mkdir(home, 0o755))
	tenant := &TenantInfo{HomeDir: home, UID: os.Geteuid(), GID: os.Getegid()}
	if os.Geteuid() == 0 {
		tenant.UID, tenant.GID = 65534, 65534
		require.NoError(t, os.Chown(home, tenant.UID, tenant.GID))
	}
	return tenant
}

type siteFile struct{ name, body, link string }

// siteZip writes a zip of files; a file with link set is a symbolic link.
func siteZip(t *testing.T, files ...siteFile) *os.File {
	t.Helper()
	return siteArchive(t, func(zw *zip.Writer) {
		for _, f := range files {
			h := &zip.FileHeader{Name: f.name, Method: zip.Deflate}
			body := f.body
			if f.link != "" {
				h.SetMode(fs.ModeSymlink | 0o777)
				body = f.link
			}
			w, err := zw.CreateHeader(h)
			require.NoError(t, err)
			_, err = io.WriteString(w, body)
			require.NoError(t, err)
		}
	})
}

// siteArchive stores the zip add writes in a file and opens it read-only,
// as the agent opens a staged upload.
func siteArchive(t *testing.T, add func(*zip.Writer)) *os.File {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add(zw)
	require.NoError(t, zw.Close())
	p := filepath.Join(t.TempDir(), "upload")
	require.NoError(t, os.WriteFile(p, buf.Bytes(), 0o600))
	f, err := os.Open(p)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func extractRequest() sitefs.Request {
	return sitefs.Request{Op: sitefs.OpExtract, Domain: siteTestDomain, ReleaseID: siteTestRelease}
}

func siteReleases(tenant *TenantInfo) string {
	return filepath.Join(tenant.HomeDir, "sites", siteTestDomain, "releases")
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

func TestWorkerClientSiteExtract(t *testing.T) {
	worker, base := siteWorker(t)
	tenant := siteTenant(t, base, "home")
	archive := siteZip(t,
		siteFile{name: "site/index.html", body: "<h1>home</h1>"},
		siteFile{name: "site/pidgin.toml", body: "spa = true\n"},
		siteFile{name: "site/.env", body: "SECRET=1"},
		siteFile{name: "site/latest.html", link: "index.html"},
	)

	resp, err := worker.Site(t.Context(), tenant, extractRequest(), archive)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
	assert.Equal(t, &sitefs.Extracted{Files: 1, Bytes: 13, Skipped: 1}, resp.Extracted)

	version := filepath.Join(siteReleases(tenant), siteTestRelease)
	body, err := os.ReadFile(filepath.Join(version, "index.html"))
	require.NoError(t, err)
	assert.Equal(t, "<h1>home</h1>", string(body))
	config, err := os.ReadFile(filepath.Join(siteReleases(tenant), siteTestRelease+".toml"))
	require.NoError(t, err)
	assert.Equal(t, "spa = true\n", string(config))
	target, err := os.Readlink(filepath.Join(version, "latest.html"))
	require.NoError(t, err)
	assert.Equal(t, "index.html", target)
	for _, p := range []string{filepath.Join(tenant.HomeDir, "sites"), version, filepath.Join(version, "index.html")} {
		info, err := os.Lstat(p)
		require.NoError(t, err)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, tenant.UID, int(st.Uid), "%s is written as the tenant", p)
	}

	// The release id makes a repeated call return the same counts.
	again, err := worker.Site(t.Context(), tenant, extractRequest(), siteZip(t, siteFile{name: "other.html"}))
	require.NoError(t, err)
	assert.Equal(t, &sitefs.Extracted{Files: 1, Bytes: 13}, again.Extracted)
}

// Hostile archives reach the real worker as the tenant and come back as
// customer mistakes with exit status 0, leaving nothing in the home.
func TestWorkerClientSiteRefusesHostileArchives(t *testing.T) {
	worker, base := siteWorker(t)
	many := func(t *testing.T) *os.File {
		files := []siteFile{{name: "index.html", body: "home"}}
		for i := 1; i <= sitefs.MaxEntries; i++ {
			files = append(files, siteFile{name: fmt.Sprintf("f/%05d", i)})
		}
		return siteZip(t, files...)
	}
	lying := func(t *testing.T) *os.File {
		return siteArchive(t, func(zw *zip.Writer) {
			body := []byte(strings.Repeat("a", 1<<20))
			var comp bytes.Buffer
			fw, err := flate.NewWriter(&comp, flate.BestCompression)
			require.NoError(t, err)
			_, err = fw.Write(body)
			require.NoError(t, err)
			require.NoError(t, fw.Close())
			w, err := zw.CreateRaw(&zip.FileHeader{
				Name: "index.html", Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(body),
				CompressedSize64: uint64(comp.Len()), UncompressedSize64: 10,
			})
			require.NoError(t, err)
			_, err = w.Write(comp.Bytes())
			require.NoError(t, err)
		})
	}
	for _, tc := range []struct {
		name    string
		archive func(*testing.T) *os.File
		limits  sitefs.Limits
		code    sitefs.Code
	}{
		{"traversal", func(t *testing.T) *os.File {
			return siteZip(t, siteFile{name: "index.html", body: "home"}, siteFile{name: "../../escape.html", body: "x"})
		}, sitefs.Limits{}, sitefs.CodeBadArchive},
		{"link escape", func(t *testing.T) *os.File {
			return siteZip(t, siteFile{name: "index.html", body: "home"}, siteFile{name: "a/up", link: ".."}, siteFile{name: "a/out", link: "up/.."})
		}, sitefs.Limits{}, sitefs.CodeBadArchive},
		{"zip bomb", func(t *testing.T) *os.File {
			return siteZip(t, siteFile{name: "index.html", body: "home"}, siteFile{name: "big.bin", body: strings.Repeat("\x00", 4<<20)})
		}, sitefs.Limits{ExtractedBytes: 1 << 20}, sitefs.CodeLimitExceeded},
		{"50,001 entries", many, sitefs.Limits{}, sitefs.CodeLimitExceeded},
		{"lying header", lying, sitefs.Limits{}, sitefs.CodeBadArchive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenant := siteTenant(t, base, strings.ReplaceAll(tc.name, " ", "-"))
			req := extractRequest()
			req.Limits = tc.limits
			resp, err := worker.Site(t.Context(), tenant, req, tc.archive(t))
			require.NoError(t, err)
			require.NotNil(t, resp.Error)
			assert.Equal(t, tc.code, resp.Error.Code, resp.Error.Message)
			assert.Nil(t, resp.Extracted)
			assert.Empty(t, dirNames(t, tenant.HomeDir))
			assert.NoFileExists(t, filepath.Join(base, "escape.html"))
		})
	}
}

// The worker runs outside the account's cgroup, so what a small archive
// makes it load comes from the memory of every account on the node.
func TestWorkerClientSiteMemoryForSmallArchives(t *testing.T) {
	worker, base := siteWorker(t)
	peaks := filepath.Join(base, "peaks")
	require.NoError(t, os.Mkdir(peaks, 0o755))
	require.NoError(t, os.Chmod(peaks, 0o777))

	tarGz := func(t *testing.T, n int, header func(i int) *tar.Header) *os.File {
		t.Helper()
		p := filepath.Join(t.TempDir(), "upload")
		out, err := os.Create(p)
		require.NoError(t, err)
		gz := gzip.NewWriter(out)
		tw := tar.NewWriter(gz)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: "index.html", Mode: 0o644, Typeflag: tar.TypeReg}))
		for i := range n {
			require.NoError(t, tw.WriteHeader(header(i)))
		}
		require.NoError(t, tw.Close())
		require.NoError(t, gz.Close())
		require.NoError(t, out.Close())
		f, err := os.Open(p)
		require.NoError(t, err)
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	for _, tc := range []struct {
		name    string
		archive func(*testing.T) *os.File
	}{
		{"49,000 files in folders of their own, 500 deep", func(t *testing.T) *os.File {
			return tarGz(t, 49_000, func(i int) *tar.Header {
				return &tar.Header{Name: fmt.Sprintf("%05d/", i) + strings.Repeat("a/", 499) + "f", Mode: 0o644, Typeflag: tar.TypeReg}
			})
		}},
		{"49,000 files in folders of their own, 60 deep", func(t *testing.T) *os.File {
			return tarGz(t, 49_000, func(i int) *tar.Header {
				return &tar.Header{Name: fmt.Sprintf("%05d/", i) + strings.Repeat("a/", 58) + "f", Mode: 0o644, Typeflag: tar.TypeReg}
			})
		}},
		{"20,000 links of 4,094 bytes", func(t *testing.T) *os.File {
			return tarGz(t, 20_000, func(i int) *tar.Header {
				return &tar.Header{Name: fmt.Sprintf("l%05d", i), Linkname: strings.Repeat("./", 2042) + "index.html", Mode: 0o777, Typeflag: tar.TypeSymlink}
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := tc.archive(t)
			info, err := archive.Stat()
			require.NoError(t, err)
			require.Less(t, info.Size(), int64(3<<20), "the archive is small")
			peakFile := filepath.Join(peaks, strconv.FormatInt(time.Now().UnixNano(), 10))
			t.Setenv("PHPANEL_FILE_WORKER_PEAK_FILE", peakFile)
			tenant := siteTenant(t, base, "home-"+filepath.Base(peakFile))

			start := time.Now()
			resp, err := worker.Site(t.Context(), tenant, extractRequest(), archive)
			require.NoError(t, err)
			elapsed := time.Since(start)
			raw, err := os.ReadFile(peakFile)
			require.NoError(t, err)
			peak, err := strconv.ParseUint(string(raw), 10, 64)
			require.NoError(t, err)
			t.Logf("an archive of %d bytes: peak %d MiB in %s", info.Size(), peak>>20, elapsed.Round(time.Millisecond))
			// The race detector multiplies what the worker uses.
			assert.Less(t, peak, uint64(400<<20), "peak memory of the worker")
			require.NotNil(t, resp.Error)
			assert.Equal(t, sitefs.CodeLimitExceeded, resp.Error.Code, resp.Error.Message)
			assert.Empty(t, dirNames(t, tenant.HomeDir))
		})
	}
}

func TestWorkerClientSiteFailures(t *testing.T) {
	worker, base := siteWorker(t)
	tenant := siteTenant(t, base, "home")

	_, err := worker.Site(t.Context(), tenant, sitefs.Request{Op: "format-disk", Domain: siteTestDomain}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown site operation "format-disk"`)
	assert.Contains(t, err.Error(), "worker diagnostic")

	_, err = worker.Site(t.Context(), tenant, extractRequest(), nil)
	require.Error(t, err, "extract without an archive is a failure")
	assert.Contains(t, err.Error(), "needs the archive")

	req := extractRequest()
	req.ReleaseID = "../../escape"
	_, err = worker.Site(t.Context(), tenant, req, siteZip(t, siteFile{name: "index.html", body: "home"}))
	require.Error(t, err, "a bad release id is a failure, not a customer mistake")
	assert.Empty(t, dirNames(t, tenant.HomeDir))
}

func TestWorkerClientSiteCancelledMidExtractRetries(t *testing.T) {
	worker, base := siteWorker(t)
	tenant := siteTenant(t, base, "home")
	files := []siteFile{{name: "index.html", body: "home"}}
	for i := range 20_000 {
		files = append(files, siteFile{name: fmt.Sprintf("assets/%05d.js", i), body: strings.Repeat("x", 512)})
	}
	archive := siteZip(t, files...)
	tmp := filepath.Join(siteReleases(tenant), ".tmp-"+siteTestRelease)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := worker.Site(ctx, tenant, extractRequest(), archive)
		done <- err
	}()
	deadline := time.Now().Add(time.Minute)
	for len(dirNames(t, filepath.Join(tmp, "assets"))) == 0 {
		require.True(t, time.Now().Before(deadline), "the worker never started writing")
		time.Sleep(time.Millisecond)
	}
	cancel()
	err := <-done
	require.ErrorIs(t, err, context.Canceled)
	assert.DirExists(t, tmp, "a killed worker leaves its temporary version")
	assert.NotContains(t, dirNames(t, siteReleases(tenant)), siteTestRelease)

	resp, err := worker.Site(t.Context(), tenant, extractRequest(), archive)
	require.NoError(t, err)
	require.Nil(t, resp.Error)
	assert.Equal(t, 20_001, resp.Extracted.Files)
	assert.Equal(t, []string{siteTestRelease}, dirNames(t, siteReleases(tenant)), "the retry removed the leftover")
}

// The worker runs as the tenant, so what it answers is checked like any
// other input from the tenant.
func TestWorkerClientSiteChecksTheWorkersAnswer(t *testing.T) {
	worker, base := siteWorker(t)
	tenant := siteTenant(t, base, "home")
	archive := siteZip(t, siteFile{name: "index.html", body: "home"})
	reply := filepath.Join(base, "reply")
	t.Setenv("PHPANEL_FILE_WORKER_REPLY_FILE", reply)
	other := "9a41aaaa-0000-4000-8000-000000000000"
	release := func(id string, extra string) string {
		return `{"id":"` + id + `","created_at":"2026-12-15T10:30:00Z","files":1,"bytes":4` + extra + `}`
	}
	extracted := `{"done":true,"extracted":{"files":1,"bytes":4}}`
	inspect := sitefs.Request{Op: sitefs.OpInspect, Domain: siteTestDomain}
	inspectOne := sitefs.Request{Op: sitefs.OpInspect, Domain: siteTestDomain, ReleaseID: siteTestRelease}
	activate := sitefs.Request{Op: sitefs.OpActivate, Domain: siteTestDomain, ReleaseID: siteTestRelease}
	list := sitefs.Request{Op: sitefs.OpList, Domain: siteTestDomain}
	prune := sitefs.Request{Op: sitefs.OpPrune, Domain: siteTestDomain}
	remove := sitefs.Request{Op: sitefs.OpRemove, Domain: siteTestDomain}
	for _, tc := range []struct {
		name string
		req  sitefs.Request
		body string
		// failure is part of the error; empty when the answer is accepted.
		failure string
	}{
		{"result", extractRequest(), extracted, ""},
		{"customer mistake", extractRequest(), `{"error":{"code":"config_invalid","message":"spa must be true or false.","line":2}}`, ""},
		{"result with a long settings file", extractRequest(), extracted + strings.Repeat(" ", 1<<20), ""},
		{"answer too long", extractRequest(), extracted + strings.Repeat(" ", maxSiteResponseBytes), "more than 4 MiB"},
		{"no result", extractRequest(), `{}`, "neither"},
		{"result but not done", extractRequest(), `{"extracted":{"files":1,"bytes":4}}`, "neither"},
		{"done without the extracted version", extractRequest(), `{"done":true}`, "extracted"},
		{"not JSON", extractRequest(), `garbage`, "decode"},
		{"mistake and result", extractRequest(), `{"error":{"code":"bad_archive","message":"x"},"extracted":{"files":1}}`, "both"},
		{"mistake and done", remove, `{"error":{"code":"bad_archive","message":"x"},"done":true}`, "both"},
		{"node full", extractRequest(), `{"node_full":true}`, ""},
		{"node full and done", remove, `{"node_full":true,"done":true}`, "both"},
		{"node full and mistake", extractRequest(), `{"node_full":true,"error":{"code":"bad_archive","message":"x"}}`, "both"},
		{"unknown code", extractRequest(), `{"error":{"code":"made_up","message":"x"}}`, `"made_up"`},
		{"incomplete revision", activate, `{"error":{"code":"revision_incomplete","message":"x","paths":["a.css","d/b.css"],"count":2}}`, ""},
		{"incomplete revision without paths", activate, `{"error":{"code":"revision_incomplete","message":"x"}}`, ""},
		{"incomplete revision with only a count", activate, `{"error":{"code":"revision_incomplete","message":"x","count":3}}`, "0 paths"},
		{"incomplete revision with a bad path", activate, `{"error":{"code":"revision_incomplete","message":"x","paths":["../x"],"count":1}}`, `"../x"`},
		{"incomplete revision with a bad count", activate, `{"error":{"code":"revision_incomplete","message":"x","paths":["a"],"count":50001}}`, "50001"},
		{"paths with another code", activate, `{"error":{"code":"release_missing","message":"x","paths":["a"],"count":1}}`, "release_missing"},
		{"negative line", extractRequest(), `{"error":{"code":"config_invalid","message":"x","line":-1}}`, "line"},
		{"empty message", extractRequest(), `{"error":{"code":"bad_archive","message":""}}`, "message"},

		{"no live version", inspect, `{"done":true}`, ""},
		{"live version", inspect, `{"done":true,"release":` + release(siteTestRelease, `,"html_files":1,"live":true,"config":"c3BhID0gdHJ1ZQo="`) + `}`, ""},
		{"inspect answer lost", inspect, `{}`, "neither"},
		{"live version that is not live", inspect, `{"done":true,"release":` + release(siteTestRelease, "") + `}`, "not live"},
		{"version asked for", inspectOne, `{"done":true,"release":` + release(siteTestRelease, "") + `}`, ""},
		{"version not answered", inspectOne, `{"done":true}`, "no version"},
		{"another version", inspectOne, `{"done":true,"release":` + release(other, "") + `}`, other},
		{"version with a bad id", inspect, `{"done":true,"release":` + release("../../etc", `,"live":true`) + `}`, "../../etc"},
		{"too many files", inspectOne, `{"done":true,"release":{"id":"` + siteTestRelease + `","files":50001}}`, "50001"},
		{"html count past its bound", inspectOne, `{"done":true,"release":` + release(siteTestRelease, `,"html_files":3`) + `}`, "HTML"},

		{"links before", activate, `{"done":true,"links":{"current":"` + other + `"}}`, ""},
		{"first activation", activate, `{"done":true,"links":{}}`, ""},
		{"activation without links", activate, `{"done":true}`, "links"},
		{"link with a bad id", activate, `{"done":true,"links":{"previous":"releases"}}`, `"releases"`},
		{"assets before", activate, `{"done":true,"links":{"current":"` + other + `","previous_assets":"` + other + `"}}`, ""},
		{"assets with a bad id", activate, `{"done":true,"links":{"previous_assets":"assets"}}`, `"assets"`},

		{"no versions", list, `{"done":true}`, ""},
		{"versions", list, `{"done":true,"releases":[` + release(siteTestRelease, `,"live":true`) + `,` + release(other, "") + `]}`, ""},
		{"list answer lost", list, `{}`, "neither"},
		{"version twice", list, `{"done":true,"releases":[` + release(other, "") + `,` + release(other, "") + `]}`, "twice"},
		{"listed version with a bad id", list, `{"done":true,"releases":[` + release("x", "") + `]}`, `"x"`},

		{"nothing pruned", prune, `{"done":true}`, ""},
		{"pruned in part", prune, `{"done":true,"removed":["` + other + `"],"unfinished":"remove version x: permission denied"}`, ""},
		{"unfinished without done", prune, `{"removed":["` + other + `"],"unfinished":"x"}`, "neither"},
		{"unfinished too long", prune, `{"done":true,"unfinished":"` + strings.Repeat("x", sitefs.MaxUnfinishedBytes+1) + `"}`, "unfinished"},
		{"mistake and unfinished", prune, `{"error":{"code":"path_conflict","message":"x"},"unfinished":"x"}`, "both"},
		{"unfinished remove", remove, `{"done":true,"unfinished":"x"}`, "unfinished"},
		{"pruned", prune, `{"done":true,"removed":["` + other + `"]}`, ""},
		{"pruned a bad id", prune, `{"done":true,"removed":["../x"]}`, `"../x"`},

		{"removed", remove, `{"done":true}`, ""},
		{"remove answer lost", remove, `{}`, "neither"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(reply, []byte(tc.body), 0o644))
			var in *os.File
			if tc.req.Op == sitefs.OpExtract {
				in = archive
			}
			resp, err := worker.Site(t.Context(), tenant, tc.req, in)
			if tc.failure == "" {
				require.NoError(t, err)
				require.NotNil(t, resp)
				assert.True(t, resp.Error != nil || resp.Done || resp.NodeFull)
				return
			}
			require.Error(t, err)
			assert.Nil(t, resp)
			assert.Contains(t, err.Error(), tc.failure)
		})
	}
}

func TestWorkerClientSiteChecksNamesBeforeStarting(t *testing.T) {
	worker, base := siteWorker(t)
	tenant := siteTenant(t, base, "home")
	archive := siteZip(t, siteFile{name: "index.html", body: "home"})
	pids := filepath.Join(base, "pids")
	require.NoError(t, os.Mkdir(pids, 0o755))
	require.NoError(t, os.Chmod(pids, 0o777))
	pidFile := filepath.Join(pids, "worker.pid")
	t.Setenv("PHPANEL_FILE_WORKER_PIDFILE", pidFile)

	bad := []sitefs.Request{
		{Op: sitefs.OpExtract, Domain: siteTestDomain, ReleaseID: "../../x"},
		{Op: sitefs.OpExtract, Domain: siteTestDomain, ReleaseID: strings.ToUpper(siteTestRelease)},
		{Op: sitefs.OpExtract, Domain: siteTestDomain},
		{Op: sitefs.OpInspect, Domain: siteTestDomain, ReleaseID: "../../x"},
		{Op: sitefs.OpActivate, Domain: siteTestDomain},
		{Op: sitefs.OpActivate, Domain: siteTestDomain, ReleaseID: "../../x"},
		{Op: sitefs.OpDeleteRelease, Domain: siteTestDomain},
		{Op: sitefs.OpDeleteRelease, Domain: siteTestDomain, ReleaseID: "releases"},
		{Op: sitefs.OpSetLinks, Domain: siteTestDomain},
		{Op: sitefs.OpSetLinks, Domain: siteTestDomain, Links: &sitefs.Links{Current: "../../x"}},
		{Op: sitefs.OpSetLinks, Domain: siteTestDomain, Links: &sitefs.Links{Previous: strings.ToUpper(siteTestRelease)}},
		{Op: sitefs.OpSetLinks, Domain: siteTestDomain, Links: &sitefs.Links{PreviousAssets: "../../x"}},
		{Op: sitefs.OpSetLinks, Domain: siteTestDomain, Links: &sitefs.Links{PreviousManaged: "../../x"}},
	}
	for _, op := range []string{sitefs.OpExtract, sitefs.OpInspect, sitefs.OpActivate, sitefs.OpSetLinks,
		sitefs.OpList, sitefs.OpPrune, sitefs.OpDeleteRelease, sitefs.OpRemove} {
		for _, domain := range []string{"../..", "example.com.", "", "sites/example.com"} {
			bad = append(bad, sitefs.Request{Op: op, Domain: domain, ReleaseID: siteTestRelease, Links: &sitefs.Links{}})
		}
	}
	for _, req := range bad {
		_, err := worker.Site(t.Context(), tenant, req, archive)
		require.Error(t, err, "%+v", req)
		assert.NoFileExists(t, pidFile, "no worker starts for %+v", req)
	}
	_, err := worker.Site(t.Context(), tenant, extractRequest(), archive)
	require.NoError(t, err)
	assert.FileExists(t, pidFile, "a good request starts the worker")
}

// Versions are switched, listed, pruned and removed by the real worker, as
// the tenant: the links it makes belong to the tenant, as nginx requires.
func TestWorkerClientSiteVersions(t *testing.T) {
	worker, base := siteWorker(t)
	tenant := siteTenant(t, base, "home")
	other := "9a41aaaa-0000-4000-8000-000000000000"
	site := func(req sitefs.Request) *sitefs.Response {
		t.Helper()
		req.Domain = siteTestDomain
		var archive *os.File
		if req.Op == sitefs.OpExtract {
			archive = siteZip(t, siteFile{name: "index.html", body: req.ReleaseID}, siteFile{name: "pidgin.toml", body: "spa = true\n"})
		}
		resp, err := worker.Site(t.Context(), tenant, req, archive)
		require.NoError(t, err, req.Op)
		return resp
	}
	link := func(name string) string {
		target, err := os.Readlink(filepath.Join(tenant.HomeDir, "sites", siteTestDomain, name))
		if errors.Is(err, fs.ErrNotExist) {
			return ""
		}
		require.NoError(t, err)
		return target
	}

	assert.Nil(t, site(sitefs.Request{Op: sitefs.OpInspect}).Release, "no live version yet")
	for _, id := range []string{siteTestRelease, other} {
		require.Nil(t, site(sitefs.Request{Op: sitefs.OpExtract, ReleaseID: id}).Error)
	}
	assert.Equal(t, &sitefs.Links{}, site(sitefs.Request{Op: sitefs.OpActivate, ReleaseID: siteTestRelease}).Links)
	before := site(sitefs.Request{Op: sitefs.OpActivate, ReleaseID: other}).Links
	assert.Equal(t, &sitefs.Links{Current: siteTestRelease}, before)
	for _, name := range []string{"current", "previous"} {
		info, err := os.Lstat(filepath.Join(tenant.HomeDir, "sites", siteTestDomain, name))
		require.NoError(t, err)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, tenant.UID, int(st.Uid), "%s belongs to the tenant", name)
	}
	body, err := os.ReadFile(filepath.Join(tenant.HomeDir, "sites", siteTestDomain, "current", "index.html"))
	require.NoError(t, err)
	assert.Equal(t, other, string(body))

	live := site(sitefs.Request{Op: sitefs.OpInspect}).Release
	require.NotNil(t, live)
	assert.Equal(t, other, live.ID)
	assert.Equal(t, "spa = true\n", string(live.Config))
	assert.Equal(t, 1, live.HTMLFiles)
	list := site(sitefs.Request{Op: sitefs.OpList}).Releases
	require.Len(t, list, 2)
	assert.True(t, list[0].Live || list[1].Live)

	resp := site(sitefs.Request{Op: sitefs.OpDeleteRelease, ReleaseID: other})
	require.NotNil(t, resp.Error)
	assert.Equal(t, sitefs.CodeReleaseLive, resp.Error.Code)
	resp = site(sitefs.Request{Op: sitefs.OpActivate, ReleaseID: "00000000-0000-4000-8000-000000000000"})
	require.NotNil(t, resp.Error)
	assert.Equal(t, sitefs.CodeReleaseMissing, resp.Error.Code)

	// The undo of the last activation.
	assert.True(t, site(sitefs.Request{Op: sitefs.OpSetLinks, Links: before}).Done)
	assert.Equal(t, "releases/"+siteTestRelease, link("current"))
	assert.Empty(t, link("previous"))

	assert.Empty(t, site(sitefs.Request{Op: sitefs.OpPrune}).Removed)
	assert.True(t, site(sitefs.Request{Op: sitefs.OpDeleteRelease, ReleaseID: other}).Done)
	assert.True(t, site(sitefs.Request{Op: sitefs.OpRemove}).Done)
	assert.Empty(t, dirNames(t, filepath.Join(tenant.HomeDir, "sites")))
}

// A prune that removed some versions and not others answers both, so the
// panel learns which versions are gone.
func TestWorkerClientSitePruneReportsWhatItRemoved(t *testing.T) {
	worker, base := siteWorker(t)
	tenant := siteTenant(t, base, "home")
	var ids []string
	for i := range 8 {
		id := fmt.Sprintf("%08x-0000-4000-8000-000000000000", i+1)
		ids = append(ids, id)
		resp, err := worker.Site(t.Context(), tenant, sitefs.Request{Op: sitefs.OpExtract, Domain: siteTestDomain, ReleaseID: id},
			siteZip(t, siteFile{name: "index.html", body: id}))
		require.NoError(t, err)
		require.Nil(t, resp.Error)
		made := time.Now().Add(time.Duration(i-10) * time.Hour)
		require.NoError(t, os.Chtimes(filepath.Join(siteReleases(tenant), id), made, made))
	}
	resp, err := worker.Site(t.Context(), tenant, sitefs.Request{Op: sitefs.OpActivate, Domain: siteTestDomain, ReleaseID: ids[7]}, nil)
	require.NoError(t, err)
	require.Nil(t, resp.Error)
	// The oldest has a folder of the tenant's where its settings file goes.
	mine := filepath.Join(siteReleases(tenant), ids[0]+".toml")
	require.NoError(t, os.MkdirAll(filepath.Join(mine, "mine"), 0o755))
	require.NoError(t, os.Lchown(mine, tenant.UID, tenant.GID))
	require.NoError(t, os.Lchown(filepath.Join(mine, "mine"), tenant.UID, tenant.GID))

	resp, err = worker.Site(t.Context(), tenant, sitefs.Request{Op: sitefs.OpPrune, Domain: siteTestDomain}, nil)
	require.NoError(t, err)
	require.Nil(t, resp.Error)
	assert.True(t, resp.Done)
	assert.Equal(t, ids[1:6], resp.Removed)
	assert.DirExists(t, filepath.Join(siteReleases(tenant), ids[6]))
	assert.DirExists(t, filepath.Join(siteReleases(tenant), ids[7]))
	assert.Contains(t, resp.Unfinished, "is not a file")
	assert.DirExists(t, filepath.Join(siteReleases(tenant), ids[0]))
	assert.NoDirExists(t, filepath.Join(siteReleases(tenant), ids[1]))
}

// A child the tenant's worker leaves behind can keep the worker's stdout and
// stderr open after the worker is killed. The call must still return soon
// after its context ends: a switch of links holds the node's config lock.
func TestWorkerClientSiteBoundsAnOrphanAfterCancel(t *testing.T) {
	env := newWorkerTestEnv(t)
	t.Setenv("PHPANEL_FILE_WORKER_STALL", "1")
	orphanFile := filepath.Join(filepath.Dir(env.pidFile), "orphan.pid")
	t.Setenv("PHPANEL_FILE_WORKER_ORPHAN_PIDFILE", orphanFile)
	t.Cleanup(func() {
		raw, err := os.ReadFile(orphanFile)
		if err != nil {
			return
		}
		if pid, err := strconv.Atoi(string(raw)); err == nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	ready := env.readyFIFO(t)
	info, err := env.service.resolve(env.tenantID)
	require.NoError(t, err)
	archive := siteZip(t, siteFile{name: "index.html", body: "home"})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pids := make(chan int, 1)
	var cancelled time.Time
	go func() {
		// Cancel once the worker runs and its child exists.
		pids <- ready()
		cancelled = time.Now()
		cancel()
	}()
	err = withinHangBound(t, "site call with an orphan holding stdout", func() error {
		_, siteErr := env.worker.Site(ctx, info, extractRequest(), archive)
		return siteErr
	})
	require.Error(t, err)
	require.ErrorIs(t, err, context.Canceled)
	assert.Less(t, time.Since(cancelled), 5*time.Second)
	select {
	case pid := <-pids:
		require.Positive(t, pid, "the worker did not announce itself")
		requireReaped(t, pid)
	case <-time.After(workerHangBound):
		t.Fatal("the worker never started")
	}
	require.FileExists(t, orphanFile, "the worker left no child behind")
}

// Accounts with revisions get answers no other account may get.
func TestSiteResponseChecks(t *testing.T) {
	const other = "9a41aaaa-0000-4000-8000-000000000000"
	keep := 5
	version := func(id string, change func(*sitefs.Release)) sitefs.Release {
		r := sitefs.Release{ID: id, Files: 1}
		if change != nil {
			change(&r)
		}
		return r
	}
	live := func(r *sitefs.Release) { r.Live = true }
	previous := func(r *sitefs.Release) { r.Previous = true }
	one := version(siteTestRelease, nil)
	list := func(l ...sitefs.Release) sitefs.Response { return sitefs.Response{Done: true, Releases: l} }
	extracted := &sitefs.Extracted{Files: 1}
	mistake := &sitefs.Error{Code: sitefs.CodePathConflict, Message: "x"}
	long := strings.Repeat("x", sitefs.MaxUnfinishedBytes+1)
	for _, tc := range []struct {
		name string
		op   string
		resp sitefs.Response
		// failure is part of the error; empty when the answer is accepted.
		failure string
		// plain is the same for an account without revisions.
		plain string
	}{
		{"retired", sitefs.OpInspect, sitefs.Response{Done: true, Retired: true}, "", "retired"},
		{"retired with a release", sitefs.OpInspect, sitefs.Response{Done: true, Retired: true, Release: &one}, "retired", "retired"},
		{"retired on a list", sitefs.OpList, sitefs.Response{Done: true, Retired: true}, "retired", "retired"},
		{"neither retired nor a release", sitefs.OpInspect, sitefs.Response{Done: true}, "no version", "no version"},
		{"retired and a mistake", sitefs.OpInspect, sitefs.Response{Error: mistake, Retired: true}, "both", "both"},

		{"usage", sitefs.OpUsage, sitefs.Response{Done: true, Usage: &sitefs.Usage{Revisions: 3, Bytes: 9}}, "", "usage"},
		{"usage in part", sitefs.OpUsage, sitefs.Response{Done: true, Usage: &sitefs.Usage{Revisions: 3}, Unfinished: "x"}, "", "unfinished"},
		{"no usage", sitefs.OpUsage, sitefs.Response{Done: true}, "usage", "usage"},
		{"usage on a list", sitefs.OpList, sitefs.Response{Done: true, Usage: &sitefs.Usage{}}, "usage", "usage"},
		{"negative usage", sitefs.OpUsage, sitefs.Response{Done: true, Usage: &sitefs.Usage{Revisions: -1}}, "usage", "usage"},
		{"too many revisions", sitefs.OpUsage, sitefs.Response{Done: true, Usage: &sitefs.Usage{Revisions: sitefs.MaxUsageRevisions + 1}}, "usage", "usage"},
		{"too many bytes", sitefs.OpUsage, sitefs.Response{Done: true, Usage: &sitefs.Usage{Bytes: sitefs.MaxUsageBytes + 1}}, "usage", "usage"},
		{"usage and more", sitefs.OpUsage, sitefs.Response{Done: true, Usage: &sitefs.Usage{}, Release: &one}, "usage", "usage"},
		{"usage and a mistake", sitefs.OpUsage, sitefs.Response{Error: mistake, Usage: &sitefs.Usage{}}, "both", "both"},

		{"pending", sitefs.OpSettle, sitefs.Response{Done: true, Pending: true}, "", "pending"},
		{"pending on a list", sitefs.OpList, sitefs.Response{Done: true, Pending: true}, "pending", "pending"},
		{"pending and a mistake", sitefs.OpSettle, sitefs.Response{Error: mistake, Pending: true}, "both", "both"},

		{"removed by a settling", sitefs.OpSettle, sitefs.Response{Done: true, Removed: []string{other}}, "", "removed"},
		{"removed by a publish", sitefs.OpExtract, sitefs.Response{Done: true, Extracted: extracted, Removed: []string{other}}, "", "removed"},
		{"removed before a restore", sitefs.OpRestore, sitefs.Response{Done: true, Extracted: extracted, Removed: []string{other}}, "", "removed"},
		{"removed by a switch", sitefs.OpActivate, sitefs.Response{Done: true, Links: &sitefs.Links{}, Removed: []string{other}}, "", "removed"},
		{"removed by a prune", sitefs.OpPrune, sitefs.Response{Done: true, Removed: []string{other}}, "", ""},
		{"removed of other sites", sitefs.OpExtract, sitefs.Response{Error: mistake, Removed: []string{other, "a.example/" + other, "b.example/" + other}}, "", "both"},
		{"removed of another site by a prune", sitefs.OpPrune, sitefs.Response{Done: true, Removed: []string{"a.example/" + other}}, "", "a.example/"},
		{"removed twice of another site", sitefs.OpSettle, sitefs.Response{Done: true, Removed: []string{"a.example/" + other, "a.example/" + other}}, "twice", "removed"},
		{"removed of this site by its name", sitefs.OpSettle, sitefs.Response{Done: true, Removed: []string{siteTestDomain + "/" + other}}, siteTestDomain, "removed"},
		{"removed of a bad domain", sitefs.OpSettle, sitefs.Response{Done: true, Removed: []string{"../" + other}}, `"../`, "removed"},
		{"removed of no domain", sitefs.OpSettle, sitefs.Response{Done: true, Removed: []string{"/" + other}}, `"/`, "removed"},
		{"removed a bad id of another site", sitefs.OpSettle, sitefs.Response{Done: true, Removed: []string{"a.example/x"}}, "a.example/x", "removed"},
		{"removed a path of another site", sitefs.OpSettle, sitefs.Response{Done: true, Removed: []string{"a.example/b/" + other}}, "a.example/b", "removed"},
		{"removed too many", sitefs.OpSettle, sitefs.Response{Done: true, Removed: make([]string, sitefs.MaxEntries+1)}, "50001", "removed"},
		{"removed on a list", sitefs.OpList, sitefs.Response{Done: true, Removed: []string{other}}, "removed", "removed"},
		{"removed a bad id", sitefs.OpSettle, sitefs.Response{Done: true, Removed: []string{"../x"}}, `"../x"`, "removed"},
		{"removed twice", sitefs.OpSettle, sitefs.Response{Done: true, Removed: []string{other, other}}, "twice", "removed"},
		{"removed and a mistake", sitefs.OpSettle, sitefs.Response{Error: mistake, Removed: []string{other}}, "", "both"},
		{"removed a bad id and a mistake", sitefs.OpSettle, sitefs.Response{Error: mistake, Removed: []string{"x"}}, `"x"`, "both"},
		{"removed on a refused list", sitefs.OpList, sitefs.Response{Error: mistake, Removed: []string{other}}, "removed", "both"},

		{"unfinished publish", sitefs.OpExtract, sitefs.Response{Done: true, Extracted: extracted, Unfinished: "x"}, "", "unfinished"},
		{"unfinished list", sitefs.OpList, sitefs.Response{Done: true, Unfinished: "x"}, "", "unfinished"},
		{"unfinished switch", sitefs.OpActivate, sitefs.Response{Done: true, Links: &sitefs.Links{}, Unfinished: "x"}, "", "unfinished"},
		{"unfinished discard", sitefs.OpDiscard, sitefs.Response{Done: true, Unfinished: "x"}, "unfinished", "unfinished"},
		{"unfinished restore", sitefs.OpRestore, sitefs.Response{Done: true, Extracted: extracted, Unfinished: "x"}, "", "unfinished"},
		{"long unfinished publish", sitefs.OpExtract, sitefs.Response{Done: true, Extracted: extracted, Unfinished: long}, "unfinished note", "unfinished"},
		{"mistake and its cause", sitefs.OpRestore, sitefs.Response{Error: mistake, Unfinished: "x"}, "", "both"},
		{"mistake and a long cause", sitefs.OpRestore, sitefs.Response{Error: mistake, Unfinished: long}, "unfinished note", "both"},
		{"full node with a note", sitefs.OpExtract, sitefs.Response{NodeFull: true, Unfinished: "x", Removed: []string{other}}, "", "both"},
		{"full node with a long note", sitefs.OpExtract, sitefs.Response{NodeFull: true, Unfinished: long}, "unfinished note", "both"},
		{"full node with a bad id", sitefs.OpExtract, sitefs.Response{NodeFull: true, Removed: []string{"x"}}, `"x"`, "both"},
		{"full node and removed on a list", sitefs.OpList, sitefs.Response{NodeFull: true, Removed: []string{other}}, "removed", "both"},
		{"full node and a result", sitefs.OpExtract, sitefs.Response{NodeFull: true, Unfinished: "x", Extracted: extracted}, "both", "both"},

		{"restored", sitefs.OpRestore, sitefs.Response{Done: true, Extracted: extracted}, "", ""},
		{"restored nothing", sitefs.OpRestore, sitefs.Response{Done: true}, "extracted", "extracted"},
		{"discarded", sitefs.OpDiscard, sitefs.Response{Done: true}, "", ""},

		{"revisions", sitefs.OpList, list(version(other, live), version(siteTestRelease, func(r *sitefs.Release) {
			r.Previous, r.Incomplete, r.Stored = true, true, 7
		})), "", "revision"},
		{"an old version of a small site", sitefs.OpList, list(version(other, func(r *sitefs.Release) { r.Revision = true })), "", "revision"},
		{"live revision", sitefs.OpList, list(version(other, func(r *sitefs.Release) { r.Live, r.Revision = true, true })), "live", "revision"},
		{"HTML files of a restore", sitefs.OpRestore, sitefs.Response{Done: true, Extracted: &sitefs.Extracted{Files: 3, HTMLFiles: 2}}, "", ""},
		{"too many HTML files", sitefs.OpRestore, sitefs.Response{Done: true, Extracted: &sitefs.Extracted{Files: 3, HTMLFiles: 3}}, "HTML", "HTML"},
		{"HTML files of a publish", sitefs.OpExtract, sitefs.Response{Done: true, Extracted: &sitefs.Extracted{Files: 3, HTMLFiles: 1}}, "HTML", "HTML"},
		{"still on the volume", sitefs.OpList, sitefs.Response{Done: true, Managed: true}, "", "volume"},
		{"on the volume with a list", sitefs.OpList, sitefs.Response{Done: true, Managed: true, Releases: []sitefs.Release{one}}, "volume", "volume"},
		{"stored of the live version", sitefs.OpList, list(version(other, func(r *sitefs.Release) { r.Live, r.Stored = true, 1 })), "live", "revision"},
		{"incomplete live version", sitefs.OpList, list(version(other, func(r *sitefs.Release) { r.Live, r.Incomplete = true, true })), "live", "revision"},
		{"live and previous", sitefs.OpList, list(version(other, func(r *sitefs.Release) { r.Live, r.Previous = true, true })), "live", ""},
		{"two previous", sitefs.OpList, list(version(other, previous), version(siteTestRelease, previous)), "previous", ""},
		{"two live", sitefs.OpList, list(version(other, live), version(siteTestRelease, live)), "live", ""},
		{"too much stored", sitefs.OpList, list(version(other, func(r *sitefs.Release) { r.Stored = sitefs.MaxUsageBytes + 1 })), "stored", "revision"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, c := range []struct {
				req     sitefs.Request
				failure string
			}{
				{sitefs.Request{Keep: &keep}, tc.failure},
				{sitefs.Request{}, tc.plain},
				{sitefs.Request{Keep: &keep, ManagedRoot: "/releases/1"}, tc.plain},
			} {
				c.req.Op, c.req.Domain, c.req.ReleaseID = tc.op, siteTestDomain, siteTestRelease
				resp := tc.resp
				if resp.Retired && c.req.ManagedRoot != "" {
					// The home can have it although the site is on the volume.
					c.failure = tc.failure
				}
				err := CheckSiteResponse(c.req, &resp)
				if c.failure == "" {
					require.NoError(t, err)
					continue
				}
				require.ErrorContains(t, err, c.failure)
			}
		})
	}
	// Only a version asked for by its id can be retired.
	require.ErrorContains(t, CheckSiteResponse(sitefs.Request{Op: sitefs.OpInspect, Domain: siteTestDomain, Keep: &keep},
		&sitefs.Response{Done: true, Retired: true}), "retired")
}

func TestSiteRequestChecks(t *testing.T) {
	keep := func(n int) *int { return &n }
	free := uint64(sitefs.MaxUsageBytes)
	huge := free + 1
	for _, tc := range []struct {
		name string
		req  sitefs.Request
		good bool
	}{
		{"none", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain, Keep: keep(0)}, true},
		{"five", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain, Keep: keep(5), QuotaFree: &free}, true},
		{"six", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain, Keep: keep(6)}, false},
		{"negative", sitefs.Request{Op: sitefs.OpList, Domain: siteTestDomain, Keep: keep(-1)}, false},
		{"six on a managed volume", sitefs.Request{Op: sitefs.OpList, Domain: siteTestDomain, ManagedRoot: "/releases/1", Keep: keep(6)}, false},
		{"huge quota", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain, Keep: keep(5), QuotaFree: &huge}, false},
		{"quota without revisions", sitefs.Request{Op: sitefs.OpList, Domain: siteTestDomain, QuotaFree: &free}, false},
		{"accept on a list", sitefs.Request{Op: sitefs.OpList, Domain: siteTestDomain, Keep: keep(5), Accept: true}, false},
		{"accept without revisions", sitefs.Request{Op: sitefs.OpActivate, Domain: siteTestDomain, ReleaseID: siteTestRelease, Accept: true}, false},
		{"accept on a managed volume", sitefs.Request{Op: sitefs.OpActivate, Domain: siteTestDomain, ReleaseID: siteTestRelease, ManagedRoot: "/releases/1", Keep: keep(5), Accept: true}, false},
		{"settle without revisions", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain}, false},
		{"settle of a managed volume", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain, ManagedRoot: "/releases/1", Keep: keep(5)}, false},
		{"restore without revisions", sitefs.Request{Op: sitefs.OpRestore, Domain: siteTestDomain, ReleaseID: siteTestRelease}, false},
		{"discard without revisions", sitefs.Request{Op: sitefs.OpDiscard, Domain: siteTestDomain, ReleaseID: siteTestRelease}, false},
		{"usage of a site without revisions", sitefs.Request{Op: sitefs.OpUsage, Domain: siteTestDomain}, false},
		{"list of a managed volume", sitefs.Request{Op: sitefs.OpList, Domain: siteTestDomain, ManagedRoot: "/releases/1", Keep: keep(5)}, true},
		{"usage", sitefs.Request{Op: sitefs.OpUsage, Keep: keep(5)}, true},
		{"usage of a site", sitefs.Request{Op: sitefs.OpUsage, Domain: siteTestDomain, Keep: keep(5)}, false},
		{"usage without revisions", sitefs.Request{Op: sitefs.OpUsage}, false},
		{"usage of a managed volume", sitefs.Request{Op: sitefs.OpUsage, ManagedRoot: "/releases/1", Keep: keep(5)}, false},
		{"settle without a site", sitefs.Request{Op: sitefs.OpSettle, Keep: keep(5)}, false},
		{"restore", sitefs.Request{Op: sitefs.OpRestore, Domain: siteTestDomain, ReleaseID: siteTestRelease, Keep: keep(5), Accept: true}, true},
		{"restore of nothing", sitefs.Request{Op: sitefs.OpRestore, Domain: siteTestDomain, Keep: keep(5)}, false},
		{"adopt", sitefs.Request{Op: sitefs.OpAdopt, Domain: siteTestDomain, ManagedRoot: "/releases/1", Keep: keep(0)}, true},
		{"adopt without the volume", sitefs.Request{Op: sitefs.OpAdopt, Domain: siteTestDomain, Keep: keep(5)}, false},
		{"adopt without the setting", sitefs.Request{Op: sitefs.OpAdopt, Domain: siteTestDomain, ManagedRoot: "/releases/1"}, false},
		{"adopt nothing", sitefs.Request{Op: sitefs.OpAdopt, ManagedRoot: "/releases/1", Keep: keep(5)}, false},
		{"adopt six", sitefs.Request{Op: sitefs.OpAdopt, Domain: siteTestDomain, ManagedRoot: "/releases/1", Keep: keep(6)}, false},
		{"settle for a version", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain, ReleaseID: siteTestRelease, Keep: keep(5)}, true},
		{"settle for a bad id", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain, ReleaseID: "../x", Keep: keep(5)}, false},
		{"adopt for a version", sitefs.Request{Op: sitefs.OpAdopt, Domain: siteTestDomain, ReleaseID: siteTestRelease, ManagedRoot: "/releases/1", Keep: keep(5)}, true},
		{"adopt for a bad id", sitefs.Request{Op: sitefs.OpAdopt, Domain: siteTestDomain, ReleaseID: "../x", ManagedRoot: "/releases/1", Keep: keep(5)}, false},
		{"nothing on the volume", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain, Keep: keep(5), NoVolume: true}, true},
		{"no release root", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain, Keep: keep(5), NoVolume: true, NoReleaseRoot: true}, true},
		{"no release root and something on it", sitefs.Request{Op: sitefs.OpSettle, Domain: siteTestDomain, Keep: keep(5), NoReleaseRoot: true}, false},
		{"nothing on the volume without revisions", sitefs.Request{Op: sitefs.OpList, Domain: siteTestDomain, NoVolume: true}, false},
		{"nothing on the volume that is used", sitefs.Request{Op: sitefs.OpList, Domain: siteTestDomain, ManagedRoot: "/releases/1", Keep: keep(5), NoVolume: true}, false},
		{"purge", sitefs.Request{Op: sitefs.OpPurge, Keep: keep(0)}, true},
		{"purge with revisions to keep", sitefs.Request{Op: sitefs.OpPurge, Keep: keep(1)}, false},
		{"purge without the setting", sitefs.Request{Op: sitefs.OpPurge}, false},
		{"purge of a site", sitefs.Request{Op: sitefs.OpPurge, Domain: siteTestDomain, Keep: keep(0)}, false},
		{"purge beside a managed volume", sitefs.Request{Op: sitefs.OpPurge, ManagedRoot: "/releases/1", Keep: keep(0)}, true},
		{"purge beside a managed volume with revisions", sitefs.Request{Op: sitefs.OpPurge, ManagedRoot: "/releases/1", Keep: keep(1)}, false},
		{"purge of a site on a managed volume", sitefs.Request{Op: sitefs.OpPurge, Domain: siteTestDomain, ManagedRoot: "/releases/1", Keep: keep(0)}, false},
		{"purge of a managed volume without the setting", sitefs.Request{Op: sitefs.OpPurge, ManagedRoot: "/releases/1"}, false},
		{"make room", sitefs.Request{Op: sitefs.OpMakeRoom, Domain: siteTestDomain, ReleaseID: siteTestRelease, ManagedRoot: "/releases/1", Keep: keep(5), QuotaFree: &free}, true},
		{"make room for no version", sitefs.Request{Op: sitefs.OpMakeRoom, Domain: siteTestDomain, ManagedRoot: "/releases/1", Keep: keep(5)}, false},
		{"make room in the home", sitefs.Request{Op: sitefs.OpMakeRoom, Domain: siteTestDomain, ReleaseID: siteTestRelease, Keep: keep(5)}, false},
		{"make room without the setting", sitefs.Request{Op: sitefs.OpMakeRoom, Domain: siteTestDomain, ReleaseID: siteTestRelease, ManagedRoot: "/releases/1"}, false},
		{"discard on a managed volume", sitefs.Request{Op: sitefs.OpDiscard, Domain: siteTestDomain, ReleaseID: siteTestRelease, ManagedRoot: "/releases/1", Keep: keep(5)}, true},
		{"discard on a managed volume without the setting", sitefs.Request{Op: sitefs.OpDiscard, Domain: siteTestDomain, ReleaseID: siteTestRelease, ManagedRoot: "/releases/1"}, false},
		{"discard of a bad id", sitefs.Request{Op: sitefs.OpDiscard, Domain: siteTestDomain, ReleaseID: "../x", Keep: keep(5)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckSiteRequest(tc.req, nil)
			if tc.good {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestSiteAdoptResponse(t *testing.T) {
	keep := 5
	adopt := sitefs.Request{Op: sitefs.OpAdopt, Domain: siteTestDomain, ManagedRoot: "/releases/1", Keep: &keep}
	for name, tc := range map[string]struct {
		resp sitefs.Response
		good bool
	}{
		"adopted":         {sitefs.Response{Done: true}, true},
		"trimmed":         {sitefs.Response{Done: true, Removed: []string{siteTestRelease}, Unfinished: "x"}, true},
		"held":            {sitefs.Response{Done: true, Managed: true, Unfinished: "no room"}, true},
		"not done":        {sitefs.Response{Managed: true}, false},
		"other site":      {sitefs.Response{Done: true, Removed: []string{"other.example/" + siteTestRelease}}, false},
		"long note":       {sitefs.Response{Done: true, Unfinished: strings.Repeat("x", sitefs.MaxUnfinishedBytes+1)}, false},
		"another result":  {sitefs.Response{Done: true, Links: &sitefs.Links{}}, false},
		"full node":       {sitefs.Response{NodeFull: true, Managed: true}, false},
		"failed":          {sitefs.Response{Unfinished: "x", Error: &sitefs.Error{Code: sitefs.CodePathConflict, Message: "x"}}, true},
		"failed, trimmed": {sitefs.Response{NodeFull: true, Unfinished: "x", Removed: []string{siteTestRelease}}, true},
		"mistake":         {sitefs.Response{Managed: true, Error: &sitefs.Error{Code: sitefs.CodePathConflict, Message: "x"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckSiteResponse(adopt, &tc.resp)
			if tc.good {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
	for _, req := range []sitefs.Request{
		{Op: sitefs.OpPrune, Domain: siteTestDomain},
		{Op: sitefs.OpUsage, Keep: &keep},
		{Op: sitefs.OpPrune, Domain: siteTestDomain, ManagedRoot: "/releases/1", Keep: &keep},
	} {
		require.ErrorContains(t, CheckSiteResponse(req, &sitefs.Response{Done: true, Managed: true}), "volume")
	}
}

func TestSitePurgeAndRoomResponses(t *testing.T) {
	none, keep := 0, 5
	purge := sitefs.Request{Op: sitefs.OpPurge, Keep: &none}
	beside := sitefs.Request{Op: sitefs.OpPurge, ManagedRoot: "/releases/1", Keep: &none}
	room := sitefs.Request{Op: sitefs.OpMakeRoom, Domain: siteTestDomain, ReleaseID: siteTestRelease, ManagedRoot: "/releases/1", Keep: &keep}
	mistake := &sitefs.Error{Code: sitefs.CodeQuotaExceeded, Message: "x"}
	for _, tc := range []struct {
		name string
		req  sitefs.Request
		resp sitefs.Response
		good bool
	}{
		{"purged", purge, sitefs.Response{Done: true}, true},
		{"purged in part", purge, sitefs.Response{Done: true, Unfinished: "x"}, true},
		{"purged and named", purge, sitefs.Response{Done: true, Removed: []string{siteTestRelease}}, false},
		{"purged and a release", purge, sitefs.Response{Done: true, Release: &sitefs.Release{ID: siteTestRelease, Live: true}}, false},
		{"purged with links", purge, sitefs.Response{Done: true, Links: &sitefs.Links{}}, false},
		{"purged on the volume", purge, sitefs.Response{Done: true, Managed: true}, false},
		{"purged in part beside the volume", beside, sitefs.Response{Done: true, Unfinished: "x"}, true},
		{"purged beside the volume and named", beside, sitefs.Response{Done: true, Removed: []string{siteTestRelease}}, false},
		{"room made", room, sitefs.Response{Done: true, Removed: []string{"other.example/" + siteTestRelease}, Unfinished: "x"}, true},
		{"no room", room, sitefs.Response{Error: mistake, Unfinished: "x"}, true},
		{"room of a bad site", room, sitefs.Response{Done: true, Removed: []string{"../" + siteTestRelease}}, false},
		{"room of the site itself", room, sitefs.Response{Done: true, Removed: []string{siteTestDomain + "/" + siteTestRelease}}, false},
		{"room and links", room, sitefs.Response{Done: true, Links: &sitefs.Links{}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckSiteResponse(tc.req, &tc.resp)
			if tc.good {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

// What takes a stopped adoption back goes on without the history.
func TestSiteManagedNotes(t *testing.T) {
	keep := 5
	for op, noted := range map[string]sitefs.Response{
		sitefs.OpDeleteRelease: {Done: true, Unfinished: "no history"},
		sitefs.OpRecover:       {Done: true, Unfinished: "no history"},
		sitefs.OpPrepare:       {Done: true, Links: &sitefs.Links{}, Unfinished: "no history"},
	} {
		req := sitefs.Request{Op: op, Domain: siteTestDomain, ReleaseID: siteTestRelease, ManagedRoot: "/releases/1", Keep: &keep}
		require.NoError(t, CheckSiteResponse(req, &noted), op)
		req.Keep = nil
		require.ErrorContains(t, CheckSiteResponse(req, &noted), "unfinished", op)
	}
}

// The new fields cross to the real worker and back.
func TestWorkerClientSiteRevisions(t *testing.T) {
	worker, base := siteWorker(t)
	tenant := siteTenant(t, base, "home")
	const next = "11111111-2222-4333-8444-555555555555"
	keep, free := 5, uint64(1<<30)
	site := func(op, id string, archive *os.File) *sitefs.Response {
		t.Helper()
		req := sitefs.Request{Op: op, Domain: siteTestDomain, ReleaseID: id, Keep: &keep, QuotaFree: &free, Accept: op == sitefs.OpRestore}
		if op == sitefs.OpUsage {
			req.Domain = ""
		}
		resp, err := worker.Site(t.Context(), tenant, req, archive)
		require.NoError(t, err)
		return resp
	}
	for _, id := range []string{siteTestRelease, next} {
		require.NotNil(t, site(sitefs.OpExtract, id, siteZip(t, siteFile{name: "index.html", body: id})).Extracted)
		site(sitefs.OpActivate, id, nil)
	}
	site(sitefs.OpSettle, "", nil)
	list := site(sitefs.OpList, "", nil).Releases
	require.Len(t, list, 2)
	assert.True(t, list[1].Previous)
	assert.Equal(t, uint64(len(siteTestRelease)), list[1].Stored)
	usage := site(sitefs.OpUsage, "", nil).Usage
	assert.Equal(t, 1, usage.Revisions)
	assert.Greater(t, usage.Bytes, uint64(len(siteTestRelease)))

	manifest := filepath.Join(tenant.HomeDir, "sites", siteTestDomain, "revisions", siteTestRelease+".manifest")
	require.NoError(t, os.WriteFile(manifest, []byte("junk"), 0o644))
	refused := site(sitefs.OpRestore, siteTestRelease, nil)
	require.NotNil(t, refused.Error)
	assert.Contains(t, refused.Unfinished, "damaged revision manifest", "the cause crosses to the agent")
}

func TestSiteInventoryResponse(t *testing.T) {
	r := sitefs.Request{Op: sitefs.OpInventory, Domain: siteTestDomain}
	for _, inv := range []*sitefs.Inventory{nil, {Base: "bad"}, {Hashes: make([]byte, 32)}, {Base: siteTestRelease, Hashes: make([]byte, 1)}, {Base: siteTestRelease, Hashes: make([]byte, 32*(sitefs.MaxEntries+1))}} {
		require.Error(t, CheckSiteResponse(r, &sitefs.Response{Done: true, Inventory: inv}))
	}
	resp := &sitefs.Response{Done: true, Inventory: &sitefs.Inventory{Base: siteTestRelease, Hashes: make([]byte, 32)}}
	require.NoError(t, CheckSiteResponse(r, resp))
	require.Error(t, CheckSiteResponse(extractRequest(), resp))
	resp.Release = &sitefs.Release{}
	require.Error(t, CheckSiteResponse(r, resp))
}

func TestManagedVolumeFailsClosed(t *testing.T) {
	home, err := os.OpenRoot(t.TempDir())
	require.NoError(t, err)
	defer home.Close() //nolint:errcheck // read-only
	_, err = openManagedVolume(home, home.Name())
	require.Error(t, err)
	_, err = openManagedVolume(home, "../alice")
	require.Error(t, err)
}

func TestManagedRestoreAndEdit(t *testing.T) {
	dir, external := t.TempDir(), t.TempDir()
	home, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer home.Close() //nolint:errcheck // directory handle
	provider, err := os.OpenRoot(external)
	require.NoError(t, err)
	defer provider.Close() //nolint:errcheck // directory handle
	apply := func(op, id string, archive *os.File) *sitefs.Response {
		r, e := sitefs.RunManaged(home, provider, sitefs.Request{Op: op, Domain: siteTestDomain, ReleaseID: id}, archive, time.Now())
		require.NoError(t, e)
		require.True(t, r.Done, "%+v", r.Error)
		return r
	}
	const next = "11111111-2222-4333-8444-555555555555"
	for _, id := range []string{siteTestRelease, next} {
		apply(sitefs.OpExtract, id, siteZip(t, siteFile{name: "index.html", body: id}))
		apply(sitefs.OpActivate, id, nil)
		apply(sitefs.OpPrune, "", nil)
	}
	rel := "sites/" + siteTestDomain + "/releases/" + next + "/index.html"
	require.NoError(t, WriteFile(dir, rel, strings.NewReader("direct edit")))
	var backup bytes.Buffer
	require.NoError(t, WriteTreeArchive(&backup, dir))
	require.NoError(t, WriteFile(dir, rel, strings.NewReader("changed after backup")))
	require.NoError(t, RestoreHome(dir, &backup))
	require.Equal(t, next, apply(sitefs.OpInspect, "", nil).Release.ID)
	data, err := os.ReadFile(filepath.Join(dir, rel))
	require.NoError(t, err)
	require.Equal(t, "direct edit", string(data))
	invalid := homeArchive(t, homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: "../outside"}, body: "wrong"})
	require.Error(t, RestorePaths(dir, ".", bytes.NewReader(invalid)))
	require.NoError(t, RestorePaths(dir, ".", bytes.NewReader(homeArchive(t, homeEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: rel, Mode: 0644}, body: "restored"}))))
	apply(sitefs.OpActivate, siteTestRelease, nil)
	data, err = os.ReadFile(filepath.Join(dir, "sites", siteTestDomain, "previous", "index.html"))
	require.NoError(t, err)
	require.Equal(t, "restored", string(data))
}

// Only a node without a release root has a previous out of reach.
func TestAnswerOfAVersionOutOfReach(t *testing.T) {
	keep := 5
	for _, tc := range []struct {
		name   string
		id     string
		noRoot bool
		ok     bool
	}{
		{"no release root", siteTestRelease, true, true},
		{"a release root", siteTestRelease, false, false},
		{"no id", "../x", true, false},
	} {
		for _, req := range []sitefs.Request{
			{Op: sitefs.OpSettle, Domain: siteTestDomain}, {Op: sitefs.OpActivate, Domain: siteTestDomain, ReleaseID: siteTestRelease},
		} {
			req.Keep, req.NoVolume, req.NoReleaseRoot = &keep, true, tc.noRoot
			resp := &sitefs.Response{Done: true, Unreachable: tc.id}
			if req.Op == sitefs.OpActivate {
				resp = &sitefs.Response{Done: true, Links: &sitefs.Links{PreviousManaged: tc.id}}
			}
			assert.Equal(t, tc.ok, CheckSiteResponse(req, resp) == nil, "%s, %s", tc.name, req.Op)
		}
	}
}
