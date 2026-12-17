package migration

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type filteredEntry struct {
	body    string
	omitted string
}

func readFiltered(t *testing.T, raw []byte) map[string]filteredEntry {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	require.NoError(t, err)
	tr := tar.NewReader(gz)
	out := map[string]filteredEntry{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		out[hdr.Name] = filteredEntry{body: string(body), omitted: hdr.PAXRecords[htaccessOmittedPAXKey]}
	}
	return out
}

func TestFilterMetadataKeepsHtaccessAtAnyDepth(t *testing.T) {
	src := buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/.htaccess", "Options -Indexes\n"},
		{"cpmove-bob/homedir/public_html/.htaccess", "# BEGIN WordPress\n"},
		{"cpmove-bob/homedir/public_html/blog/wp/.htaccess", "Redirect /a https://example.com/b\n"},
		{"homedir/public_html/shop/.htaccess", "DirectoryIndex index.php\n"},
		// Not under the archive's homedir: tenant content of another shape.
		{"cpmove-bob/other/homedir/public_html/.htaccess", "x"},
		{"cpmove-bob/public_html/.htaccess", "x"},
		{"cpmove-bob/homedir/public_html/.htaccess.bak", "x"},
		{"cpmove-bob/homedir/public_html/x.htaccess", "x"},
	})

	var out bytes.Buffer
	require.NoError(t, FilterMetadata(bytes.NewReader(src), &out))
	got := readFiltered(t, out.Bytes())

	require.Equal(t, filteredEntry{body: "Options -Indexes\n"}, got["cpmove-bob/homedir/.htaccess"])
	require.Equal(t, filteredEntry{body: "# BEGIN WordPress\n"}, got["cpmove-bob/homedir/public_html/.htaccess"])
	require.Equal(t, filteredEntry{body: "Redirect /a https://example.com/b\n"}, got["cpmove-bob/homedir/public_html/blog/wp/.htaccess"])
	require.Equal(t, filteredEntry{body: "DirectoryIndex index.php\n"}, got["homedir/public_html/shop/.htaccess"])
	require.Len(t, got, 4, "only .htaccess files below the archive's homedir are kept")
}

func TestFilterMetadataOmitsOversizeHtaccessBody(t *testing.T) {
	big := strings.Repeat("#", htaccessMaxBytes+1)
	src := buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/.htaccess", big},
		{"cpmove-bob/homedir/etc/.htaccess", big},
		{"cpmove-bob/homedir/public_html/ok/.htaccess", "Options -Indexes\n"},
	})

	var out bytes.Buffer
	require.NoError(t, FilterMetadata(bytes.NewReader(src), &out))
	got := readFiltered(t, out.Bytes())

	require.Equal(t, filteredEntry{omitted: htaccessOmittedTooLarge}, got["cpmove-bob/homedir/public_html/.htaccess"],
		"an oversize file keeps its name and is marked, so the panel can say it was not checked")
	require.Equal(t, filteredEntry{body: "Options -Indexes\n"}, got["cpmove-bob/homedir/public_html/ok/.htaccess"])
	etc := got["cpmove-bob/homedir/etc/.htaccess"]
	require.Equal(t, htaccessOmittedTooLarge, etc.omitted)
	require.Zero(t, len(etc.body), "config entries must respect the same omission limits")
}

func TestFilterMetadataOmitsHtaccessBodiesPastTheCount(t *testing.T) {
	entries := make([]tarEntry, 0, htaccessMaxFiles+2)
	for i := range htaccessMaxFiles + 2 {
		entries = append(entries, tarEntry{fmt.Sprintf("cpmove-bob/homedir/public_html/d%d/.htaccess", i), "Options -Indexes\n"})
	}

	var out bytes.Buffer
	require.NoError(t, FilterMetadata(bytes.NewReader(buildArchive(t, entries)), &out))
	got := readFiltered(t, out.Bytes())

	require.Len(t, got, htaccessMaxFiles+2)
	require.Equal(t, filteredEntry{body: "Options -Indexes\n"}, got[fmt.Sprintf("cpmove-bob/homedir/public_html/d%d/.htaccess", htaccessMaxFiles-1)])
	require.Equal(t, filteredEntry{omitted: htaccessOmittedTooMany}, got[fmt.Sprintf("cpmove-bob/homedir/public_html/d%d/.htaccess", htaccessMaxFiles)])
	require.Equal(t, filteredEntry{omitted: htaccessOmittedTooMany}, got[fmt.Sprintf("cpmove-bob/homedir/public_html/d%d/.htaccess", htaccessMaxFiles+1)])
}

func TestFilterMetadataChargesHtaccessToTheBudget(t *testing.T) {
	src := buildArchive(t, []tarEntry{
		{"cpmove-bob/homedir/public_html/.htaccess", strings.Repeat("#", 4096)},
	})

	var out bytes.Buffer
	err := filterMetadata(bytes.NewReader(src), &out, 4096)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
}

func TestFilterMetadataDropsAForgedOmittedMark(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := "Options -Indexes\n"
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:       "cpmove-bob/homedir/public_html/.htaccess",
		Mode:       0o600,
		Size:       int64(len(body)),
		Typeflag:   tar.TypeReg,
		Format:     tar.FormatPAX,
		PAXRecords: map[string]string{htaccessOmittedPAXKey: htaccessOmittedTooLarge},
	}))
	_, err := tw.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	var out bytes.Buffer
	require.NoError(t, FilterMetadata(bytes.NewReader(buf.Bytes()), &out))
	require.Equal(t, filteredEntry{body: body}, readFiltered(t, out.Bytes())["cpmove-bob/homedir/public_html/.htaccess"])
}

func TestFilterMetadataBoundsOmissionRecords(t *testing.T) {
	src := buildArchive(t, []tarEntry{
		{"homedir/.htaccess", strings.Repeat("#", htaccessMaxBytes+1)},
	})
	// A PAX header, its padded record and the file header, then two end blocks.
	for _, blocks := range []int64{4, 5} {
		var out bytes.Buffer
		err := filterMetadata(bytes.NewReader(src), &out, blocks*metadataHeaderBytes)
		if blocks == 4 {
			require.Equal(t, codes.ResourceExhausted, status.Code(err))
		} else {
			require.NoError(t, err)
		}
	}
}
