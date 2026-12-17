package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRenderMTASTSPolicy locks the RFC 8461 §3.2 policy body: the four
// key:value lines (version/mode/mx/max_age) separated by CRLF. The mx
// is always mail.<domain>, the same host the panel publishes the MX +
// mta-sts A record for.
func TestRenderMTASTSPolicy(t *testing.T) {
	got := renderMTASTSPolicy("example.com", "testing")
	wantLines := []string{
		"version: STSv1",
		"mode: testing",
		"mx: mail.example.com",
		"max_age: 604800",
	}
	for _, l := range wantLines {
		if !strings.Contains(got, l) {
			t.Errorf("policy missing %q\n got: %q", l, got)
		}
	}
	if !strings.Contains(got, "\r\n") {
		t.Errorf("policy must use CRLF line endings: %q", got)
	}
}

// TestRenderMTASTSPolicy_EnforceMode: mode flows through verbatim so
// an enforce policy advertises enforce.
func TestRenderMTASTSPolicy_EnforceMode(t *testing.T) {
	if !strings.Contains(renderMTASTSPolicy("example.com", "enforce"), "mode: enforce") {
		t.Error("enforce mode not rendered")
	}
}

// TestRenderMTASTSPolicy_DisabledEmpty: a none/unknown mode yields no
// policy text — the caller must not write a file.
func TestRenderMTASTSPolicy_DisabledEmpty(t *testing.T) {
	for _, mode := range []string{"none", "", "bogus"} {
		if got := renderMTASTSPolicy("example.com", mode); got != "" {
			t.Errorf("mode %q: want empty policy, got %q", mode, got)
		}
	}
}

// TestReadMTASTSManifest parses the agent-written manifest: one
// "domain<TAB>mode" per line, skipping blanks, comments, and disabled
// or malformed entries.
func TestReadMTASTSManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mta-sts")
	body := strings.Join([]string{
		"# managed by phpanel-agent",
		"example.com\ttesting",
		"secure.example.org\tenforce",
		"off.example.net\tnone",    // disabled — skip
		"garbage.example\tbadmode", // invalid mode — skip
		"   ",                      // blank — skip
		"nomode.example",           // missing mode — skip
	}, "\n")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := readMTASTSManifest(path)
	require.NoError(t, err)
	if len(got) != 2 {
		t.Fatalf("want 2 enabled entries, got %d: %+v", len(got), got)
	}
	if got[0].Domain != "example.com" || got[0].Mode != "testing" {
		t.Errorf("entry0 = %+v", got[0])
	}
	if got[1].Domain != "secure.example.org" || got[1].Mode != "enforce" {
		t.Errorf("entry1 = %+v", got[1])
	}
}

func TestReadMTASTSManifest_NormalizesDomainsAndSkipsUnsafe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mta-sts")
	body := strings.Join([]string{
		"Example.COM.\ttesting",
		"ok.example.org.\tenforce",
		"../escape.example\tenforce",
		"bad/slash.example\tenforce",
		".leading.example\tenforce",
		"bad..dots.example\tenforce",
	}, "\n")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o644))

	got, err := readMTASTSManifest(path)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, mtaStsEntry{Domain: "example.com", Mode: "testing"}, got[0])
	assert.Equal(t, mtaStsEntry{Domain: "ok.example.org", Mode: "enforce"}, got[1])
}

// TestReadMTASTSManifest_MissingFile: absent manifest is not an error,
// just no entries (a node with MTA-STS disabled everywhere).
func TestReadMTASTSManifest_MissingFile(t *testing.T) {
	got, err := readMTASTSManifest(filepath.Join(t.TempDir(), "absent"))
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestReadMTASTSManifest_ReturnsReadErrors(t *testing.T) {
	dirPath := filepath.Join(t.TempDir(), "mta-sts")
	require.NoError(t, os.Mkdir(dirPath, 0o755))

	got, err := readMTASTSManifest(dirPath)
	require.Error(t, err)
	assert.Nil(t, got)
}

// TestMTAStsCertSANs maps enabled entries to their policy-host SANs on
// each domain's own certificate.
func TestMTAStsCertSANs(t *testing.T) {
	entries := []mtaStsEntry{
		{Domain: "example.com", Mode: "testing"},
		{Domain: "secure.example.org", Mode: "enforce"},
	}
	var got []string
	for _, e := range entries {
		got = append(got, mailCertNames(e.Domain, true)[1:]...)
	}
	want := []string{"mta-sts.example.com", "mta-sts.secure.example.org"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("SANs = %v, want %v", got, want)
	}
}
