package docs

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPhase6PreflightVmailAuditCoversSourceCallers(t *testing.T) {
	root := repoRoot(t)
	doc := readPhase6PreflightDoc(t, root)

	callers := staticVmailSourceFiles(t, root)
	for _, path := range []string{
		"internal/host/bootstrap.go",
		"internal/host/mail.go",
		"internal/provisioner/mail/manager.go",
	} {
		require.Contains(t, callers, path)
	}

	for _, path := range callers {
		t.Run(path, func(t *testing.T) {
			assert.Contains(t, doc, "`"+path+"`")
		})
	}
}

func TestPhase6PreflightTenantIdentityUsesAgentStateStorePattern(t *testing.T) {
	doc := readPhase6PreflightDoc(t, repoRoot(t))
	normalizedDoc := strings.Join(strings.Fields(doc), " ")

	for _, tc := range []struct {
		name string
		want string
	}{
		{name: "state store type", want: "existing `internal/state.Store` bbolt database"},
		{name: "tenant bucket", want: "dedicated bucket keyed by tenant id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Contains(t, normalizedDoc, tc.want)
		})
	}
	assert.NotContains(t, doc, "bbolt schema bump")
}

func TestPhase6PreflightWebmailProbeBoundary(t *testing.T) {
	doc := readPhase6PreflightDoc(t, repoRoot(t))

	for _, tc := range []struct {
		name string
		want string
	}{
		{name: "sibling repo boundary", want: "live in the sibling `phpanel` repo"},
		{name: "push bridge path", want: "`apps/webmail/cmd/server/push_bridge.go`"},
		{name: "caldav auth path", want: "`apps/webmail/internal/caldav/auth.go`"},
		{name: "carddav handler path", want: "`apps/webmail/internal/carddav/handler.go`"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Contains(t, doc, tc.want)
		})
	}
	assert.NotContains(t, doc, "- Webmail SSE push bridge (`apps/webmail/cmd/server/push_bridge.go`)")
}

func TestPhase6EvidenceStageMatchesDryRunPlan(t *testing.T) {
	doc := readPhase6EvidenceDoc(t, repoRoot(t))

	assert.Contains(t, doc, "# Phase 6 Stage 0.7")
	assert.NotContains(t, doc, "# Phase 6 Stage 0.6")
}

func TestPhase6EvidenceProcedureUsesOnlineAgentRestart(t *testing.T) {
	doc := readPhase6EvidenceDoc(t, repoRoot(t))
	procedure := markdownSection(t, doc, "## Procedure", "## Capture table")

	for _, tc := range []struct {
		name string
		want string
	}{
		{
			name: "rollout includes bootstrap integration",
			want: "Stage 0 commits 0.0-0.6",
		},
		{
			name: "bootstrap restart chain",
			want: "systemctl stop phpanel-agent && systemctl start phpanel-agent && journalctl -u phpanel-agent -n 200 -f",
		},
		{
			name: "online migration reminder",
			want: "Do not stop Dovecot or Postfix during this procedure",
		},
		{
			name: "per mailbox lock reminder",
			want: "per-mailbox locks",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Contains(t, procedure, tc.want)
		})
	}

	for _, forbidden := range []string{
		"systemctl stop dovecot",
		"systemctl stop postfix",
		"systemctl stop phpanel-agent dovecot postfix",
	} {
		t.Run("forbidden "+forbidden, func(t *testing.T) {
			assert.NotContains(t, procedure, forbidden)
		})
	}
}

func TestPhase6EvidenceRollbackMatchesMaildirCleanup(t *testing.T) {
	doc := readPhase6EvidenceDoc(t, repoRoot(t))
	rollback := markdownSection(t, doc, "## Rollback", "## Sign-off")
	normalizedRollback := strings.Join(strings.Fields(rollback), " ")

	for _, tc := range []struct {
		name string
		want string
	}{
		{
			name: "source removal",
			want: "The migration runner removes the legacy `Maildir` after a clean copy",
		},
		{
			name: "manual reverse copy path",
			want: "recreate `/var/mail/vhosts/<domain>/<local>/Maildir` from `/home/<username>/Maildir/<domain>/<local>/Maildir`",
		},
		{
			name: "unsupported entries exception",
			want: "If the runner logged unsupported-entry warnings, it retained the legacy Maildir for inspection",
		},
		{
			name: "legacy ownership",
			want: "chown -R vmail:vmail /var/mail/vhosts/<domain>/<local>/Maildir",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Contains(t, normalizedRollback, tc.want)
		})
	}

	assert.NotContains(t, normalizedRollback, "because the legacy `/var/mail/vhosts/` paths are untouched")
}

func TestPhase6EvidenceSignoffMatchesPhase5TemplateShape(t *testing.T) {
	doc := readPhase6EvidenceDoc(t, repoRoot(t))
	signoff := markdownSection(t, doc, "## Sign-off", "")

	lines := nonEmptyLines(signoff)
	require.Len(t, lines, 3)
	assert.Equal(t, "Operator: TBD", lines[0])
	assert.Equal(t, "Date: TBD", lines[1])
	assert.Equal(t, "Decision: TBD (proceed to Stage A / hold / rollback)", lines[2])
}

func TestPhase6EvidenceCaptureTableIncludesAllSmokeRows(t *testing.T) {
	doc := readPhase6EvidenceDoc(t, repoRoot(t))
	table := markdownSection(t, doc, "## Capture table", "## Rollback")

	assert.Equal(t, 2, strings.Count(table, "| CalDAV PROPFIND smoke |"))
	assert.Equal(t, 2, strings.Count(table, "| CardDAV PROPFIND smoke |"))
}

func TestPhase61PreflightDovecotMatrixCoversDebian13SyntaxSplit(t *testing.T) {
	doc := readPhase61PreflightDoc(t, repoRoot(t))
	matrix := markdownSection(t, doc, "## Dovecot master-user support per distro", "## Listener")

	for _, tc := range []struct {
		name string
		want string
	}{
		{
			name: "ubuntu 24.04 remains on dovecot 2.3",
			want: "**Ubuntu 24.04 LTS** ships Dovecot 2.3.21",
		},
		{
			name: "debian 13 uses dovecot 2.4",
			want: "**Debian 13 (trixie)** ships Dovecot 2.4.1",
		},
		{
			name: "debian 13 requires 2.4 config syntax",
			want: "Debian 13/Dovecot 2.4 requires the 2.4 configuration syntax",
		},
		{
			name: "2.4 snippet names the master passdb",
			want: "passdb phpanel_webmail_master {",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Contains(t, matrix, tc.want)
		})
	}

	for _, forbidden := range []string{
		"**Debian 13 (trixie)** ships Dovecot 2.3.21",
		"fully supported on both",
	} {
		t.Run("forbidden "+forbidden, func(t *testing.T) {
			assert.NotContains(t, matrix, forbidden)
		})
	}
}

func TestPhase61PreflightAgentToolNamingMatchesDaemonBinary(t *testing.T) {
	doc := readPhase61PreflightDoc(t, repoRoot(t))
	naming := strings.Join(strings.Fields(markdownSection(t, doc, "## `phpanel-agent-tool` binary naming", "## Existing")), " ")

	for _, tc := range []struct {
		name string
		want string
	}{
		{
			name: "daemon binary",
			want: "existing daemon binary is `phpanel-agent`",
		},
		{
			name: "helper installed beside daemon",
			want: "`phpanel-agent-tool` is installed beside `phpanel-agent`",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Contains(t, naming, tc.want)
		})
	}

	for _, forbidden := range []string{
		"existing `phpanel-server-agent` daemon binary",
		"That name conflicts",
	} {
		t.Run("forbidden "+forbidden, func(t *testing.T) {
			assert.NotContains(t, naming, forbidden)
		})
	}
}

func TestPhase61PreflightDraftMailboxSourceAvoidsStaleLineNumber(t *testing.T) {
	doc := readPhase61PreflightDoc(t, repoRoot(t))
	section := markdownSection(t, doc, "## Draft mailbox canonicalisation rules", "## `cmd/agent-tools/`")

	assert.Contains(t, section, "Source: `internal/dav/draftimap/draftimap.go` (`canonicalMailbox`).")
	assert.NotContains(t, section, "internal/dav/draftimap/draftimap.go:720")
}

func TestPhase61PreflightDraftMailboxDialerCheckIsPlanned(t *testing.T) {
	doc := readPhase61PreflightDoc(t, repoRoot(t))
	section := strings.Join(strings.Fields(markdownSection(t, doc, "## Draft mailbox canonicalisation rules", "## `cmd/agent-tools/`")), " ")

	assert.Contains(t, section, "Plan B1's dialer keeps a defence-in-depth")
	assert.NotContains(t, section, "The dialer keeps a defence-in-depth")
}

func TestPhase61PreflightPanelCompanionPathSurvivesArchiveMove(t *testing.T) {
	doc := readPhase61PreflightDoc(t, repoRoot(t))
	const marker = "Companion file on the panel side:\n`"

	start := strings.Index(doc, marker)
	require.NotEqual(t, -1, start)
	remaining := doc[start+len(marker):]
	end := strings.Index(remaining, "`")
	require.NotEqual(t, -1, end)

	target := remaining[:end]
	resolvedFromRepoRoot := filepath.ToSlash(filepath.Clean(filepath.Join("docs", "archive", target)))
	assert.Equal(t, "../phpanel/apps/webmail/docs/phase-6-1-preflight.md", resolvedFromRepoRoot)
}

func readPhase6EvidenceDoc(t *testing.T, root string) string {
	t.Helper()

	body, err := os.ReadFile(filepath.Join(root, "docs", "archive", "phase-6-mail-home-evidence.md"))
	require.NoError(t, err)
	return string(body)
}

func readPhase6PreflightDoc(t *testing.T, root string) string {
	t.Helper()

	body, err := os.ReadFile(filepath.Join(root, "docs", "archive", "phase-6-mail-home-preflight.md"))
	require.NoError(t, err)
	return string(body)
}

func readPhase61PreflightDoc(t *testing.T, root string) string {
	t.Helper()

	body, err := os.ReadFile(filepath.Join(root, "docs", "archive", "phase-6-1-preflight.md"))
	require.NoError(t, err)
	return string(body)
}

func markdownSection(t *testing.T, doc, start, end string) string {
	t.Helper()

	startIdx := strings.Index(doc, start)
	require.NotEqual(t, -1, startIdx)
	startIdx += len(start)
	if end == "" {
		return doc[startIdx:]
	}
	endIdx := strings.Index(doc[startIdx:], end)
	require.NotEqual(t, -1, endIdx)
	return doc[startIdx : startIdx+endIdx]
}

func nonEmptyLines(s string) []string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func staticVmailSourceFiles(t *testing.T, root string) []string {
	t.Helper()

	internalRoot := filepath.Join(root, "internal")
	var paths []string
	err := filepath.WalkDir(internalRoot, func(path string, d os.DirEntry, err error) error {
		require.NoError(t, err)
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		if referencesStaticVmail(string(body)) {
			rel, relErr := filepath.Rel(root, path)
			require.NoError(t, relErr)
			paths = append(paths, filepath.ToSlash(rel))
		}
		return nil
	})
	require.NoError(t, err)
	sort.Strings(paths)
	return paths
}

func referencesStaticVmail(body string) bool {
	for _, needle := range []string{
		"vmailUID",
		"vmailGID",
		"vmailHome",
		"vmailUser",
		"vmailGroup",
		"defaultVmailHome",
		"chownVmailBestEffort",
		"ensureVmailUser",
		"static:5000",
		"vmail user",
		"vmail uid",
		"vmail gid",
	} {
		if strings.Contains(body, needle) {
			return true
		}
	}
	return false
}

func repoRoot(t *testing.T) string {
	t.Helper()

	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}
